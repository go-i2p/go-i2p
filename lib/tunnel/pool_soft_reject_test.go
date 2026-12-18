// L-02 regression tests: soft build rejections (reply code 10 probabilistic,
// 30 bandwidth) must draw an exponential backoff that starts short, not the flat
// 10-minute hard cooldown.
//
// Live symptom: a cold router was rate-limited network-wide, so nearly every
// inbound build came back "rejected with code 30". The old classifier mapped
// code 30 (and 10) to "permanent", penalizing each hop for 10 minutes. With a
// small candidate set that emptied the pool faster than it could rebuild,
// producing the observed zero-success record. A soft rejection means the peer is
// momentarily full, not unusable, so the penalty must start small and grow only
// while that same peer keeps refusing us.
package tunnel

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/tunnel/replycodes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestClassifyReplyCodeToReason_SoftVsCritical pins the L-02 split: codes 10 and
// 30 are soft (recoverable) rejections, code 50 stays permanent, code 20 stays
// transient.
func TestClassifyReplyCodeToReason_SoftVsCritical(t *testing.T) {
	cases := []struct {
		code byte
		want string
	}{
		{replycodes.TunnelBuildReplyProbabilisticReject, reasonSoftReject},
		{replycodes.TunnelBuildReplyBandwidth, reasonSoftReject},
		{replycodes.TunnelBuildReplyTransientOverload, "tunnel_build_failed_transient"},
		{replycodes.TunnelBuildReplyCritical, "tunnel_build_failed_permanent"},
	}
	for _, tc := range cases {
		got := classifyReplyCodeToReason([]byte{tc.code})
		assert.Equal(t, tc.want, got, "reply code %d must classify to %q", tc.code, tc.want)
	}
}

// TestSoftRejectCooldown_ExponentialAndBounded verifies consecutive soft
// rejections from the same peer grow the cooldown exponentially, start below the
// hard penalty, and stay bounded by the adaptive ceiling.
func TestSoftRejectCooldown_ExponentialAndBounded(t *testing.T) {
	pool := newIssue55Pool()
	defer pool.Stop()

	peer := makePeerHash(0x5A)

	first := pool.softRejectCooldown(peer)
	require.Less(t, first, hardFailureCooldown,
		"the first soft rejection must cool down for less than the flat hard penalty")
	require.GreaterOrEqual(t, first, minAdaptiveCooldown)

	second := pool.softRejectCooldown(peer)
	assert.Greater(t, second, first,
		"a second consecutive soft rejection must back off longer than the first")

	// Keep hammering the same peer; the cooldown must never exceed the ceiling.
	var last time.Duration
	for i := 0; i < 12; i++ {
		last = pool.softRejectCooldown(peer)
		require.LessOrEqual(t, last, maxAdaptiveCooldown,
			"soft-reject backoff must stay bounded by maxAdaptiveCooldown")
	}
	assert.Equal(t, maxAdaptiveCooldown, last,
		"enough consecutive rejections should saturate at the ceiling")
}

// TestSoftRejectCooldown_PerPeerIsolation verifies one peer's streak does not
// escalate another peer's cooldown.
func TestSoftRejectCooldown_PerPeerIsolation(t *testing.T) {
	pool := newIssue55Pool()
	defer pool.Stop()

	a := makePeerHash(0xA1)
	b := makePeerHash(0xB2)

	// Escalate peer a several times.
	for i := 0; i < 4; i++ {
		pool.softRejectCooldown(a)
	}

	// Peer b's first rejection must be the base, unaffected by a's streak.
	bFirst := pool.softRejectCooldown(b)
	assert.Equal(t, softRejectBaseCooldown, bFirst,
		"a fresh peer's first soft rejection must start at the base, not inherit another peer's streak")
}

// TestResetSoftRejectStreaks_ClearsBackoff verifies a peer that later accepts a
// build has its escalating backoff cleared, so a healthy peer is not held at the
// top of a stale curve.
func TestResetSoftRejectStreaks_ClearsBackoff(t *testing.T) {
	pool := newIssue55Pool()
	defer pool.Stop()

	peer := makePeerHash(0x77)
	for i := 0; i < 4; i++ {
		pool.softRejectCooldown(peer)
	}

	pool.ResetSoftRejectStreaks([]common.Hash{peer})

	afterReset := pool.softRejectCooldown(peer)
	assert.Equal(t, softRejectBaseCooldown, afterReset,
		"after a successful build the peer's backoff must restart at the base")
}

// TestMarkFailedHopsFromReply_SoftCodeShortFirstCooldown is the integration
// guard: a code-30 rejection penalizes the rejecting hop with a short first
// cooldown (not the 10-minute hard penalty), and the hop is excluded from
// selection while in cooldown.
func TestMarkFailedHopsFromReply_SoftCodeShortFirstCooldown(t *testing.T) {
	pool := newIssue55Pool()
	defer pool.Stop()

	hops := []common.Hash{makePeerHash(0xC1), makePeerHash(0xC2), makePeerHash(0xC3)}
	responses := []BuildResponse{
		{HopIndex: 1, Success: false, Reply: []byte{replycodes.TunnelBuildReplyBandwidth}},
	}

	penalized := pool.MarkFailedHopsFromReply(hops, responses)
	require.Len(t, penalized, 1, "only the rejecting hop is penalized")

	// The rejecting hop is in cooldown, but for far less than the hard penalty.
	require.True(t, pool.IsPeerFailed(hops[1]), "rejecting hop must be in cooldown")

	pool.failedPeersMu.RLock()
	cooldown := pool.failedPeerCooldown[hops[1]]
	pool.failedPeersMu.RUnlock()
	require.Less(t, cooldown, hardFailureCooldown,
		"a code-30 rejection must not draw the flat hard cooldown")

	// The accepting hops are untouched.
	assert.False(t, pool.IsPeerFailed(hops[0]), "an accepting hop must not be penalized")
	assert.False(t, pool.IsPeerFailed(hops[2]), "an accepting hop must not be penalized")
}
