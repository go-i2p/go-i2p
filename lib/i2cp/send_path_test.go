package i2cp

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testPathOptions(now time.Time) ([]*tunnel.TunnelState, []LeaseTarget) {
	tunnels := []*tunnel.TunnelState{{ID: 1}, {ID: 2}, {ID: 3}}
	leases := []LeaseTarget{
		{GatewayHash: common.Hash{1}, TunnelID: 10, ExpiresAt: now.Add(8 * time.Minute)},
		{GatewayHash: common.Hash{2}, TunnelID: 20, ExpiresAt: now.Add(5 * time.Minute)},
	}
	return tunnels, leases
}

func TestSendPaths_KeepsAcknowledgedPath(t *testing.T) {
	var paths sendPaths
	dest, now := common.Hash{9}, time.Now()
	tunnels, leases := testPathOptions(now)

	out, lease, ask := paths.choose(dest, tunnels, leases, now)
	require.True(t, ask)
	path := newSendPath(out, lease)
	paths.sent(dest, path, true, now)
	paths.acked(dest, path, now, now.Add(time.Second))

	now = now.Add(time.Second)
	for at := now; at.Before(now.Add(pathAckInterval)); at = at.Add(pathAckInterval / 10) {
		out, lease, ask = paths.choose(dest, tunnels, leases, at)
		require.Equal(t, path, newSendPath(out, lease))
		require.False(t, ask)
	}
	now = now.Add(pathAckInterval)
	out, lease, ask = paths.choose(dest, tunnels, leases, now)
	assert.Equal(t, path, newSendPath(out, lease))
	assert.True(t, ask, "a path in use must be checked again")

	paths.sent(dest, path, true, now)
	_, _, ask = paths.choose(dest, tunnels, leases, now)
	assert.False(t, ask, "not every message must be acknowledged")
	_, _, ask = paths.choose(dest, tunnels, leases, now.Add(pathAckRepeat))
	assert.True(t, ask, "a lost request must be repeated")
}

// TestSendPaths_TriesOtherPathsWhileOverdue verifies that a path that goes silent is
// replaced by the first other one that is acknowledged, but only then.
func TestSendPaths_TriesOtherPathsWhileOverdue(t *testing.T) {
	for name, tc := range map[string]struct{ took, wait time.Duration }{
		"quick destination": {time.Second, minPathAckWait},
		"slow destination":  {8 * time.Second, 8 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			var paths sendPaths
			dest, now := common.Hash{9}, time.Now()
			tunnels, leases := testPathOptions(now)
			path, other := newSendPath(tunnels[0], leases[0]), newSendPath(tunnels[1], leases[1])
			for range 15 {
				paths.choose(dest, tunnels, leases, now)
				paths.sent(dest, path, true, now)
				paths.acked(dest, path, now, now.Add(tc.took))
				now = now.Add(tc.took)
			}
			usedAt := func(at time.Time) map[sendPath]bool {
				used := make(map[sendPath]bool)
				for range 200 {
					out, lease, _ := paths.choose(dest, tunnels, leases, at)
					used[newSendPath(out, lease)] = true
				}
				return used
			}

			paths.sent(dest, path, true, now)
			require.Equal(t, map[sendPath]bool{path: true}, usedAt(now.Add(tc.wait*9/10)), "gave up too early")
			late := now.Add(tc.wait * 11 / 10)
			require.Len(t, usedAt(late), len(tunnels)*len(leases))

			paths.acked(dest, path, now, late)
			require.Equal(t, map[sendPath]bool{path: true}, usedAt(late), "a late path must be kept")

			paths.sent(dest, path, true, late)
			later := late.Add(tc.wait * 13 / 10)
			usedAt(later)
			paths.sent(dest, other, true, later)
			paths.acked(dest, other, later, later)
			assert.Equal(t, map[sendPath]bool{other: true}, usedAt(later))
		})
	}
}

func TestSendPaths_LeavesUnacknowledgedPath(t *testing.T) {
	var paths sendPaths
	dest, now := common.Hash{9}, time.Now()
	tunnels, leases := testPathOptions(now)

	tried := make(map[sendPath]bool)
	for range len(tunnels) * len(leases) {
		out, lease, _ := paths.choose(dest, tunnels, leases, now)
		path := newSendPath(out, lease)
		require.False(t, tried[path], "chose a failed path again")
		tried[path] = true
		paths.sent(dest, path, true, now)
		now = now.Add(maxPathAckTimeout)
	}

	out, _, _ := paths.choose(dest, tunnels, leases, now)
	assert.NotNil(t, out, "some path must be used when all have failed")
}

func TestSendPaths_WaitsAsLongAsDestinationNeeds(t *testing.T) {
	for name, tc := range map[string]struct{ took, timeout time.Duration }{
		"quick": {1500 * time.Millisecond, minPathAckTimeout},
		"slow":  {7500 * time.Millisecond, maxPathAckTimeout},
	} {
		t.Run(name, func(t *testing.T) {
			var paths sendPaths
			dest, now := common.Hash{9}, time.Now()
			tunnels, leases := testPathOptions(now)

			out, lease, _ := paths.choose(dest, tunnels, leases, now)
			path := newSendPath(out, lease)
			for range 10 {
				paths.sent(dest, path, true, now)
				paths.acked(dest, path, now, now.Add(tc.took))
				now = now.Add(tc.took)
			}

			paths.sent(dest, path, true, now)
			paths.choose(dest, tunnels, leases, now.Add(tc.timeout-time.Millisecond))
			require.NotContains(t, paths.dests[dest].failed, path, "gave up too early")
			paths.choose(dest, tunnels, leases, now.Add(tc.timeout))
			assert.Contains(t, paths.dests[dest].failed, path, "a silent path must be left")
		})
	}
}

func TestSendPaths_SpreadsMessagesWithoutAcknowledgements(t *testing.T) {
	var paths sendPaths
	dest, now := common.Hash{9}, time.Now()
	tunnels, leases := testPathOptions(now)

	used := make(map[sendPath]bool)
	for range 200 {
		out, lease, _ := paths.choose(dest, tunnels, leases, now)
		path := newSendPath(out, lease)
		used[path] = true
		paths.sent(dest, path, false, now)
	}
	assert.Len(t, used, len(tunnels)*len(leases))
}

// TestSendPaths_KeepsFirstPathThatIsAcknowledged verifies that messages are not all
// sent on a path that nothing is known about, but on the first one that works.
func TestSendPaths_KeepsFirstPathThatIsAcknowledged(t *testing.T) {
	var paths sendPaths
	dest, now := common.Hash{9}, time.Now()
	tunnels, leases := testPathOptions(now)

	used := make(map[sendPath]bool)
	for range 200 {
		out, lease, ask := paths.choose(dest, tunnels, leases, now)
		require.True(t, ask)
		used[newSendPath(out, lease)] = true
		paths.sent(dest, newSendPath(out, lease), true, now)
	}
	require.Len(t, used, len(tunnels)*len(leases))

	works := newSendPath(tunnels[1], leases[1])
	paths.acked(dest, works, now, now)
	paths.acked(dest, newSendPath(tunnels[2], leases[0]), now, now)
	for _, at := range []time.Time{now, now.Add(maxPathAckTimeout)} {
		out, lease, _ := paths.choose(dest, tunnels, leases, at)
		require.Equal(t, works, newSendPath(out, lease))
	}
}

func TestSendPaths_ReplacesPathWhoseTunnelIsGone(t *testing.T) {
	var paths sendPaths
	dest, now := common.Hash{9}, time.Now()
	tunnels, leases := testPathOptions(now)

	out, lease, _ := paths.choose(dest, tunnels, leases, now)
	path := newSendPath(out, lease)
	paths.sent(dest, path, true, now)
	paths.acked(dest, path, now, now)

	var otherTunnels []*tunnel.TunnelState
	for _, other := range tunnels {
		if other != out {
			otherTunnels = append(otherTunnels, other)
		}
	}
	next, _, ask := paths.choose(dest, otherTunnels, leases, now)
	assert.NotEqual(t, out.ID, next.ID)
	assert.True(t, ask)

	var otherLeases []LeaseTarget
	for _, other := range leases {
		if other != lease {
			otherLeases = append(otherLeases, other)
		}
	}
	_, nextLease, _ := paths.choose(dest, tunnels, otherLeases, now)
	assert.NotEqual(t, lease, nextLease)
}

func TestSendPaths_PrefersLeasesThatLast(t *testing.T) {
	now := time.Now()
	tunnels, leases := testPathOptions(now)
	leases[1].ExpiresAt = now.Add(leaseExpiryMargin / 2)

	for i := range 50 {
		var paths sendPaths
		_, lease, _ := paths.choose(common.Hash{byte(i)}, tunnels, leases, now)
		require.Equal(t, leases[0], lease)
	}
}

func TestSendPaths_StaysWithRouterThatAnswers(t *testing.T) {
	var paths sendPaths
	dest, now := common.Hash{9}, time.Now()
	tunnels, leases := testPathOptions(now)
	key, otherKey := [32]byte{1}, [32]byte{2}
	otherLeases := []LeaseTarget{{GatewayHash: common.Hash{3}, TunnelID: 30, ExpiresAt: now.Add(9 * time.Minute)}}

	got, gotKey := paths.sameRouter(dest, key, leases, now)
	require.Equal(t, leases, got)
	require.Equal(t, key, gotKey)
	got, gotKey = paths.sameRouter(dest, otherKey, otherLeases, now)
	require.Equal(t, otherLeases, got, "a router that has not answered is not kept")
	require.Equal(t, otherKey, gotKey)

	paths.sameRouter(dest, key, leases, now)
	out, lease, _ := paths.choose(dest, tunnels, leases, now)
	path := newSendPath(out, lease)
	paths.sent(dest, path, true, now)
	paths.acked(dest, path, now, now)

	got, gotKey = paths.sameRouter(dest, otherKey, otherLeases, now)
	assert.Equal(t, leases, got)
	assert.Equal(t, key, gotKey)

	got, _ = paths.sameRouter(dest, otherKey, otherLeases, now.Add(6*time.Minute))
	assert.Equal(t, leases[:1], got, "expired leases must not be used")

	paths.sent(dest, path, true, now)
	got, gotKey = paths.sameRouter(dest, otherKey, otherLeases, now.Add(maxPathAckTimeout))
	assert.Equal(t, otherLeases, got, "a router that stops answering is not kept")
	assert.Equal(t, otherKey, gotKey)
}

// TestSendPaths_LeavesSilentRouterWithoutKeptPath verifies that a router that
// answered before is not kept when its path is gone and no other one works.
func TestSendPaths_LeavesSilentRouterWithoutKeptPath(t *testing.T) {
	var paths sendPaths
	dest, now := common.Hash{9}, time.Now()
	tunnels, leases := testPathOptions(now)
	key, otherKey := [32]byte{1}, [32]byte{2}
	otherLeases := []LeaseTarget{{GatewayHash: common.Hash{3}, TunnelID: 30, ExpiresAt: now.Add(9 * time.Minute)}}

	paths.sameRouter(dest, key, leases, now)
	path := newSendPath(tunnels[0], leases[0])
	paths.sent(dest, path, true, now)
	paths.acked(dest, path, now, now)

	out, lease, _ := paths.choose(dest, tunnels[1:], leases, now)
	silent := newSendPath(out, lease)
	paths.sent(dest, silent, true, now)
	got, _ := paths.sameRouter(dest, otherKey, otherLeases, now.Add(maxPathAckTimeout-time.Second))
	require.Equal(t, leases, got)
	got, gotKey := paths.sameRouter(dest, otherKey, otherLeases, now.Add(maxPathAckTimeout))
	require.Equal(t, otherLeases, got)
	require.Equal(t, otherKey, gotKey)

	paths.acked(dest, silent, now, now.Add(maxPathAckTimeout))
	paths.sameRouter(dest, key, leases, now.Add(maxPathAckTimeout))
	_, gotKey = paths.sameRouter(dest, otherKey, otherLeases, now.Add(maxPathAckTimeout))
	assert.Equal(t, otherKey, gotKey, "a late answer must not count for another router")
}
