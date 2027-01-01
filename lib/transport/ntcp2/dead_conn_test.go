package ntcp2

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPeerGone(t *testing.T) {
	const long = time.Hour
	type state struct {
		at      time.Duration
		retries int
		silence time.Duration
	}
	for _, tc := range []struct {
		name   string
		states []state
		want   bool
	}{
		{"nothing unanswered", []state{{0, 0, 0}, {long, 0, 0}}, false},
		{"silent for long enough", []state{{0, 1, time.Second}, {peerGoneAfter, peerGoneRetries, peerGoneAfter}}, true},
		{"outage after a quiet hour", []state{{0, 1, long}, {peerGoneAfter - 1, peerGoneRetries, long}}, false},
		{"slow link", []state{{0, 1, time.Second}, {peerGoneAfter, peerGoneRetries - 1, peerGoneAfter}}, false},
		{"some answers arrive", []state{{0, 1, time.Second}, {long, peerGoneRetries, peerGoneAfter - 1}}, false},
		{"answered in between", []state{{0, 1, long}, {long, 0, 0}, {long + time.Second, peerGoneRetries, long}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, start, gone := &NTCP2Session{}, time.Now(), false
			for _, st := range tc.states {
				session.unanswered = func() (int, time.Duration) { return st.retries, st.silence }
				gone = session.peerGone(start.Add(st.at))
			}
			assert.Equal(t, tc.want, gone)
		})
	}
}

// TestIdleMaintenance_ClosesSessionOfGonePeer verifies that a session ends and
// releases its slot when its peer stopped answering.
func TestIdleMaintenance_ClosesSessionOfGonePeer(t *testing.T) {
	tr := newNilListenerTestTransport(t, 10)
	session, _, _ := acceptTestSession(t, tr, "10.0.0.1:6000")
	session.unanswered = func() (int, time.Duration) { return peerGoneRetries, peerGoneAfter }

	tr.runIdleMaintenancePass()
	assert.NoError(t, session.GetContext().Err(), "closed at the first unanswered repeat")

	session.unansweredSince = time.Now().Add(-peerGoneAfter)
	tr.runIdleMaintenancePass()
	assert.Error(t, session.GetContext().Err())
	waitUntil(t, 5*time.Second, "the slot to be released", func() bool { return tr.GetSessionCount() == 0 })
}

// TestInboundConnection_ReplacesSilentSession verifies that a peer can connect
// again if its old session went silent, but not while it is in use.
func TestInboundConnection_ReplacesSilentSession(t *testing.T) {
	const addr = "10.0.0.1:6000"
	tr := newNilListenerTestTransport(t, 10)
	old, oldConn, peerHash := acceptTestSession(t, tr, addr)

	require.NoError(t, tr.checkSessionLimit())
	_, fresh := tr.trackInboundConnection(newLiveMockConnInContext(tr.ctx, addr))
	require.False(t, fresh, "a session in use must stay")
	require.NoError(t, old.GetContext().Err())

	atomic.StoreInt64(&old.lastRecvUnixNano, time.Now().Add(-replaceSilentAfter).UnixNano())
	replacement, _, _ := acceptTestSession(t, tr, addr)

	waitUntil(t, 5*time.Second, "the old connection to close", oldConn.isLiveClosed)
	assert.Error(t, old.GetContext().Err())
	found, ok := tr.findExistingSession(peerHash)
	require.True(t, ok)
	assert.Same(t, replacement, found)
	assert.Equal(t, int32(1), tr.GetSessionCount())
}
