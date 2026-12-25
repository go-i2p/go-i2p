package ntcp2

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-i2p/common/data"
	"github.com/go-i2p/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-i2p/go-i2p/lib/transport"
)

// acceptTestSession registers an inbound session the way the accept path and
// the router do.
func acceptTestSession(t *testing.T, tr *NTCP2Transport, remoteAddr string) (*NTCP2Session, *liveMockConn, data.Hash) {
	t.Helper()
	conn := newLiveMockConnInContext(tr.ctx, remoteAddr)
	peerHash := tr.extractPeerHash(conn)
	require.NoError(t, tr.checkSessionLimit())
	tracked, fresh := tr.trackInboundConnection(conn)
	require.True(t, fresh)
	require.True(t, tr.sessionRegistry.MarkAccepted(peerHash, conn))

	accepted := transport.NewTrackedConn(tracked, nil)
	session := NewNTCP2Session(accepted, tr.ctx, logger.WithField("test", t.Name()))
	tr.AdoptAcceptedSession(peerHash, accepted, session)
	return session, conn, peerHash
}

// TestInboundSession_ReusedForOutbound verifies that a peer that connected to
// us is not dialed again, and that its slot is released once on close.
func TestInboundSession_ReusedForOutbound(t *testing.T) {
	tr := newNilListenerTestTransport(t, 10)
	session, conn, peerHash := acceptTestSession(t, tr, "10.0.0.1:6000")

	found, ok := tr.findExistingSession(peerHash)
	require.True(t, ok, "the inbound session must be found")
	assert.Same(t, session, found)
	assert.Equal(t, int32(1), tr.GetSessionCount())

	require.NoError(t, session.Close())
	waitUntil(t, 5*time.Second, "the slot to be released", func() bool { return tr.GetSessionCount() == 0 })
	assert.True(t, conn.isLiveClosed())
	_, exists := tr.sessionRegistry.Load(peerHash)
	assert.False(t, exists)
}

// TestInboundSession_ClosedBeforeAdoption verifies that a session that ended
// before the transport learned about it leaves nothing behind.
func TestInboundSession_ClosedBeforeAdoption(t *testing.T) {
	tr := newNilListenerTestTransport(t, 10)
	conn := newLiveMockConnInContext(tr.ctx, "10.0.0.1:6000")
	peerHash := tr.extractPeerHash(conn)
	require.NoError(t, tr.checkSessionLimit())
	tracked, _ := tr.trackInboundConnection(conn)
	require.True(t, tr.sessionRegistry.MarkAccepted(peerHash, conn))
	session := NewNTCP2Session(tracked, tr.ctx, logger.WithField("test", t.Name()))
	session.Cancel()

	tr.AdoptAcceptedSession(peerHash, tracked, session)

	_, exists := tr.sessionRegistry.Load(peerHash)
	assert.False(t, exists)
	assert.Equal(t, int32(0), tr.GetSessionCount())
	_ = session.Close()
	assert.Equal(t, int32(0), tr.GetSessionCount())
}

// TestIdleMaintenance_ClosesInboundSessions verifies that idle inbound sessions
// expire like outbound ones.
func TestIdleMaintenance_ClosesInboundSessions(t *testing.T) {
	tr := newNilListenerTestTransport(t, 10)
	idle, _, _ := acceptTestSession(t, tr, "10.0.0.1:6000")
	last := time.Now().Add(-ntcp2MaxExpireIdleTime - time.Minute).UnixNano()
	atomic.StoreInt64(&idle.lastSendUnixNano, last)
	atomic.StoreInt64(&idle.lastRecvUnixNano, last)

	tr.runIdleMaintenancePass()

	assert.Error(t, idle.GetContext().Err(), "the idle session must be closed")
	waitUntil(t, 5*time.Second, "the slot to be released", func() bool { return tr.GetSessionCount() == 0 })
}
