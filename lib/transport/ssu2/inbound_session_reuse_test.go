package ssu2

import (
	"testing"
	"time"

	"github.com/go-i2p/common/data"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-i2p/go-i2p/lib/transport"
)

// acceptTestConn registers an inbound connection the way the accept path does,
// and returns it as Accept delivers it.
func acceptTestConn(t *testing.T, tr *SSU2Transport) (*transport.TrackedConn, *SSU2Session, data.Hash) {
	t.Helper()
	pair, err := attemptLoopbackPair(t)
	require.NoError(t, err)
	peerHash := tr.extractPeerHash(pair.server)
	require.NoError(t, tr.checkSessionLimit())
	tracked, fresh := tr.trackInboundConnection(pair.server)
	require.True(t, fresh)
	require.True(t, tr.sessionRegistry.MarkAccepted(peerHash, pair.server))
	session := NewSSU2SessionDeferred(pair.server, tr.ctx, newTestLogger(t.Name()))
	return tracked.(*transport.TrackedConn), session, peerHash
}

// TestInboundSession_FoundByTransport verifies that a peer that connected to us
// is not dialed again, that peer tests find its session, and that its
// slot is released once on close.
func TestInboundSession_FoundByTransport(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping loopback test in short mode")
	}
	tr := makeMinimalTransport()
	defer tr.cancel()
	conn, session, peerHash := acceptTestConn(t, tr)
	session.AppendCleanupCallback(func() { _ = conn.Close() })

	tr.AdoptAcceptedSession(peerHash, session)

	found, ok := tr.findExistingSession(peerHash)
	require.True(t, ok, "the inbound session must be found")
	assert.Same(t, session, found)
	assert.Same(t, session, tr.findSessionByHash(peerHash))
	assert.EqualValues(t, 1, tr.GetSessionCount())

	require.NoError(t, session.Close())
	_, exists := tr.sessionRegistry.Load(peerHash)
	assert.False(t, exists)
	assert.EqualValues(t, 0, tr.GetSessionCount())
}

// TestInboundSession_ClosedBeforeAdoption verifies that a session that ended
// before the transport learned about it leaves nothing behind.
func TestInboundSession_ClosedBeforeAdoption(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping loopback test in short mode")
	}
	tr := makeMinimalTransport()
	defer tr.cancel()
	_, session, peerHash := acceptTestConn(t, tr)
	session.Cancel()

	tr.AdoptAcceptedSession(peerHash, session)

	_, exists := tr.sessionRegistry.Load(peerHash)
	assert.False(t, exists)
	assert.EqualValues(t, 0, tr.GetSessionCount())
}

// TestInboundSession_CloseKeepsReplacement verifies that closing an old inbound
// connection leaves the peer's newer session registered.
func TestInboundSession_CloseKeepsReplacement(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping loopback test in short mode")
	}
	tr := makeMinimalTransport()
	defer tr.cancel()
	conn, session, peerHash := acceptTestConn(t, tr)
	tr.AdoptAcceptedSession(peerHash, session)
	newer := &SSU2Session{}
	tr.sessionRegistry.Store(peerHash, newer)

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = session.Close()
		_ = conn.Close()
	}()
	select {
	case <-closed:
	case <-time.After(30 * time.Second):
		t.Fatal("the old session did not close")
	}

	entry, _ := tr.sessionRegistry.Load(peerHash)
	assert.Same(t, newer, entry)
	assert.EqualValues(t, 1, tr.GetSessionCount())
}
