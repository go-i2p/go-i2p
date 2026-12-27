package ssu2

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-i2p/common/data"
	ssu2noise "github.com/go-i2p/go-noise/ssu2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// addIdleSession registers a session that was last used idle ago.
func addIdleSession(t *testing.T, tr *SSU2Transport, peer data.Hash, addr string, idle time.Duration) *SSU2Session {
	t.Helper()
	require.NoError(t, tr.checkSessionLimit())
	session := NewSSU2SessionDeferred(newUnestablishedSSU2Conn(t, addr), tr.ctx, tr.logger)
	session.SetCleanupCallback(func() { tr.removeSession(peer, session) })
	atomic.StoreInt64(&session.lastUsedNano, time.Now().Add(-idle).UnixNano())
	tr.sessionRegistry.LoadOrStore(peer, session)
	return session
}

func isRegistered(tr *SSU2Transport, peer data.Hash) bool {
	_, ok := tr.sessionRegistry.Load(peer)
	return ok
}

// TestCloseSessionsIdleFor verifies that unused sessions are closed and give back
// their slots at once.
func TestCloseSessionsIdleFor(t *testing.T) {
	tr := makeMinimalTransport()
	defer tr.Close()
	idle, used := data.Hash{1}, data.Hash{2}
	session := addIdleSession(t, tr, idle, "127.0.0.1:9001", 10*time.Minute)
	addIdleSession(t, tr, used, "127.0.0.1:9002", time.Minute)

	tr.closeSessionsIdleFor(5 * time.Minute)

	assert.False(t, isRegistered(tr, idle))
	assert.False(t, session.IsAlive(), "nobody may send over a closing session")
	assert.True(t, isRegistered(tr, used))
	assert.EqualValues(t, 1, tr.GetSessionCount())
}

// TestCloseSessionsIdleFor_KeepsIntroducers verifies that the sessions other
// routers reach us through stay open.
func TestCloseSessionsIdleFor_KeepsIntroducers(t *testing.T) {
	tr, cleanup := makeTestTransportWithListener(t)
	defer cleanup()
	peer := data.Hash{1}
	addIdleSession(t, tr, peer, "127.0.0.1:9001", time.Hour)
	require.NoError(t, tr.RegisterIntroducer(&ssu2noise.RegisteredIntroducer{
		Addr:       &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 9001},
		RouterHash: peer[:],
		StaticKey:  make([]byte, 44),
		IntroKey:   make([]byte, 44),
		RelayTag:   1,
	}))

	tr.closeSessionsIdleFor(5 * time.Minute)

	assert.True(t, isRegistered(tr, peer))
}

// TestCloseIdlestSession verifies that a full pool makes room by closing the
// session that has been idle the longest, but none that is in use.
func TestCloseIdlestSession(t *testing.T) {
	tr := makeMinimalTransport()
	defer tr.Close()
	addIdleSession(t, tr, data.Hash{1}, "127.0.0.1:9001", time.Minute)
	addIdleSession(t, tr, data.Hash{2}, "127.0.0.1:9002", 2*time.Minute)
	addIdleSession(t, tr, data.Hash{3}, "127.0.0.1:9003", time.Second)
	addIdleSession(t, tr, data.Hash{4}, "127.0.0.1:9004", 0)
	require.ErrorIs(t, tr.checkSessionLimit(), ErrConnectionPoolFull)

	require.True(t, tr.closeIdlestSession())
	assert.False(t, isRegistered(tr, data.Hash{2}))
	assert.True(t, isRegistered(tr, data.Hash{1}))
	require.NoError(t, tr.checkSessionLimit())

	require.True(t, tr.closeIdlestSession())
	assert.False(t, tr.closeIdlestSession(), "sessions in use must stay open")
}

// TestNextIdleTimeout verifies that sessions may stay idle for less time as the
// pool fills up.
func TestNextIdleTimeout(t *testing.T) {
	tr := makeMinimalTransport()
	defer tr.Close()
	assert.Equal(t, maxIdleTimeout, tr.nextIdleTimeout(maxIdleTimeout))
	assert.Equal(t, 5*time.Minute+idleTimeoutIncrease, tr.nextIdleTimeout(5*time.Minute))

	for range 2 {
		require.NoError(t, tr.checkSessionLimit())
	}
	assert.Equal(t, maxIdleTimeout-idleTimeoutDecrease, tr.nextIdleTimeout(maxIdleTimeout))
	assert.Equal(t, minIdleTimeout, tr.nextIdleTimeout(minIdleTimeout))
}

// TestSession_KeepalivesAreNotUse verifies that messages count as use of a
// session and keepalives don't.
func TestSession_KeepalivesAreNotUse(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping loopback test in short mode")
	}
	server, client, cancel := makeTestSession(t)
	defer cancel()
	defer server.Close()
	defer client.Close()
	longAgo := time.Now().Add(-time.Hour).UnixNano()
	atomic.StoreInt64(&server.lastUsedNano, longAgo)
	atomic.StoreInt64(&client.lastUsedNano, longAgo)

	require.NoError(t, client.Conn().WriteBlocks([]*ssu2noise.SSU2Block{{Type: ssu2noise.BlockTypePadding, Data: make([]byte, 16)}}))
	time.Sleep(200 * time.Millisecond)
	assert.Greater(t, server.idleFor(time.Now()), 59*time.Minute)

	require.NoError(t, client.QueueSendI2NP(newTestI2NPMessage([]byte("hello"))))
	assert.Eventually(t, func() bool {
		now := time.Now()
		return server.idleFor(now) < time.Minute && client.idleFor(now) < time.Minute
	}, 5*time.Second, 10*time.Millisecond)
}
