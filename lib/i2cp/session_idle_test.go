package i2cp

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newIdleTestSession(t *testing.T, timeout time.Duration) (*Server, *Session, net.Conn) {
	t.Helper()
	manager := NewSessionManager()
	session, err := manager.CreateSession(nil, nil)
	require.NoError(t, err)
	routerSide, clientSide := net.Pipe()
	t.Cleanup(func() { routerSide.Close(); clientSide.Close() })

	server := &Server{
		config:       &ServerConfig{SessionTimeout: timeout},
		manager:      manager,
		sessionConns: map[uint16]net.Conn{session.ID(): routerSide},
		connWriteMu:  map[uint16]*sync.Mutex{session.ID(): {}},
	}
	session.mu.Lock()
	session.lastActivity = time.Now().Add(-2 * timeout)
	session.mu.Unlock()
	return server, session, clientSide
}

// TestCleanupIdleSessions_SendingCountsAsActivity verifies that a client that
// sends without receiving anything keeps its session.
func TestCleanupIdleSessions_SendingCountsAsActivity(t *testing.T) {
	server, session, _ := newIdleTestSession(t, time.Minute)

	_, err := server.validateSessionForSending(&session)
	require.NoError(t, err)
	server.cleanupIdleSessions()

	assert.Equal(t, 1, server.manager.SessionCount())
}

// TestCleanupIdleSessions_TellsClient verifies that a client whose session is
// closed for being idle gets a Disconnect message and a closed connection.
func TestCleanupIdleSessions_TellsClient(t *testing.T) {
	server, _, client := newIdleTestSession(t, time.Minute)

	go server.cleanupIdleSessions()
	require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
	msg, err := ReadMessage(t.Context(), client, time.Second)
	require.NoError(t, err)
	assert.Equal(t, uint8(MessageTypeDisconnect), msg.Type)

	_, err = client.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
	assert.Zero(t, server.manager.SessionCount())
}

// TestDefaultServerConfig_KeepsQuietSessions verifies that by default a
// connected client that neither sends nor receives is not cut off.
func TestDefaultServerConfig_KeepsQuietSessions(t *testing.T) {
	assert.Zero(t, DefaultServerConfig().SessionTimeout)
}
