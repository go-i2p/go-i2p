package i2cp

import (
	"bytes"
	"net"
	"os"
	"runtime/pprof"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countNetDBCleaners returns how many NetDB expiration cleaners are running.
func countNetDBCleaners(t *testing.T) int {
	t.Helper()
	var stacks bytes.Buffer
	require.NoError(t, pprof.Lookup("goroutine").WriteTo(&stacks, 2))
	return bytes.Count(stacks.Bytes(), []byte("created by github.com/go-i2p/go-i2p/lib/netdb.(*StdNetDB).StartExpirationCleaner"))
}

func requireNetDBCleaners(t *testing.T, want int) {
	t.Helper()
	require.Eventually(t, func() bool { return countNetDBCleaners(t) == want },
		10*time.Second, 10*time.Millisecond, "NetDB of a closed session still running")
}

// TestSessionNetDBStopsWithSession verifies that the in-memory NetDB of a
// session ends with it, whichever way the session is closed.
func TestSessionNetDBStopsWithSession(t *testing.T) {
	send := func(msgType uint8, payload []byte) func(*testing.T, *Server, net.Conn, uint16) {
		return func(t *testing.T, _ *Server, conn net.Conn, id uint16) {
			require.NoError(t, WriteMessage(conn, &Message{
				Type: msgType, SessionID: id, Payload: append(prependSessionID(id, nil), payload...),
			}))
		}
	}
	tests := []struct {
		name string
		end  func(*testing.T, *Server, net.Conn, uint16)
	}{
		{"destroy session", send(MessageTypeDestroySession, nil)},
		{"disconnect message", send(MessageTypeDisconnect, nil)},
		{"unsupported message", send(250, nil)},
		{"connection lost", func(_ *testing.T, _ *Server, conn net.Conn, _ uint16) { conn.Close() }},
		{"connection lost inside a message", func(t *testing.T, _ *Server, conn net.Conn, _ uint16) {
			_, err := conn.Write([]byte{0, 0, 1, 0, MessageTypeSendMessage, 1, 2})
			require.NoError(t, err)
			conn.Close()
		}},
		{"server stop", func(t *testing.T, server *Server, _ net.Conn, _ uint16) { require.NoError(t, server.Stop()) }},
		{"idle timeout", func(_ *testing.T, server *Server, _ net.Conn, id uint16) {
			session, _ := server.manager.GetSession(id)
			server.cleanupSessionIfIdle(session, time.Now().Add(time.Hour))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := countNetDBCleaners(t)
			server := newTestI2CPServer(t, "")
			conn := startServerAndConnect(t, server)
			id := createSessionOnConn(t, conn)
			requireNetDBCleaners(t, before+1)

			tt.end(t, server, conn, id)
			requireNetDBCleaners(t, before)
			assert.Zero(t, server.manager.SessionCount())
		})
	}
}

// TestSessionNetDBSurvivesReconfigure verifies that a reconfigured session
// keeps its NetDB, and that a refused session does not leave one behind.
func TestSessionNetDBSurvivesReconfigure(t *testing.T) {
	before := countNetDBCleaners(t)
	sm := NewSessionManager()
	session, err := sm.CreateSession(nil, nil)
	require.NoError(t, err)

	require.NoError(t, session.Reconfigure(DefaultSessionConfig()))
	_, err = sm.CreateSession(session.Destination(), nil)
	require.Error(t, err)
	requireNetDBCleaners(t, before+1)

	sm.StopAll()
	session.Stop()
	requireNetDBCleaners(t, before)
}

// TestSessionStop_WritesNoFiles verifies that closing a session leaves no trace
// on disk, which could link sessions to each other.
func TestSessionStop_WritesNoFiles(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	session, err := NewSession(1, nil, nil)
	require.NoError(t, err)
	session.Stop()

	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, files)
}
