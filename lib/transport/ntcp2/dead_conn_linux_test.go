//go:build linux

package ntcp2

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/go-i2p/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/transport"
)

func onSocket(t *testing.T, conn net.Conn, f func(fd int) error) {
	t.Helper()
	tcp := tcpConnOf(conn)
	require.NotNil(t, tcp)
	raw, err := tcp.SyscallConn()
	require.NoError(t, err)
	var optErr error
	require.NoError(t, raw.Control(func(fd uintptr) { optErr = f(int(fd)) }))
	require.NoError(t, optErr)
}

func tcpOption(t *testing.T, conn net.Conn, option int) (value int) {
	t.Helper()
	onSocket(t, conn, func(fd int) (err error) {
		value, err = syscall.GetsockoptInt(fd, syscall.IPPROTO_TCP, option)
		return err
	})
	return value
}

// TestNewSession_LimitsUnackedData verifies that dialed and accepted sessions
// notice a dead connection, and that one lost keepalive probe does not end them.
func TestNewSession_LimitsUnackedData(t *testing.T) {
	dialed, accepted := wireHandshakePair(t)
	inbound := transport.NewTrackedConn(&trackedConn{Conn: accepted, onClose: func() {}}, nil)

	for _, conn := range []net.Conn{dialed, inbound} {
		session := NewNTCP2SessionDeferred(conn, context.Background(), logger.WithField("test", t.Name()))
		t.Cleanup(func() { _ = session.Close() })
		assert.Equal(t, int(unackedTimeout.Milliseconds()), tcpOption(t, conn, tcpUserTimeout))
		assert.Equal(t, 1, tcpOption(t, conn, syscall.TCP_KEEPINTVL))
	}
}

// TestSession_ClosesWhenPeerVanishes verifies that a session ends when its peer
// stops acknowledging without closing the connection.
func TestSession_ClosesWhenPeerVanishes(t *testing.T) {
	dialed, accepted := wireHandshakePair(t)
	session := NewNTCP2Session(dialed, context.Background(), logger.WithField("test", t.Name()))
	t.Cleanup(func() { _ = session.Close() })
	require.NoError(t, limitUnacked(dialed, time.Second))

	// A filter that accepts no bytes drops all segments before TCP sees them.
	onSocket(t, accepted, func(fd int) error {
		return syscall.AttachLsf(fd, []syscall.SockFilter{*syscall.LsfStmt(syscall.BPF_RET|syscall.BPF_K, 0)})
	})
	require.NoError(t, session.QueueSendI2NP(i2np.NewDataMessage([]byte("lost"))))

	waitUntil(t, 30*time.Second, "the session to end", func() bool { return !session.IsAlive() })
}
