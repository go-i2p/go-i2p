//go:build linux

package ntcp2

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/go-i2p/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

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

// dropAllSegments makes the system drop everything that arrives for conn before
// TCP sees it, by expecting MD5 signatures the other side does not send. Unlike
// a socket filter, this needs no privileges on newer kernels.
func dropAllSegments(t *testing.T, conn net.Conn) {
	t.Helper()
	sig := struct {
		family            uint16
		port              uint16
		addr              [4]byte
		_                 [120]byte
		flags, prefixSize uint8
		keySize           uint16
		_                 uint32
		key               [80]byte
	}{family: syscall.AF_INET, keySize: 1}
	copy(sig.addr[:], tcpConnOf(conn).RemoteAddr().(*net.TCPAddr).IP.To4())
	onSocket(t, conn, func(fd int) error {
		option := unsafe.Slice((*byte)(unsafe.Pointer(&sig)), unsafe.Sizeof(sig))
		return syscall.SetsockoptString(fd, syscall.IPPROTO_TCP, syscall.TCP_MD5SIG, string(option))
	})
}

// TestUnansweredData verifies on dialed and accepted connections that only data
// the peer does not acknowledge counts.
func TestUnansweredData(t *testing.T) {
	dialed, accepted := wireHandshakePair(t)
	inbound := transport.NewTrackedConn(&trackedConn{Conn: accepted, onClose: func() {}}, nil)
	var sessions []*NTCP2Session
	for _, conn := range []net.Conn{dialed, inbound} {
		session := NewNTCP2Session(conn, context.Background(), logger.WithField("test", t.Name()))
		t.Cleanup(func() { _ = session.Close() })
		require.NoError(t, session.QueueSendI2NP(i2np.NewDataMessage([]byte("answered"))))
		waitUntil(t, 30*time.Second, "the acknowledgment", func() bool {
			sent, _ := session.GetBandwidthStats()
			retries, silence := session.unanswered()
			return sent > 0 && retries == 0 && silence == 0
		})
		sessions = append(sessions, session)
	}

	dropAllSegments(t, dialed)
	for _, session := range sessions {
		require.NoError(t, session.QueueSendI2NP(i2np.NewDataMessage([]byte("lost"))))
	}
	for _, session := range sessions {
		waitUntil(t, 30*time.Second, "repeats without an answer", func() bool {
			retries, silence := session.unanswered()
			return retries >= 2 && silence > 0
		})
	}
}

// TestUnansweredIn_DataThatCannotBeSent verifies that data counts that never left
// this machine, as after its address changed.
func TestUnansweredIn_DataThatCannotBeSent(t *testing.T) {
	retries, silence := unansweredIn(&unix.TCPInfo{Backoff: 3, Last_ack_recv: 7000})
	assert.Equal(t, 3, retries)
	assert.Equal(t, 7*time.Second, silence)

	retries, silence = unansweredIn(&unix.TCPInfo{Last_ack_recv: 7000})
	assert.Zero(t, retries)
	assert.Zero(t, silence)
}
