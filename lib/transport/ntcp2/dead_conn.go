package ntcp2

import (
	"net"
	"time"

	"github.com/go-i2p/go-i2p/lib/transport"
	"github.com/go-i2p/go-noise/ntcp2"
	"github.com/samber/oops"
)

// unackedTimeout is how long a peer may leave data unacknowledged before its
// connection is closed. Linux on its own keeps trying for more than ten minutes.
const unackedTimeout = 30 * time.Second

// limitUnacked applies timeout to conn on systems that need it.
func limitUnacked(conn net.Conn, timeout time.Duration) error {
	tcp := tcpConnOf(conn)
	if tcp == nil {
		return nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return oops.Wrapf(err, "accessing the socket")
	}
	var optErr error
	if err := raw.Control(func(fd uintptr) { optErr = setUnackedTimeout(fd, timeout) }); err != nil {
		return oops.Wrapf(err, "accessing the socket")
	}
	return oops.Wrapf(optErr, "setting the socket options")
}

// tcpConnOf returns the TCP connection that carries conn, or nil.
func tcpConnOf(conn net.Conn) *net.TCPConn {
	for {
		switch c := conn.(type) {
		case *net.TCPConn:
			return c
		case *transport.TrackedConn:
			conn = c.Conn
		case *trackedConn:
			conn = c.Conn
		case *ntcp2.Conn:
			conn = c.UnderlyingConn().Underlying()
		case interface{ Unwrap() net.Conn }:
			conn = c.Unwrap()
		default:
			return nil
		}
	}
}
