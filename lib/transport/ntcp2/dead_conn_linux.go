//go:build linux

package ntcp2

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// unansweredData returns how often the system repeated the oldest unacknowledged
// data of conn in a row, and how long ago the peer last acknowledged anything.
func unansweredData(conn net.Conn) (retries int, silence time.Duration) {
	tcp := tcpConnOf(conn)
	if tcp == nil {
		return 0, 0
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return 0, 0
	}
	var info *unix.TCPInfo
	_ = raw.Control(func(fd uintptr) {
		info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	})
	if info == nil || info.Unacked == 0 {
		return 0, 0
	}
	return int(info.Backoff), time.Duration(info.Last_ack_recv) * time.Millisecond
}
