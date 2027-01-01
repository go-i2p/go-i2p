//go:build linux

package ntcp2

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// unansweredData returns how often in a row the system tried to get waiting data
// of conn to the peer without success, and how long ago the peer last
// acknowledged anything.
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
	return unansweredIn(info)
}

// unansweredIn reads the result of [unansweredData] from info. Unacked doesn't
// matter: it stays 0 if the system can't send at all, for example because the
// address of the connection is gone.
func unansweredIn(info *unix.TCPInfo) (retries int, silence time.Duration) {
	if info == nil || info.Backoff == 0 {
		return 0, 0
	}
	return int(info.Backoff), time.Duration(info.Last_ack_recv) * time.Millisecond
}
