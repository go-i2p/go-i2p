package ntcp2

import (
	"net"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/transport"
	"github.com/go-i2p/go-noise/ntcp2"
	"github.com/samber/oops"
)

const (
	// peerGoneAfter is how long a peer may leave data unanswered before its
	// connection is closed. Linux on its own keeps trying for more than ten minutes.
	peerGoneAfter = 45 * time.Second

	// peerGoneRetries is how many repeats must also have gone unanswered. It
	// gives slow links, which repeat less often, more time.
	peerGoneRetries = 5

	// replaceSilentAfter is how long a session must have received nothing before
	// a new connection from the same peer replaces it.
	replaceSilentAfter = 10 * time.Second
)

// peerGone reports whether the peer stopped answering for good. Idle maintenance
// asks regularly, because the time counts from the first unanswered repeat it
// saw: after a quiet period the last answer is old without anything being wrong.
func (s *NTCP2Session) peerGone(now time.Time) bool {
	retries, silence := s.unanswered()
	if retries == 0 {
		s.unansweredSince = time.Time{}
		return false
	}
	if s.unansweredSince.IsZero() {
		s.unansweredSince = now
	}
	return retries >= peerGoneRetries && min(silence, now.Sub(s.unansweredSince)) >= peerGoneAfter
}

// replaceSilentSession makes room for a new connection from a peer whose current
// session went silent. The peer opens one if it noticed first that the old
// connection is dead.
func (t *NTCP2Transport) replaceSilentSession(peerHash data.Hash) bool {
	entry, _ := t.sessionRegistry.Load(peerHash)
	session, ok := entry.(*NTCP2Session)
	if !ok || durationSinceUnixNano(atomic.LoadInt64(&session.lastRecvUnixNano)) < replaceSilentAfter ||
		!t.sessionRegistry.RemoveIfSession(peerHash, session) {
		return false
	}
	session.setError(oops.Wrapf(syscall.ETIMEDOUT, "replaced by a new connection from the peer"))
	return true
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
