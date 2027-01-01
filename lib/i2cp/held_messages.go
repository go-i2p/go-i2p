package i2cp

import "time"

const (
	// tunnelWait is how long a message waits for the tunnels of its session.
	tunnelWait = 30 * time.Second
	// tunnelWaitInterval is how often a waiting message looks for them.
	tunnelWaitInterval = 50 * time.Millisecond
	// maxHeldMessages is how many messages of a session may wait.
	maxHeldMessages = 256
)

// awaitTunnels holds a message until the session can send it and be answered.
// Clients send as soon as they have a session, which is before its first tunnels
// are built. They notice a lost message only after seconds. The wait counts from
// queuedAt, as messages that were sent earlier may have waited too. expirationMs is
// when the message expires, or 0.
func (s *Session) awaitTunnels(queuedAt time.Time, expirationMs uint64) {
	if s.canConverse() {
		return
	}
	defer s.held.Add(-1)
	if s.held.Add(1) > maxHeldMessages {
		return
	}
	wait := time.Until(queuedAt.Add(tunnelWait))
	if expirationMs != 0 {
		wait = min(wait, time.Until(time.UnixMilli(int64(expirationMs))))
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	check := time.NewTicker(tunnelWaitInterval)
	defer check.Stop()
	for !s.canConverse() {
		select {
		case <-check.C:
		case <-deadline.C:
			return
		case <-s.stopCh:
			return
		}
	}
}

// canConverse reports whether waiting for tunnels is over: there is one to send
// through, and a LeaseSet for the answers. Not every client creates a LeaseSet, so
// only new sessions wait for that.
func (s *Session) canConverse() bool {
	outbound := s.OutboundPool()
	if outbound == nil {
		return true
	}
	if len(outbound.UsableTunnels()) == 0 {
		return false
	}
	return s.InboundPool() == nil || len(s.CurrentLeaseSet()) > 0 || time.Since(s.createdAt) >= tunnelWait
}
