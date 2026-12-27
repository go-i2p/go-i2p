package ssu2

import (
	"time"

	"github.com/go-i2p/common/data"
	ssu2noise "github.com/go-i2p/go-noise/ssu2"
)

// The idle limits Java I2P uses for SSU2 sessions.
const (
	idleCheckInterval   = 25 * time.Second
	minIdleTimeout      = 165 * time.Second
	maxIdleTimeout      = 20 * time.Minute
	idleTimeoutIncrease = 15 * time.Second
	idleTimeoutDecrease = 45 * time.Second

	// idleCapacityPercent is how full the pool may get before the timeout shrinks.
	idleCapacityPercent = 33

	// evictIdleTime is how long a session must be idle before a new outbound
	// session may take its place in a full pool.
	evictIdleTime = 15 * time.Second
)

// closeIdleSessions closes unused sessions until the transport shuts down. The
// fuller the pool, the sooner they go.
func (t *SSU2Transport) closeIdleSessions() {
	defer t.wg.Done()
	ticker := time.NewTicker(idleCheckInterval)
	defer ticker.Stop()

	timeout := maxIdleTimeout
	for {
		select {
		case <-ticker.C:
			timeout = t.nextIdleTimeout(timeout)
			t.closeSessionsIdleFor(timeout)
		case <-t.ctx.Done():
			return
		}
	}
}

func (t *SSU2Transport) nextIdleTimeout(timeout time.Duration) time.Duration {
	if int(t.GetSessionCount())*100 < t.config.Load().GetMaxSessions()*idleCapacityPercent {
		return min(timeout+idleTimeoutIncrease, maxIdleTimeout)
	}
	return max(timeout-idleTimeoutDecrease, minIdleTimeout)
}

func (t *SSU2Transport) closeSessionsIdleFor(timeout time.Duration) {
	now := time.Now()
	closed := 0
	t.rangeEvictable(func(hash data.Hash, session *SSU2Session) {
		if session.idleFor(now) > timeout {
			t.closeIdleSession(hash, session)
			closed++
		}
	})
	if closed > 0 {
		t.logger.WithFields(map[string]interface{}{
			"idle_timeout": timeout.String(),
			"closed":       closed,
		}).Info("Closed idle SSU2 sessions")
	}
}

// reserveOutboundSlot reserves a slot for a session we need, closing the idlest
// one if the pool is full.
func (t *SSU2Transport) reserveOutboundSlot() error {
	err := t.checkSessionLimit()
	if err != nil && t.closeIdlestSession() {
		err = t.checkSessionLimit()
	}
	return err
}

// closeIdlestSession closes the session that has been idle the longest, and
// returns false if every session was used within the last evictIdleTime.
func (t *SSU2Transport) closeIdlestSession() bool {
	now := time.Now()
	idlest := evictIdleTime
	var victim *SSU2Session
	var victimHash data.Hash
	t.rangeEvictable(func(hash data.Hash, session *SSU2Session) {
		if idle := session.idleFor(now); idle > idlest {
			victim, victimHash, idlest = session, hash, idle
		}
	})
	if victim == nil {
		return false
	}
	t.closeIdleSession(victimHash, victim)
	return true
}

// rangeEvictable calls fn for every open session except those to our
// introducers, which have to stay open for other routers to reach us.
func (t *SSU2Transport) rangeEvictable(fn func(data.Hash, *SSU2Session)) {
	introducers := make(map[string]bool)
	for _, introducer := range t.GetIntroducers() {
		if introducer.Addr != nil {
			introducers[introducer.Addr.String()] = true
		}
	}
	t.sessionRegistry.RangeWithHash(func(hash data.Hash, value interface{}) bool {
		session, ok := value.(*SSU2Session)
		if !ok || !session.IsAlive() || session.SendQueueSize() > 0 {
			return true
		}
		if addr := session.RemoteUDPAddr(); addr == nil || !introducers[addr.String()] {
			fn(hash, session)
		}
		return true
	})
}

// closeIdleSession frees the session's slot at once. Closing takes longer, as it
// waits for the peer's answer.
func (t *SSU2Transport) closeIdleSession(hash data.Hash, session *SSU2Session) {
	session.Cancel()
	t.removeSession(hash, session)
	safeGo("SSU2Transport.closeIdleSession", func() {
		_ = session.CloseWithReason(ssu2noise.TerminationIdleTimeout)
	})
}
