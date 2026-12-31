package i2cp

import (
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/tunnel"
)

const (
	// minPathAckTimeout and maxPathAckTimeout limit how long to wait for an
	// acknowledgement before a path is given up. i2pd takes about 8 seconds to
	// answer, Java I2P and go-i2p about 2.
	minPathAckTimeout = 8 * time.Second
	maxPathAckTimeout = 15 * time.Second
	// pathAckInterval is how long an acknowledged path is used before the
	// destination is asked to acknowledge a message again.
	pathAckInterval = 3 * time.Second
	// pathAckRepeat is how often a destination is asked while its acknowledgement
	// for the path in use is awaited.
	pathAckRepeat = 500 * time.Millisecond
	// minPathAckWait is the least time to wait for an acknowledgement before
	// other paths are tried too. A SYN is repeated after 3 seconds, which should
	// already go another way.
	minPathAckWait = 2500 * time.Millisecond
	// pathFailureTTL is how long a path that lost messages is avoided.
	pathFailureTTL = 10 * time.Minute
	// pathIdleTTL is when the path to a destination is forgotten.
	pathIdleTTL = 10 * time.Minute
	// leaseExpiryMargin is how long a lease must have left to be chosen while
	// the destination has others.
	leaseExpiryMargin = time.Minute
)

// sendPath is an outbound tunnel of ours together with an inbound tunnel of the
// destination. Two working tunnels may still not work together, when the last
// hop of one cannot reach the gateway of the other.
type sendPath struct {
	outbound tunnel.TunnelID
	gateway  common.Hash
	inbound  uint32
}

func newSendPath(t *tunnel.TunnelState, lease LeaseTarget) sendPath {
	return sendPath{outbound: t.ID, gateway: lease.GatewayHash, inbound: lease.TunnelID}
}

// destinationPath is the path in use to a destination.
type destinationPath struct {
	key      [32]byte               // encryption key of the router we talk to
	leases   []LeaseTarget          // leases of that router
	answered bool                   // whether that router acknowledges messages
	path     sendPath               // path in use, if kept
	kept     bool                   // whether the destination acknowledged a message on path
	ackedAt  time.Time              // last acknowledgement on path
	askedAt  time.Time              // last request on path
	asked    map[sendPath]time.Time // first request on each path since its last acknowledgement
	failed   map[sendPath]time.Time // paths that lost messages
	lastUsed time.Time

	ackTime     time.Duration // average time until an acknowledgement, or zero
	ackVariance time.Duration // how much that time varies
}

// ackTimeout is how long to wait for an acknowledgement.
func (d *destinationPath) ackTimeout() time.Duration {
	if d.ackTime == 0 {
		return maxPathAckTimeout
	}
	return min(max(2*d.ackTime+4*d.ackVariance, minPathAckTimeout), maxPathAckTimeout)
}

// overdue reports whether the acknowledgement for the path in use takes longer than
// usual.
func (d *destinationPath) overdue(now time.Time) bool {
	askedAt, asked := d.asked[d.path]
	return asked && now.Sub(askedAt) >= min(max(d.ackTime+4*d.ackVariance, minPathAckWait), minPathAckTimeout)
}

// measured adds the time that an acknowledgement took to the average, with the
// weights of RFC 6298.
func (d *destinationPath) measured(took time.Duration) {
	if took <= 0 {
		return
	}
	if d.ackTime == 0 {
		d.ackTime, d.ackVariance = took, took/2
		return
	}
	d.ackVariance += ((took - d.ackTime).Abs() - d.ackVariance) / 4
	d.ackTime += (took - d.ackTime) / 8
}

// sendPaths keeps the messages of a session on paths that the destinations
// acknowledge. Until one is acknowledged, and while an acknowledgement is overdue,
// messages are spread over all of them, so that a dead one doesn't lose everything
// sent to a destination.
type sendPaths struct {
	mu    sync.Mutex
	dests map[common.Hash]*destinationPath
}

// sameRouter returns the leases to choose from and the encryption key that goes
// with them. A multihomed destination has several routers, which publish
// different LeaseSets. The one that acknowledges our messages is kept while it
// has live leases, because the others don't know our connections.
func (s *sendPaths) sameRouter(dest common.Hash, key [32]byte, leases []LeaseTarget, now time.Time) ([]LeaseTarget, [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d := s.destination(dest, now)
	d.checkAck(now)
	if d.key != key && d.answered {
		live := slices.DeleteFunc(slices.Clone(d.leases), func(l LeaseTarget) bool { return !l.ExpiresAt.After(now) })
		if len(live) > 0 {
			return live, d.key
		}
	}
	if d.key != key {
		d.key, d.answered = key, false
		clear(d.asked)
		clear(d.failed)
		d.ackTime, d.ackVariance = 0, 0
	}
	d.leases = leases
	return leases, key
}

// checkAck gives up the paths on which an acknowledgement is overdue.
func (d *destinationPath) checkAck(now time.Time) {
	for path, askedAt := range d.asked {
		if now.Sub(askedAt) < d.ackTimeout() {
			continue
		}
		delete(d.asked, path)
		d.failed[path] = now
		if d.path == path {
			d.kept = false
		}
		if !d.kept {
			d.answered = false
		}
	}
}

// choose returns the tunnel and lease for the next message to dest, and whether
// dest should acknowledge it. Neither list may be empty.
func (s *sendPaths) choose(dest common.Hash, tunnels []*tunnel.TunnelState, leases []LeaseTarget, now time.Time) (*tunnel.TunnelState, LeaseTarget, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d := s.destination(dest, now)
	d.checkAck(now)
	if d.kept {
		for _, t := range tunnels {
			for _, lease := range leases {
				if newSendPath(t, lease) != d.path {
					continue
				}
				if d.overdue(now) {
					t, lease = d.pick(tunnels, leases, now)
					return t, lease, true
				}
				return t, lease, now.Sub(d.ackedAt) >= pathAckInterval && now.Sub(d.askedAt) >= pathAckRepeat
			}
		}
	}
	d.kept = false
	t, lease := d.pick(tunnels, leases, now)
	return t, lease, true
}

// pick returns a random path that has not failed, or any if all have.
func (d *destinationPath) pick(tunnels []*tunnel.TunnelState, leases []LeaseTarget, now time.Time) (*tunnel.TunnelState, LeaseTarget) {
	type candidate struct {
		tunnel *tunnel.TunnelState
		lease  LeaseTarget
	}
	var lasting, expiring []candidate
	for _, t := range tunnels {
		for _, lease := range leases {
			if _, failed := d.failed[newSendPath(t, lease)]; failed {
				continue
			}
			if lease.ExpiresAt.Sub(now) > leaseExpiryMargin {
				lasting = append(lasting, candidate{t, lease})
			} else {
				expiring = append(expiring, candidate{t, lease})
			}
		}
	}
	for _, candidates := range [][]candidate{lasting, expiring} {
		if len(candidates) > 0 {
			c := candidates[rand.IntN(len(candidates))]
			return c.tunnel, c.lease
		}
	}
	return tunnels[rand.IntN(len(tunnels))], leases[rand.IntN(len(leases))]
}

// destination returns the state for dest and drops what is outdated.
func (s *sendPaths) destination(dest common.Hash, now time.Time) *destinationPath {
	d := s.dests[dest]
	if d == nil {
		for hash, other := range s.dests {
			if now.Sub(other.lastUsed) > pathIdleTTL {
				delete(s.dests, hash)
			}
		}
		if s.dests == nil {
			s.dests = make(map[common.Hash]*destinationPath)
		}
		d = &destinationPath{asked: make(map[sendPath]time.Time), failed: make(map[sendPath]time.Time)}
		s.dests[dest] = d
	}
	for path, at := range d.failed {
		if now.Sub(at) > pathFailureTTL {
			delete(d.failed, path)
		}
	}
	d.lastUsed = now
	return d
}

// sent records whether dest was asked to acknowledge a message sent on path.
func (s *sendPaths) sent(dest common.Hash, path sendPath, ackRequested bool, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d := s.dests[dest]
	if d == nil || !ackRequested {
		return
	}
	if _, asked := d.asked[path]; !asked {
		d.asked[path] = now
	}
	if d.path == path {
		d.askedAt = now
	}
}

// acked records that dest received a message sent on path at sentAt. The first path
// that is acknowledged is used from then on, until its own acknowledgement is
// overdue and another path is acknowledged.
func (s *sendPaths) acked(dest common.Hash, path sendPath, sentAt, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d := s.dests[dest]
	if d == nil {
		return
	}
	_, asked := d.asked[path]
	_, failed := d.failed[path]
	if (!d.kept || d.overdue(now)) && (asked || failed) {
		d.path, d.kept = path, true
	}
	d.measured(now.Sub(sentAt))
	delete(d.asked, path)
	delete(d.failed, path)
	if d.kept && d.path == path {
		d.ackedAt, d.answered = now, true
	}
}
