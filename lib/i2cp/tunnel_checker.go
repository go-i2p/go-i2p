package i2cp

import (
	"sort"
	"sync"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/crypto/rand"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

const (
	tunnelCheckInterval = 15 * time.Second
	tunnelCheckTimeout  = 10 * time.Second

	// maxTunnelCheckFailures is how many checks in a row a tunnel may fail.
	maxTunnelCheckFailures = 2

	// tunnelCheckMaxAge leaves out tunnels that are about to expire anyway.
	tunnelCheckMaxAge = 9 * time.Minute

	tunnelCheckTagSize  = 16
	tunnelCheckDataSize = 128
)

// tunnelChecker sends messages out through a session's outbound tunnels and back
// in through its inbound ones, and removes the tunnels that lose them. A tunnel
// can be built successfully and still carry nothing, or stop working later, and
// neither shows otherwise.
//
// The messages are random bytes in a garlic message, so the routers on the way
// cannot tell them from the client's traffic.
type tunnelChecker struct {
	inbound, outbound func() *tunnel.Pool
	send              func(out *tunnel.TunnelState, msg i2np.Message, in LeaseTarget) error
	removed           func(hops []common.Hash)
	timeout           time.Duration

	round    int
	failures map[*tunnel.TunnelState]int
	working  map[*tunnel.TunnelState]bool

	mu      sync.Mutex
	pending map[[tunnelCheckTagSize]byte]chan struct{}
}

type tunnelPair struct{ in, out *tunnel.TunnelState }

func newTunnelChecker(inbound, outbound func() *tunnel.Pool) *tunnelChecker {
	return &tunnelChecker{
		inbound:  inbound,
		outbound: outbound,
		timeout:  tunnelCheckTimeout,
		failures: make(map[*tunnel.TunnelState]int),
		working:  make(map[*tunnel.TunnelState]bool),
		pending:  make(map[[tunnelCheckTagSize]byte]chan struct{}),
	}
}

// arrived reports whether msg is one of our checks, and completes it.
func (c *tunnelChecker) arrived(msg []byte) bool {
	if len(msg) < tunnelCheckTagSize {
		return false
	}
	tag := [tunnelCheckTagSize]byte(msg[len(msg)-tunnelCheckTagSize:])
	c.mu.Lock()
	defer c.mu.Unlock()
	done, ok := c.pending[tag]
	if ok {
		close(done)
		delete(c.pending, tag)
	}
	return ok
}

// checkRound checks every tunnel once: all inbound ones together with the same
// outbound tunnel, and the other way around. A failure only counts against a
// tunnel if its partner carried another message in the same round.
func (c *tunnelChecker) checkRound(stop <-chan struct{}) {
	in, out := checkableTunnels(c.inbound()), checkableTunnels(c.outbound())
	c.forgetExcept(in, out)
	if len(in) == 0 || len(out) == 0 {
		return
	}
	inPartner := c.partner(in, c.round)
	outPartner := c.partner(out, c.round/len(in))
	c.round++

	var pairs []tunnelPair
	for _, t := range in {
		pairs = append(pairs, tunnelPair{t, outPartner})
	}
	for _, t := range out {
		if t != outPartner {
			pairs = append(pairs, tunnelPair{inPartner, t})
		}
	}

	ok := make([]bool, len(pairs))
	var wg sync.WaitGroup
	for i, pair := range pairs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok[i] = c.check(pair, stop)
		}()
	}
	wg.Wait()
	select {
	case <-stop:
		return
	default:
	}
	c.record(pairs, ok)
}

func (c *tunnelChecker) record(pairs []tunnelPair, ok []bool) {
	passed := make(map[*tunnel.TunnelState]bool)
	for i, pair := range pairs {
		if ok[i] {
			passed[pair.in], passed[pair.out] = true, true
		}
	}
	for t := range passed {
		c.failures[t] = 0
		c.working[t] = true
	}
	for i, pair := range pairs {
		if ok[i] || passed[pair.in] == passed[pair.out] {
			continue
		}
		failed, pool := pair.in, c.inbound()
		if passed[pair.in] {
			failed, pool = pair.out, c.outbound()
		}
		c.working[failed] = false
		if c.failures[failed]++; c.failures[failed] < maxTunnelCheckFailures {
			continue
		}
		log.WithFields(logger.Fields{
			"at":        "i2cp.tunnelChecker.record",
			"tunnelID":  failed.ID,
			"isInbound": failed == pair.in,
			"age":       time.Since(failed.CreatedAt).Round(time.Second).String(),
		}).Info("removing tunnel that does not deliver messages")
		pool.RemoveTunnel(failed.ID)
		if c.removed != nil {
			c.removed(failed.Hops)
		}
	}
}

// partner picks the tunnel the others are checked with: one that worked in the
// last round, or a different one each round until one does.
func (c *tunnelChecker) partner(tunnels []*tunnel.TunnelState, round int) *tunnel.TunnelState {
	for i := range tunnels {
		if t := tunnels[(round+i)%len(tunnels)]; c.working[t] {
			return t
		}
	}
	return tunnels[round%len(tunnels)]
}

func (c *tunnelChecker) forgetExcept(in, out []*tunnel.TunnelState) {
	current := make(map[*tunnel.TunnelState]bool)
	for _, t := range append(append([]*tunnel.TunnelState{}, in...), out...) {
		current[t] = true
	}
	for t := range c.working {
		if !current[t] {
			delete(c.working, t)
		}
	}
	for t := range c.failures {
		if !current[t] {
			delete(c.failures, t)
		}
	}
}

// check sends one message through a pair of tunnels and waits for it.
func (c *tunnelChecker) check(pair tunnelPair, stop <-chan struct{}) bool {
	msg, tag, err := newTunnelCheckMessage()
	if err != nil {
		return false
	}
	done := make(chan struct{})
	c.mu.Lock()
	c.pending[tag] = done
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, tag)
		c.mu.Unlock()
	}()

	target := LeaseTarget{GatewayHash: pair.in.Hops[0], TunnelID: uint32(pair.in.ID)}
	if err := c.send(pair.out, msg, target); err != nil {
		return false
	}
	timeout := time.NewTimer(c.timeout)
	defer timeout.Stop()
	select {
	case <-done:
		return true
	case <-timeout.C:
	case <-stop:
	}
	return false
}

func newTunnelCheckMessage() (i2np.Message, [tunnelCheckTagSize]byte, error) {
	var tag [tunnelCheckTagSize]byte
	data := make([]byte, tunnelCheckDataSize)
	if _, err := rand.Read(data); err != nil {
		return nil, tag, oops.Wrapf(err, "failed to generate tunnel check")
	}
	copy(tag[:], data[len(data)-tunnelCheckTagSize:])
	msg, err := i2np.WrapInGarlicMessage(data)
	return msg, tag, err
}

func checkableTunnels(pool *tunnel.Pool) []*tunnel.TunnelState {
	if pool == nil {
		return nil
	}
	var tunnels []*tunnel.TunnelState
	for _, t := range pool.GetActiveTunnels() {
		if len(t.Hops) > 0 && t.Hops[0] != (common.Hash{}) && time.Since(t.CreatedAt) < tunnelCheckMaxAge {
			tunnels = append(tunnels, t)
		}
	}
	sort.Slice(tunnels, func(i, j int) bool { return tunnels[i].ID < tunnels[j].ID })
	return tunnels
}

// TunnelCheckArrived reports whether a message received through one of the
// session's inbound tunnels is a tunnel check rather than one for the client.
func (s *Session) TunnelCheckArrived(msg []byte) bool {
	return s.tunnelChecker != nil && s.tunnelChecker.arrived(msg)
}

// checkTunnels keeps checking the session's tunnels until it or the server stops.
func (s *Server) checkTunnels(session *Session) {
	if s.messageRouter == nil || session.tunnelChecker == nil {
		return
	}
	session.tunnelChecker.send = s.messageRouter.SendThroughTunnel
	s.mu.RLock()
	if builder, ok := s.tunnelBuilder.(interface{ RecordDeadTunnel(hops []common.Hash) }); ok {
		session.tunnelChecker.removed = builder.RecordDeadTunnel
	}
	s.mu.RUnlock()
	ticker := time.NewTicker(tunnelCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-session.stopCh:
			return
		case <-ticker.C:
			session.tunnelChecker.checkRound(session.stopCh)
		}
	}
}
