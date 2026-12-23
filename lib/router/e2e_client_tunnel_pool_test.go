package router

import (
	"sync"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/i2cp"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/samber/oops"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type loopbackNetwork struct {
	mu      sync.RWMutex
	routers map[common.Hash]*i2np.MessageProcessor
	wg      sync.WaitGroup
}

type loopbackSession struct {
	net *loopbackNetwork
	to  *i2np.MessageProcessor
}

func (n *loopbackNetwork) GetSessionByHash(h common.Hash) (i2np.I2NPTransportSession, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	p, ok := n.routers[h]
	if !ok {
		return nil, oops.Errorf("no route to %x", h[:4])
	}
	return &loopbackSession{net: n, to: p}, nil
}

func (n *loopbackNetwork) add(h common.Hash, p *i2np.MessageProcessor) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.routers[h] = p
}

// Delivery is delayed because a build is only registered after its send returns.
func (s *loopbackSession) QueueSendI2NP(msg i2np.Message) error {
	s.net.wg.Add(1)
	time.AfterFunc(5*time.Millisecond, func() {
		defer s.net.wg.Done()
		_ = s.to.ProcessMessage(msg)
	})
	return nil
}

func (s *loopbackSession) SendQueueSize() int { return 0 }

type excludingSelector struct{ peers []router_info.RouterInfo }

func (s *excludingSelector) SelectPeers(count int, exclude []common.Hash) ([]router_info.RouterInfo, error) {
	skip := make(map[common.Hash]bool, len(exclude))
	for _, h := range exclude {
		skip[h] = true
	}
	out := make([]router_info.RouterInfo, 0, count)
	for _, ri := range s.peers {
		if h, err := ri.IdentHash(); err == nil && !skip[h] && len(out) < count {
			out = append(out, ri)
		}
	}
	if len(out) < count {
		return nil, oops.Errorf("only %d of %d peers available", len(out), count)
	}
	return out, nil
}

type clientTunnelHarness struct {
	tm      *i2np.TunnelManager
	server  *i2cp.Server
	inbound *InboundMessageHandler
	sel     *excludingSelector
	ourHash common.Hash
}

func newClientTunnelHarness(t *testing.T, hops int) *clientTunnelHarness {
	t.Helper()
	network := &loopbackNetwork{routers: make(map[common.Hash]*i2np.MessageProcessor)}
	forwarder := &transportBuildReplyForwarder{sessionProvider: network}
	h := &clientTunnelHarness{sel: &excludingSelector{}, ourHash: common.Hash{0xC0, 0xFF, 0xEE}}

	for i := 0; i < hops; i++ {
		ri, key := testutil.CreateSignedTestRouterInfoAndEncryptionKey(t)
		hash, err := ri.IdentHash()
		require.NoError(t, err)
		participants := tunnel.NewManager()
		t.Cleanup(participants.Stop)

		hop := i2np.NewMessageProcessor()
		hop.SetOurRouterHash(hash)
		hop.SetOurPrivateKey(key)
		handler := NewInboundMessageHandler(nil)
		participants.SetEndpointDelivery(handler.createControlPlaneHandler, newRelayForwarder(handler, hop, hash))
		hop.SetParticipantManager(participants)
		hop.SetBuildReplyForwarder(forwarder)
		network.add(hash, hop)
		h.sel.peers = append(h.sel.peers, *ri)
	}

	h.tm = i2np.NewTunnelManager(h.sel)
	h.tm.SetSessionProvider(network)
	h.tm.SetOurRouterHash(h.ourHash)

	server, err := i2cp.NewServer(&i2cp.ServerConfig{ListenAddr: "127.0.0.1:0", Network: "tcp", MaxSessions: 10})
	require.NoError(t, err)
	server.SetRouterHash(h.ourHash)
	server.SetTunnelBuilder(h.tm)
	h.server = server
	h.inbound = NewInboundMessageHandler(server.SessionManager())
	h.tm.SetInboundHandler(h.inbound)

	us := i2np.NewMessageProcessor()
	us.SetOurRouterHash(h.ourHash)
	transit := tunnel.NewManager()
	t.Cleanup(transit.Stop)
	us.SetParticipantManager(transit)
	us.SetBuildReplyProcessor(h.tm)
	us.SetTunnelDataHandler(h.inbound)
	h.inbound.SetProcessor(us)
	us.SetTunnelGatewayHandler(&tunnelGatewayDispatcher{
		inboundPool: h.tm.GetInboundPool(),
		localDeliver: func(_ tunnel.TunnelID, payload []byte) error {
			inner := &i2np.BaseI2NPMessage{}
			if err := inner.UnmarshalBinary(payload); err != nil {
				return err
			}
			return us.ProcessMessage(inner)
		},
	})
	network.add(h.ourHash, us)

	t.Cleanup(func() {
		server.SessionManager().StopAll()
		h.tm.Stop()
		network.wg.Wait()
	})

	_, _, err = h.tm.BuildTunnelFromRequest(tunnel.BuildTunnelRequest{
		IsInbound: true, OurIdentity: h.ourHash, ReplyGateway: h.ourHash, UseShortBuild: true,
	})
	require.NoError(t, err)
	return h
}

func (h *clientTunnelHarness) openSession(t *testing.T, configure func(*i2cp.SessionConfig)) *i2cp.Session {
	t.Helper()
	cfg := i2cp.DefaultSessionConfig()
	cfg.InboundTunnelCount, cfg.OutboundTunnelCount = 2, 2
	if configure != nil {
		configure(cfg)
	}
	session, err := h.server.SessionManager().CreateSession(nil, cfg)
	require.NoError(t, err)
	h.server.SetPeerSelector(h.sel) // creates the pools
	require.NotNil(t, session.InboundPool())
	require.NotNil(t, session.OutboundPool())
	return session
}

func activeCount(p *tunnel.Pool) int { return len(p.GetActiveTunnels()) }

func TestClientTunnels_ReachTheirSession(t *testing.T) {
	h := newClientTunnelHarness(t, 16)
	started := time.Now()
	session := h.openSession(t, nil)

	ready := func() bool {
		return activeCount(session.InboundPool()) >= 2 && activeCount(session.OutboundPool()) >= 2
	}
	deadline := time.Now().Add(10 * time.Second)
	for !ready() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	exploratoryIn := h.tm.GetInboundPool().GetPoolStats().Total - 1 // minus our reply tunnel
	exploratoryOut := h.tm.GetOutboundPool().GetPoolStats().Total
	t.Logf("after %s: session in=%d out=%d, client tunnels in exploratory pools in=%d out=%d",
		time.Since(started).Round(10*time.Millisecond), activeCount(session.InboundPool()),
		activeCount(session.OutboundPool()), exploratoryIn, exploratoryOut)

	assert.True(t, ready(), "the session must receive the tunnels built for it")
	assert.Zero(t, exploratoryIn, "client inbound tunnels must not enter the exploratory pool")
	assert.Zero(t, exploratoryOut, "client outbound tunnels must not enter the exploratory pool")
}

func TestClientTunnels_OutboundRebuildsOnceInboundIsUp(t *testing.T) {
	h := newClientTunnelHarness(t, 16)
	session := h.openSession(t, nil)
	in, out := session.InboundPool(), session.OutboundPool()
	require.Eventually(t, func() bool { return activeCount(in) >= 2 && activeCount(out) >= 2 },
		10*time.Second, 10*time.Millisecond)

	for _, tun := range out.GetActiveTunnels() {
		out.RemoveTunnel(tun.ID)
	}
	require.Zero(t, activeCount(out))
	out.ResetBuildFailures() // skip the pause between build rounds
	out.RunMaintenanceNow()
	assert.Eventually(t, func() bool { return activeCount(out) >= 2 }, 5*time.Second, 10*time.Millisecond,
		"replies to outbound rebuilds must come back through a router tunnel")
}

func TestClientTunnels_SessionsDoNotShare(t *testing.T) {
	h := newClientTunnelHarness(t, 16)
	a, b := h.openSession(t, nil), h.openSession(t, nil)
	for _, s := range []*i2cp.Session{a, b} {
		require.Eventually(t, func() bool {
			return activeCount(s.InboundPool()) >= 2 && activeCount(s.OutboundPool()) >= 2
		}, 10*time.Second, 10*time.Millisecond)
	}
	for _, tun := range a.InboundPool().GetActiveTunnels() {
		_, shared := b.InboundPool().GetTunnel(tun.ID)
		assert.False(t, shared, "tunnel %d is in both sessions", tun.ID)
	}
}

func TestClientTunnels_ZeroHopInbound(t *testing.T) {
	h := newClientTunnelHarness(t, 8)
	session := h.openSession(t, func(c *i2cp.SessionConfig) { c.InboundTunnelLength = 0 })
	require.Eventually(t, func() bool { return activeCount(session.InboundPool()) >= 2 },
		10*time.Second, 10*time.Millisecond)

	for _, tun := range session.InboundPool().GetActiveTunnels() {
		require.Eventually(t, func() bool {
			entry, ok := h.inbound.lookupTunnelEntry(tun.ID)
			return ok && entry.sessionID == session.ID()
		}, time.Second, 5*time.Millisecond, "tunnel %d must deliver to its session", tun.ID)
	}
}
