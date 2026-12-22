package router

import (
	"context"
	"sync"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/crypto/types"
	"github.com/go-i2p/go-i2p/lib/i2cp"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/samber/oops"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type inboundNet struct {
	mu      sync.RWMutex
	routers map[common.Hash]*i2np.MessageProcessor
	wg      sync.WaitGroup
}

type inboundNetSession struct {
	net *inboundNet
	to  *i2np.MessageProcessor
}

func (n *inboundNet) GetSessionByHash(h common.Hash) (i2np.I2NPTransportSession, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	p, ok := n.routers[h]
	if !ok {
		return nil, oops.Errorf("no route to %x", h[:4])
	}
	return &inboundNetSession{net: n, to: p}, nil
}

// Delivery is delayed because a build is only registered after its send returns.
func (s *inboundNetSession) QueueSendI2NP(msg i2np.Message) error {
	s.net.wg.Add(1)
	time.AfterFunc(5*time.Millisecond, func() {
		defer s.net.wg.Done()
		_ = s.to.ProcessMessage(msg)
	})
	return nil
}

func (s *inboundNetSession) SendQueueSize() int { return 0 }

type fixedPeers []router_info.RouterInfo

func (p fixedPeers) SelectPeers(count int, _ []common.Hash) ([]router_info.RouterInfo, error) {
	return p[:count], nil
}

type inboundHarness struct {
	net     *inboundNet
	tm      *i2np.TunnelManager
	inbound *InboundMessageHandler
	us      *i2np.MessageProcessor
	ourHash common.Hash
}

func newInboundHarness(t *testing.T, hops int, sessions *i2cp.SessionManager) *inboundHarness {
	t.Helper()
	h := &inboundHarness{
		net:     &inboundNet{routers: make(map[common.Hash]*i2np.MessageProcessor)},
		ourHash: common.Hash{0xC0, 0xFF, 0xEE},
	}
	newRouter := func(hash common.Hash) (*i2np.MessageProcessor, *InboundMessageHandler) {
		participants := tunnel.NewManager()
		t.Cleanup(participants.Stop)
		p := i2np.NewMessageProcessor()
		p.SetOurRouterHash(hash)
		p.SetParticipantManager(participants)
		p.SetBuildReplyForwarder(&transportBuildReplyForwarder{sessionProvider: h.net})
		handler := NewInboundMessageHandler(sessions)
		handler.SetParticipantManager(participants)
		handler.SetSessionProvider(h.net)
		handler.SetProcessor(p)
		p.SetTunnelDataHandler(handler)
		h.net.routers[hash] = p
		return p, handler
	}

	var peers fixedPeers
	for i := 0; i < hops; i++ {
		ri, key := testutil.CreateSignedTestRouterInfoAndEncryptionKey(t)
		hash, err := ri.IdentHash()
		require.NoError(t, err)
		hop, _ := newRouter(hash)
		hop.SetOurPrivateKey(key)
		peers = append(peers, *ri)
	}

	h.us, h.inbound = newRouter(h.ourHash)
	h.tm = i2np.NewTunnelManager(peers)
	h.tm.SetSessionProvider(h.net)
	h.tm.SetOurRouterHash(h.ourHash)
	h.tm.SetInboundHandler(h.inbound)
	h.us.SetBuildReplyProcessor(h.tm)
	t.Cleanup(func() {
		h.tm.Stop()
		h.net.wg.Wait()
	})
	return h
}

func (h *inboundHarness) build(t *testing.T, req tunnel.BuildTunnelRequest) *tunnel.TunnelState {
	t.Helper()
	req.IsInbound, req.UseShortBuild = true, true
	req.OurIdentity, req.ReplyGateway = h.ourHash, h.ourHash
	id, _, err := h.tm.BuildTunnelFromRequest(req)
	require.NoError(t, err)
	state, ok := h.tm.GetInboundPool().GetTunnel(id)
	require.True(t, ok)
	require.Eventually(t, func() bool { return state.GetState() == tunnel.TunnelReady },
		5*time.Second, 5*time.Millisecond, "the inbound build must complete")
	return state
}

// sendInto plays the inbound gateway: hop 0 gets the unencrypted records and
// adds its layer like any other hop.
func (h *inboundHarness) sendInto(t *testing.T, state *tunnel.TunnelState, payload []byte) {
	t.Helper()
	gw, err := tunnel.NewGateway(state.GatewayTunnelID, &mockTunnelEncryptor{}, state.GatewayTunnelID)
	require.NoError(t, err)
	records, err := gw.SendWithDelivery(payload, tunnel.LocalDelivery())
	require.NoError(t, err)
	hop0, err := h.net.GetSessionByHash(state.Hops[0])
	require.NoError(t, err)
	for _, record := range records {
		var data [i2np.TunnelDataPayloadSize]byte
		copy(data[:], record[tunnel.TunnelIDSize:])
		require.NoError(t, hop0.QueueSendI2NP(i2np.NewTunnelDataMessage(state.GatewayTunnelID, data)))
	}
}

type deliveryStatusFunc func(msgID int)

func (f deliveryStatusFunc) HandleDeliveryStatus(msgID int, _ time.Time) error {
	f(msgID)
	return nil
}

func TestE2E_InboundTunnelCarriesDataToRouter(t *testing.T) {
	for _, hops := range []int{1, 2, 3} {
		t.Run(string(rune('0'+hops))+"-hop", func(t *testing.T) {
			h := newInboundHarness(t, hops, nil)
			got := make(chan int, 1)
			h.us.SetDeliveryStatusHandler(deliveryStatusFunc(func(id int) { got <- id }))
			state := h.build(t, tunnel.BuildTunnelRequest{HopCount: hops})

			msg, err := i2np.NewDeliveryStatusMessage(0x5EED, time.Now()).MarshalBinary()
			require.NoError(t, err)
			h.sendInto(t, state, msg)

			select {
			case id := <-got:
				assert.Equal(t, 0x5EED, id)
			case <-time.After(2 * time.Second):
				t.Fatal("message sent into the inbound tunnel never reached the router")
			}
		})
	}
}

func TestE2E_InboundTunnelCarriesDataToSession(t *testing.T) {
	sessions := i2cp.NewSessionManager()
	session, err := sessions.CreateSession(nil, i2cp.DefaultSessionConfig())
	require.NoError(t, err)
	h := newInboundHarness(t, 3, sessions)
	state := h.build(t, tunnel.BuildTunnelRequest{HopCount: 3, IsClientTunnel: true, ClientSessionID: session.ID()})

	// Larger than one tunnel message, so it is also split and reassembled.
	payload := make([]byte, 3000)
	for i := range payload {
		payload[i] = byte(i)
	}
	key, ok := session.ECIESDecryptionKey()
	require.True(t, ok)
	receiver, err := i2np.NewGarlicSessionManager(key)
	require.NoError(t, err)
	destKey := receiver.GetPublicKey()
	sender, err := i2np.GenerateGarlicSessionManager()
	require.NoError(t, err)
	builder, err := i2np.NewGarlicBuilderWithDefaults()
	require.NoError(t, err)
	require.NoError(t, builder.AddLocalDeliveryClove(i2np.NewDataMessage(payload), 1))
	ciphertext, err := i2np.EncryptGarlicWithBuilder(sender, builder, types.SHA256(destKey[:]), destKey)
	require.NoError(t, err)
	garlic, err := i2np.WrapInGarlicMessage(ciphertext)
	require.NoError(t, err)
	raw, err := garlic.MarshalBinary()
	require.NoError(t, err)
	h.sendInto(t, state, raw)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, session.Stop)
	defer stop()
	received, err := session.ReceiveMessage()
	require.NoError(t, err)
	require.NotNil(t, received, "data sent into the session's inbound tunnel never arrived")
	assert.Equal(t, payload, received.Payload)
}
