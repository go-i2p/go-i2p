package router

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/session_key"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (h *inboundHarness) buildOutbound(t *testing.T, hops int, replyVia *tunnel.TunnelState) *tunnel.TunnelState {
	t.Helper()
	id, _, err := h.tm.BuildTunnelFromRequest(tunnel.BuildTunnelRequest{
		HopCount: hops, UseShortBuild: true, OurIdentity: h.ourHash,
		ReplyGateway: replyVia.Hops[0], ReplyTunnelID: replyVia.GatewayTunnelID,
	})
	require.NoError(t, err)
	state, ok := h.tm.GetOutboundPool().GetTunnel(id)
	require.True(t, ok)
	require.Eventually(t, func() bool { return state.GetState() == tunnel.TunnelReady },
		5*time.Second, 5*time.Millisecond, "the outbound build must complete")
	return state
}

func (h *inboundHarness) sendThrough(t *testing.T, state *tunnel.TunnelState, payload []byte, to tunnel.DeliveryConfig) {
	t.Helper()
	gw, err := state.CreatorGateway()
	require.NoError(t, err)
	records, err := gw.SendWithDelivery(payload, to)
	require.NoError(t, err)
	hop0, err := h.net.GetSessionByHash(state.Hops[0])
	require.NoError(t, err)
	for _, record := range records {
		var data [i2np.TunnelDataPayloadSize]byte
		copy(data[:], record[tunnel.TunnelIDSize:])
		require.NoError(t, hop0.QueueSendI2NP(i2np.NewTunnelDataMessage(gw.HopReceiveTunnelID(), data)))
	}
}

func statusMessage(t *testing.T, id int) []byte {
	t.Helper()
	msg, err := i2np.NewDeliveryStatusMessage(id, time.Now()).MarshalBinary()
	require.NoError(t, err)
	return msg
}

func expectStatus(t *testing.T, got <-chan int, want int) {
	t.Helper()
	select {
	case id := <-got:
		assert.Equal(t, want, id)
	case <-time.After(2 * time.Second):
		t.Fatal("the message never arrived")
	}
}

func TestE2E_OutboundTunnelEndpointDelivers(t *testing.T) {
	for _, hops := range []int{1, 2, 3} {
		t.Run(string(rune('0'+hops))+"-hop", func(t *testing.T) {
			h := newInboundHarness(t, hops, nil)
			atUs := make(chan int, 1)
			h.us.SetDeliveryStatusHandler(deliveryStatusFunc(func(id int) { atUs <- id }))
			inbound := h.build(t, tunnel.BuildTunnelRequest{HopCount: hops})
			outbound := h.buildOutbound(t, hops, inbound)

			// The two tunnels use the same hops, so with one hop its router is both
			// the endpoint and the gateway the message goes to.
			h.sendThrough(t, outbound, statusMessage(t, 1),
				tunnel.TunnelDelivery(uint32(inbound.GatewayTunnelID), inbound.Hops[0]))
			expectStatus(t, atUs, 1)

			h.sendThrough(t, outbound, statusMessage(t, 2), tunnel.RouterDelivery(h.ourHash))
			expectStatus(t, atUs, 2)

			atEndpoint := make(chan int, 1)
			endpoint := outbound.Hops[hops-1]
			h.net.routers[endpoint].SetDeliveryStatusHandler(deliveryStatusFunc(func(id int) { atEndpoint <- id }))
			h.sendThrough(t, outbound, statusMessage(t, 3), tunnel.RouterDelivery(endpoint))
			expectStatus(t, atEndpoint, 3)
			h.sendThrough(t, outbound, statusMessage(t, 4), tunnel.LocalDelivery())
			expectStatus(t, atEndpoint, 4)
		})
	}
}

func TestRelayGatewayRefusesTunnelData(t *testing.T) {
	h := newInboundHarness(t, 2, nil)
	state := h.build(t, tunnel.BuildTunnelRequest{HopCount: 2})
	var data [i2np.TunnelDataPayloadSize]byte
	err := h.net.routers[state.Hops[0]].ProcessMessage(i2np.NewTunnelDataMessage(state.GatewayTunnelID, data))
	assert.ErrorContains(t, err, "TunnelGateway")
}

type blockingSessionProvider struct{ release chan struct{} }

func (p *blockingSessionProvider) GetSessionByHash(common.Hash) (i2np.I2NPTransportSession, error) {
	<-p.release
	return &inboundNetSession{}, assert.AnError
}

func TestRelayForwarderDoesNotWaitForDials(t *testing.T) {
	provider := &blockingSessionProvider{release: make(chan struct{})}
	defer close(provider.release)
	handler := NewInboundMessageHandler(nil)
	handler.SetSessionProvider(provider)
	forwarder := newRelayForwarder(handler, i2np.NewMessageProcessor(), common.Hash{1})

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2*maxRelayDeliveries; i++ {
			_ = forwarder.ForwardToRouter(common.Hash{2}, statusMessage(t, i))
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("forwarding blocked on a dial")
	}
	assert.Len(t, forwarder.slots, maxRelayDeliveries)
}

func TestRegisterParticipantRoles(t *testing.T) {
	register := func(pm *tunnel.ParticipantManager, id tunnel.TunnelID, flag int) error {
		return pm.RegisterParticipant(id, common.Hash{}, time.Now().Add(time.Minute),
			session_key.SessionKey{1}, session_key.SessionKey{2}, common.Hash{3}, 4, flag)
	}
	pm := tunnel.NewManager()
	defer pm.Stop()

	assert.Error(t, register(pm, 1, tunnel.FlagIBGW|tunnel.FlagOBEP), "both ends at once")
	assert.Error(t, register(pm, 2, tunnel.FlagOBEP), "nowhere to deliver")
	assert.Zero(t, pm.ParticipantCount())

	handler := NewInboundMessageHandler(nil)
	pm.SetEndpointDelivery(handler.createControlPlaneHandler, newRelayForwarder(handler, nil, common.Hash{}))
	require.NoError(t, register(pm, 3, tunnel.FlagIBGW))
	require.NoError(t, register(pm, 4, tunnel.FlagOBEP))
	require.NoError(t, register(pm, 5, 0))
	assert.True(t, pm.GetParticipant(3).IsGateway())
	assert.True(t, pm.GetParticipant(4).IsEndpoint())
	middle := pm.GetParticipant(5)
	assert.False(t, middle.IsGateway() || middle.IsEndpoint())
}
