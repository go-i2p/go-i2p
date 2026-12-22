// Tests for TunnelGateway (type 19) messages: receiving one for our own inbound
// tunnel, and sending one from an outbound endpoint.

package router

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readyInboundPool builds a pool holding one ready inbound tunnel with retained
// layer keys, mirroring what i2np.TunnelManager.retainLayerKeys writes after a
// successful build. It returns the pool, the tunnel ID, and hop 0's identity hash.
func readyInboundPool(t *testing.T, hopCnt int) (*tunnel.Pool, tunnel.TunnelID, common.Hash) {
	t.Helper()

	layers := make([]tunnel.TunnelLayer, hopCnt)
	for i := 0; i < hopCnt; i++ {
		var lk, ivk [32]byte
		for j := range lk {
			lk[j] = byte(0x10*i + j + 1)
			ivk[j] = byte(0x80 + 0x20*i + j)
		}
		receive := tunnel.TunnelID(0xABCD_0001 + uint32(i))
		layers[i] = tunnel.TunnelLayer{
			LayerKey:      lk,
			IVKey:         ivk,
			ReceiveTunnel: receive,
			NextTunnel:    tunnel.TunnelID(0x1000 + uint32(i)),
		}
	}

	hops := make([]common.Hash, hopCnt)
	for i := range hops {
		hops[i] = common.Hash{byte(0xA0 + i)}
	}

	state := &tunnel.TunnelState{
		ID:              layers[0].ReceiveTunnel,
		GatewayTunnelID: layers[0].ReceiveTunnel,
		Hops:            hops,
		State:           tunnel.TunnelReady,
		CreatedAt:       time.Now(),
		IsInbound:       true,
		GatewayHash:     hops[0],
	}
	state.SetLayers(layers)

	pool := tunnel.NewTunnelPool(nil)
	pool.AddTunnel(state)
	return pool, state.ID, hops[0]
}

// TestTunnelGateway_OwnMultiHopTunnelDeliversLocally checks that a type-19 for
// one of our own tunnels is processed here, and an unknown tunnel is refused.
func TestTunnelGateway_OwnMultiHopTunnelDeliversLocally(t *testing.T) {
	pool, tunnelID, _ := readyInboundPool(t, 3)
	var delivered [][]byte
	dispatcher := &tunnelGatewayDispatcher{
		inboundPool: pool,
		localDeliver: func(_ tunnel.TunnelID, payload []byte) error {
			delivered = append(delivered, payload)
			return nil
		},
	}

	payload := []byte("payload for our own tunnel")
	require.NoError(t, dispatcher.HandleGateway(tunnelID, payload))
	require.Error(t, dispatcher.HandleGateway(tunnel.TunnelID(0xDEAD_BEEF), payload))
	assert.Equal(t, [][]byte{payload}, delivered)
}

// TestEvidence_ForwardToTunnelProducesTunnelGateway proves the endpoint's
// remote-delivery path emits the IBGW wire format (a type-19). This is the
// sender half of the pair.
func TestEvidence_ForwardToTunnelProducesTunnelGateway(t *testing.T) {
	table := make(map[common.Hash]*encapRelay, 1)
	destGW := newEncapRelay(t, "evidence-dest-gw", table)

	var captured *i2np.TunnelGateway
	destGW.onTunnelGateway = func(gw *i2np.TunnelGateway) { captured = gw }

	handler := NewInboundMessageHandler(nil)
	handler.SetSessionProvider(&encapLoopbackProvider{table: table})

	payload := []byte("bytes that must reach a remote client")

	require.NoError(t, handler.ForwardToTunnel(0x11223344, [32]byte(destGW.hash), payload))
	require.NotNil(t, captured, "ForwardToTunnel must emit a TunnelGateway to the destination gateway")

	assert.Equal(t, tunnel.TunnelID(0x11223344), captured.TunnelID,
		"the gateway field carries the destination's inbound tunnel ID")
	assert.Equal(t, payload, captured.Data,
		"the payload is carried verbatim, ready for the destination gateway to inject")

	assert.NotEqual(t, i2np.I2NPMessageTypeTunnelData, captured.Type())
}
