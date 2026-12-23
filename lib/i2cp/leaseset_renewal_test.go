package i2cp

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLeaseSetRenewedWhenTunnelsChange verifies that a client is asked for a new
// LeaseSet when an inbound tunnel is added or lost, and not in between.
func TestLeaseSetRenewedWhenTunnelsChange(t *testing.T) {
	server := newTestI2CPServer(t, "")
	server.SetTunnelBuilder(&mockTunnelBuilder{})
	server.SetPeerSelector(&mockPeerSelector{})
	conn := startServerAndConnect(t, server)
	session, ok := server.SessionManager().GetSession(createSessionOnConn(t, conn))
	require.True(t, ok)

	// requestedLeases returns the lease count of the next request, or 0 if none
	// arrives in time.
	requestedLeases := func(wait time.Duration) int {
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(wait)))
		request, err := ReadMessage(context.Background(), conn, 0)
		if err != nil {
			return 0
		}
		require.Equal(t, MessageTypeRequestVariableLeaseSet, request.Type)
		return int(request.Payload[2])
	}

	addTestTunnelsToPool(t, session.OutboundPool(), 4000, "out-gateway", 1)
	addTestTunnelsToPool(t, session.InboundPool(), 3000, "in-gateway", 1)
	require.Equal(t, 1, requestedLeases(10*time.Second))

	addTestTunnelsToPool(t, session.InboundPool(), 5000, "new-gateway", 1)
	assert.Equal(t, 2, requestedLeases(10*time.Second), "a new tunnel must be published")

	assert.Zero(t, requestedLeases(leaseSetRenewalDelay+2*time.Second), "unchanged tunnels need no new LeaseSet")

	for _, tun := range session.InboundPool().GetActiveTunnels() {
		if tun.ID >= 5000 {
			session.InboundPool().RemoveTunnel(tun.ID)
		}
	}
	assert.Equal(t, 1, requestedLeases(10*time.Second), "a lost tunnel must no longer be published")
}
