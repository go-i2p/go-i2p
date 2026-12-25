package i2cp

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestTunnelChecker returns a checker for inbound tunnels 1-3 and outbound
// tunnels 11-13, where messages through the dead ones never arrive.
func newTestTunnelChecker(t *testing.T, dead map[tunnel.TunnelID]bool) *tunnelChecker {
	t.Helper()
	newPool := func(first tunnel.TunnelID) *tunnel.Pool {
		pool := tunnel.NewTunnelPool(&mockPeerSelector{})
		t.Cleanup(pool.Stop)
		for id := first; id < first+3; id++ {
			pool.AddTunnel(&tunnel.TunnelState{
				ID:        id,
				Hops:      []common.Hash{{byte(id)}},
				State:     tunnel.TunnelReady,
				CreatedAt: time.Now(),
			})
		}
		return pool
	}
	in, out := newPool(1), newPool(11)

	c := newTunnelChecker(func() *tunnel.Pool { return in }, func() *tunnel.Pool { return out })
	c.timeout = 20 * time.Millisecond
	c.send = func(out *tunnel.TunnelState, msg i2np.Message, in LeaseTarget) error {
		if dead[out.ID] || dead[tunnel.TunnelID(in.TunnelID)] {
			return nil
		}
		wire, err := msg.MarshalBinary()
		if err != nil {
			return err
		}
		c.arrived(wire)
		return nil
	}
	return c
}

func tunnelIDs(pool *tunnel.Pool) []tunnel.TunnelID {
	ids := []tunnel.TunnelID{}
	for _, t := range pool.GetActiveTunnels() {
		ids = append(ids, t.ID)
	}
	return ids
}

func TestTunnelChecker_RemovesOnlyDeadTunnels(t *testing.T) {
	tests := []struct {
		name    string
		dead    map[tunnel.TunnelID]bool
		in, out []tunnel.TunnelID
	}{
		{"all work", nil, []tunnel.TunnelID{1, 2, 3}, []tunnel.TunnelID{11, 12, 13}},
		{"some dead", map[tunnel.TunnelID]bool{1: true, 2: true, 11: true}, []tunnel.TunnelID{3}, []tunnel.TunnelID{12, 13}},
		{"offline", map[tunnel.TunnelID]bool{1: true, 2: true, 3: true}, []tunnel.TunnelID{1, 2, 3}, []tunnel.TunnelID{11, 12, 13}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestTunnelChecker(t, tt.dead)
			removed := map[tunnel.TunnelID]bool{}
			c.removed = func(hops []common.Hash) { removed[tunnel.TunnelID(hops[0][0])] = true }
			for i := 0; i < 12; i++ {
				c.checkRound(nil)
			}
			assert.ElementsMatch(t, tt.in, tunnelIDs(c.inbound()))
			assert.ElementsMatch(t, tt.out, tunnelIDs(c.outbound()))
			assert.Len(t, removed, 6-len(tt.in)-len(tt.out))
		})
	}
}

func TestTunnelChecker_TunnelDiesLater(t *testing.T) {
	dead := map[tunnel.TunnelID]bool{}
	c := newTestTunnelChecker(t, dead)
	c.checkRound(nil)

	partner := c.partner(checkableTunnels(c.outbound()), c.round/3)
	dead[partner.ID] = true
	c.checkRound(nil)
	assert.Contains(t, tunnelIDs(c.outbound()), partner.ID, "one lost message must not remove a tunnel")
	for i := 0; i < 3; i++ {
		c.checkRound(nil)
	}
	assert.NotContains(t, tunnelIDs(c.outbound()), partner.ID)
	assert.Len(t, tunnelIDs(c.outbound()), 2)
	assert.Len(t, tunnelIDs(c.inbound()), 3)
}

func TestTunnelChecker_IgnoresOtherMessages(t *testing.T) {
	c := newTestTunnelChecker(t, nil)
	msg, _, err := newTunnelCheckMessage()
	require.NoError(t, err)
	wire, err := msg.MarshalBinary()
	require.NoError(t, err)
	assert.False(t, c.arrived(wire))
	assert.False(t, c.arrived([]byte{1, 2}))
}
