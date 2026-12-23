package router

import (
	"fmt"
	"testing"
	"time"

	"github.com/go-i2p/crypto/types"
	"github.com/go-i2p/go-i2p/lib/i2cp"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// openNewSession reports whether garlic is a New Session message to the given
// session, and if so which static key the sender showed.
func openNewSession(t *testing.T, to *i2cp.Session, garlic *i2np.BaseI2NPMessage) (sender [32]byte, ok bool) {
	t.Helper()
	key, ok := to.ECIESDecryptionKey()
	require.True(t, ok)
	observer, err := i2np.NewGarlicSessionManager(key)
	require.NoError(t, err)
	defer observer.Close()
	_, _, hash, err := observer.DecryptGarlicMessage(garlic.GetData()[4:])
	if err != nil {
		return sender, false
	}
	require.NotNil(t, hash)
	return *hash, true
}

func sessionGarlicKey(t *testing.T, s *i2cp.Session) [32]byte {
	t.Helper()
	key, ok := s.ECIESDecryptionKey()
	require.True(t, ok)
	g, err := i2np.NewGarlicSessionManager(key)
	require.NoError(t, err)
	defer g.Close()
	return g.GetPublicKey()
}

func TestE2E_SessionsHoldTwoWayGarlicConversation(t *testing.T) {
	sessions := i2cp.NewSessionManager()
	handler := NewInboundMessageHandler(sessions)
	chain := newE2EOutboundChain(t, "conversation")
	msgRouter := i2cp.NewMessageRouter(nil, chain.TransportSend())
	msgRouter.SetLeaseResolver(&encapLeaseResolver{target: chain.LeaseTarget()})

	newClient := func() *i2cp.Session {
		s, err := sessions.CreateSession(nil, i2cp.DefaultSessionConfig())
		require.NoError(t, err)
		t.Cleanup(s.Stop)
		pool := tunnel.NewTunnelPoolWithConfig(&mockPeerSelector{}, tunnel.DefaultPoolConfig())
		t.Cleanup(pool.Stop)
		pool.AddTunnel(chain.AddTunnel(t))
		s.SetOutboundPool(pool)
		return s
	}
	alice, bob := newClient(), newClient()

	newSessions := 0
	for i := 0; i < 6; i++ {
		from, to := alice, bob
		if i%2 == 1 {
			from, to = bob, alice
		}
		destKey := sessionGarlicKey(t, to)
		payload := fmt.Sprintf("message %d", i)
		require.NoError(t, msgRouter.RouteOutboundMessage(i2cp.RouteRequest{
			Session: from, DestinationHash: types.SHA256(append([]byte("destination"), destKey[:]...)),
			DestinationPubKey: destKey, Payload: []byte(payload),
		}))
		garlic := chain.PopGarlic(3 * time.Second)
		require.NotNil(t, garlic)

		if shown, ok := openNewSession(t, to, garlic); ok {
			newSessions++
			own := sessionGarlicKey(t, from)
			assert.Equal(t, types.SHA256(own[:]), shown,
				"the destination must see the sending session's key, not the router's")
		}
		raw, err := garlic.MarshalBinary()
		require.NoError(t, err)
		require.NoError(t, handler.createMessageHandler(to.ID())(raw))
		requirePayload(t, to, payload)
	}
	assert.Equal(t, 1, newSessions, "only the first message may start a new session")
}
