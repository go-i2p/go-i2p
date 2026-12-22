package router

import (
	"sync"
	"testing"

	"github.com/go-i2p/common/key_certificate"
	"github.com/go-i2p/crypto/ecies"
	"github.com/go-i2p/crypto/types"
	"github.com/go-i2p/go-i2p/lib/i2cp"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/go-noise/ratchet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// deliverGarlic encrypts payload to destKey and sends it through an inbound tunnel.
func deliverGarlic(t *testing.T, endpoint *tunnel.Endpoint, sender *i2np.GarlicSessionManager, destKey [32]byte, payload string) error {
	t.Helper()
	builder, err := i2np.NewGarlicBuilderWithDefaults()
	require.NoError(t, err)
	require.NoError(t, builder.AddLocalDeliveryClove(i2np.NewDataMessage([]byte(payload)), 1))
	ciphertext, err := i2np.EncryptGarlicWithBuilder(sender, builder, types.SHA256(destKey[:]), destKey)
	require.NoError(t, err)
	garlic, err := i2np.WrapInGarlicMessage(ciphertext)
	require.NoError(t, err)
	raw, err := garlic.MarshalBinary()
	require.NoError(t, err)

	gw, err := tunnel.NewGateway(endpoint.TunnelID(), &mockTunnelEncryptor{}, endpoint.TunnelID())
	require.NoError(t, err)
	records, err := gw.SendWithDelivery(raw, tunnel.LocalDelivery())
	require.NoError(t, err)
	for _, record := range records {
		if err := endpoint.Receive(record); err != nil {
			return err
		}
	}
	return nil
}

func storeX25519Key(t *testing.T, session *i2cp.Session) [32]byte {
	t.Helper()
	pub, priv, err := ecies.GenerateKeyPair()
	require.NoError(t, err)
	require.NoError(t, session.StorePrivateKeys(map[uint16][]byte{key_certificate.KEYCERT_CRYPTO_X25519: priv}))
	return [32]byte(pub)
}

func requirePayload(t *testing.T, session *i2cp.Session, want string) {
	t.Helper()
	msg, err := session.ReceiveMessage()
	require.NoError(t, err)
	require.NotNil(t, msg)
	assert.Equal(t, want, string(msg.Payload))
}

// A client sends its key with its LeaseSet, which needs a tunnel to exist first.
func TestInboundTunnelUsesKeyStoredAfterCreation(t *testing.T) {
	sessions := i2cp.NewSessionManager()
	handler := NewInboundMessageHandler(sessions)
	session, err := sessions.CreateSession(nil, i2cp.DefaultSessionConfig())
	require.NoError(t, err)
	defer session.Stop()
	endpoint, err := handler.CreateEndpointForSession(77, session.ID(), &mockTunnelEncryptor{})
	require.NoError(t, err)
	defer endpoint.Stop()

	for _, payload := range []string{"first key", "replaced key"} {
		destKey := storeX25519Key(t, session)
		sender, err := i2np.GenerateGarlicSessionManager()
		require.NoError(t, err)
		require.NoError(t, deliverGarlic(t, endpoint, sender, destKey, payload))
		requirePayload(t, session, payload)
	}
}

// Without a client key, the key of the router-generated destination is used.
func TestInboundTunnelUsesKeystoreKey(t *testing.T) {
	sessions := i2cp.NewSessionManager()
	handler := NewInboundMessageHandler(sessions)
	session, err := sessions.CreateSession(nil, i2cp.DefaultSessionConfig())
	require.NoError(t, err)
	defer session.Stop()
	endpoint, err := handler.CreateEndpointForSession(77, session.ID(), &mockTunnelEncryptor{})
	require.NoError(t, err)
	defer endpoint.Stop()

	var destKey [32]byte
	require.NoError(t, session.WithGarlicDecryptor(func(g *i2np.GarlicSessionManager) error {
		destKey = g.GetPublicKey()
		return nil
	}))
	sender, err := i2np.GenerateGarlicSessionManager()
	require.NoError(t, err)
	require.NoError(t, deliverGarlic(t, endpoint, sender, destKey, "keystore key"))
	requirePayload(t, session, "keystore key")
}

func TestGarlicSessionContinuesOverAnotherTunnel(t *testing.T) {
	sessions := i2cp.NewSessionManager()
	handler := NewInboundMessageHandler(sessions)
	session, err := sessions.CreateSession(nil, i2cp.DefaultSessionConfig())
	require.NoError(t, err)
	defer session.Stop()
	first, err := handler.CreateEndpointForSession(77, session.ID(), &mockTunnelEncryptor{})
	require.NoError(t, err)
	defer first.Stop()
	second, err := handler.CreateEndpointForSession(78, session.ID(), &mockTunnelEncryptor{})
	require.NoError(t, err)
	defer second.Stop()

	destKey := storeX25519Key(t, session)
	sender, err := i2np.GenerateGarlicSessionManager()
	require.NoError(t, err)
	require.NoError(t, deliverGarlic(t, first, sender, destKey, "opens the session"))
	requirePayload(t, session, "opens the session")

	var reply []byte
	nsr, err := ratchet.BuildNSReplyPayload([]byte("nsr"))
	require.NoError(t, err)
	senderKey := sender.GetPublicKey()
	require.NoError(t, session.WithGarlicDecryptor(func(g *i2np.GarlicSessionManager) error {
		reply, err = g.EncryptNewSessionReply(types.SHA256(senderKey[:]), nsr)
		return err
	}))
	_, _, _, err = sender.DecryptGarlicMessage(reply)
	require.NoError(t, err)

	require.NoError(t, deliverGarlic(t, second, sender, destKey, "continues it"))
	requirePayload(t, session, "continues it")
}

func TestGarlicDecryptorConcurrentKeyChangeAndStop(t *testing.T) {
	sessions := i2cp.NewSessionManager()
	session, err := sessions.CreateSession(nil, i2cp.DefaultSessionConfig())
	require.NoError(t, err)

	garbage := make([]byte, 256)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = session.WithGarlicDecryptor(func(g *i2np.GarlicSessionManager) error {
					_, _, _, err := g.DecryptGarlicMessage(garbage)
					return err
				})
			}
		}()
	}
	for i := 0; i < 5; i++ {
		storeX25519Key(t, session)
	}
	session.Stop()
	wg.Wait()
	assert.Error(t, session.WithGarlicDecryptor(func(*i2np.GarlicSessionManager) error { return nil }))
}
