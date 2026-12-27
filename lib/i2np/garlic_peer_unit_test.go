package i2np

import (
	"fmt"
	"testing"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/crypto/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type garlicPeer struct {
	*GarlicSessionManager
	dest common.Hash
}

func newGarlicPeer(t *testing.T, name string) garlicPeer {
	t.Helper()
	sm, err := GenerateGarlicSessionManager()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })
	return garlicPeer{sm, types.SHA256([]byte(name))}
}

func (p garlicPeer) encryptTo(t *testing.T, to garlicPeer, payload string) []byte {
	t.Helper()
	builder, err := NewGarlicBuilderWithDefaults()
	require.NoError(t, err)
	require.NoError(t, builder.AddLocalDeliveryClove(NewDataMessage([]byte(payload)), 1))
	cloves, err := builder.BuildClovePayloads()
	require.NoError(t, err)
	msg, _, err := p.EncryptToPeer(to.dest, to.GetPublicKey(), cloves, nil)
	require.NoError(t, err)
	return msg
}

// receive checks the payload and reports whether msg was a New Session message.
func (p garlicPeer) receive(t *testing.T, msg []byte, want string) bool {
	t.Helper()
	cloves, _, newSession, err := p.DecryptGarlicMessage(msg)
	require.NoError(t, err, want)
	require.Len(t, cloves, 1)
	garlic, err := ParseECIESGarlicClove(cloves[0])
	require.NoError(t, err)
	payload, ok := ExtractDataClovePayload(garlic.Cloves[0])
	require.True(t, ok)
	assert.Equal(t, want, string(payload))
	return newSession != nil
}

func TestEncryptToPeer_ConversationOpensOneSession(t *testing.T) {
	alice, bob := newGarlicPeer(t, "alice"), newGarlicPeer(t, "bob")

	assert.True(t, bob.receive(t, alice.encryptTo(t, bob, "hello"), "hello"))

	reply := bob.encryptTo(t, alice, "reply")
	assert.False(t, alice.receive(t, reply, "reply"))
	assert.False(t, bob.receive(t, alice.encryptTo(t, bob, "confirm"), "confirm"))
	existing := bob.encryptTo(t, alice, "reply")
	assert.False(t, alice.receive(t, existing, "reply"))
	assert.Len(t, reply, len(existing)+48, "the first answer must be a New Session Reply")

	for i := 0; i < 20; i++ {
		text := fmt.Sprint("message ", i)
		assert.False(t, bob.receive(t, alice.encryptTo(t, bob, text), text))
		assert.False(t, alice.receive(t, bob.encryptTo(t, alice, text), text))
	}
}

// Every message must be readable, whether or not the peer has answered yet.
func TestEncryptToPeer_ManyRepliesBeforePeerAnswers(t *testing.T) {
	alice, bob := newGarlicPeer(t, "alice"), newGarlicPeer(t, "bob")
	bob.receive(t, alice.encryptTo(t, bob, "request"), "request")

	for i := 0; i < 30; i++ {
		text := fmt.Sprint("part ", i)
		alice.receive(t, bob.encryptTo(t, alice, text), text)
	}
	for i := 0; i < 30; i++ {
		text := fmt.Sprint("later ", i)
		bob.receive(t, alice.encryptTo(t, bob, text), text)
		alice.receive(t, bob.encryptTo(t, alice, text), text)
	}
	assert.False(t, bob.receive(t, alice.encryptTo(t, bob, "settled"), "settled"))
	assert.False(t, alice.receive(t, bob.encryptTo(t, alice, "settled"), "settled"))
}

func TestEncryptToPeer_BothOpenAtOnce(t *testing.T) {
	alice, bob := newGarlicPeer(t, "alice"), newGarlicPeer(t, "bob")
	fromAlice, fromBob := alice.encryptTo(t, bob, "a"), bob.encryptTo(t, alice, "b")
	assert.True(t, bob.receive(t, fromAlice, "a"))
	assert.True(t, alice.receive(t, fromBob, "b"))

	for i := 0; i < 30; i++ {
		text := fmt.Sprint("message ", i)
		fromAlice, fromBob = alice.encryptTo(t, bob, text), bob.encryptTo(t, alice, text)
		assert.False(t, bob.receive(t, fromAlice, text))
		assert.False(t, alice.receive(t, fromBob, text))
	}
}

func TestEncryptToPeer_LostReplies(t *testing.T) {
	alice, bob := newGarlicPeer(t, "alice"), newGarlicPeer(t, "bob")
	bob.receive(t, alice.encryptTo(t, bob, "hello"), "hello")
	bob.encryptTo(t, alice, "lost")
	bob.receive(t, alice.encryptTo(t, bob, "again"), "again")
	alice.receive(t, bob.encryptTo(t, alice, "second reply"), "second reply")
	assert.False(t, bob.receive(t, alice.encryptTo(t, bob, "settled"), "settled"))
}

func TestEncryptToPeer_PeerRestarts(t *testing.T) {
	alice := newGarlicPeer(t, "alice")
	key := [32]byte{1, 2, 3}
	start := func() garlicPeer {
		sm, err := NewGarlicSessionManager(key)
		require.NoError(t, err)
		t.Cleanup(func() { _ = sm.Close() })
		return garlicPeer{sm, types.SHA256([]byte("bob"))}
	}
	bob := start()
	bob.receive(t, alice.encryptTo(t, bob, "hello"), "hello")
	alice.receive(t, bob.encryptTo(t, alice, "reply"), "reply")
	bob.receive(t, alice.encryptTo(t, bob, "confirm"), "confirm")

	bob = start()
	assert.True(t, alice.receive(t, bob.encryptTo(t, alice, "I am back"), "I am back"))
	bob.receive(t, alice.encryptTo(t, bob, "welcome back"), "welcome back")
}

// The routers of a multihomed destination have different keys.
func TestEncryptToPeer_Multihomed(t *testing.T) {
	alice := newGarlicPeer(t, "alice")
	routers := []garlicPeer{newGarlicPeer(t, "bob"), newGarlicPeer(t, "bob")}
	for _, bob := range routers {
		assert.True(t, bob.receive(t, alice.encryptTo(t, bob, "hello"), "hello"))
		alice.receive(t, bob.encryptTo(t, alice, "reply"), "reply")
		assert.False(t, bob.receive(t, alice.encryptTo(t, bob, "confirm"), "confirm"))
	}
	for i := range 10 {
		text := fmt.Sprint("message ", i)
		bob := routers[i%2]
		assert.False(t, bob.receive(t, alice.encryptTo(t, bob, text), text))
		assert.False(t, alice.receive(t, bob.encryptTo(t, alice, text), text))
	}
}

func TestEncryptToPeer_ReportsAcknowledgedMessages(t *testing.T) {
	alice, bob := newGarlicPeer(t, "alice"), newGarlicPeer(t, "bob")
	acked := make(map[string]int)
	send := func(from, to garlicPeer, text string) (msg []byte, requested bool) {
		builder, err := NewGarlicBuilderWithDefaults()
		require.NoError(t, err)
		require.NoError(t, builder.AddLocalDeliveryClove(NewDataMessage([]byte(text)), 1))
		cloves, err := builder.BuildClovePayloads()
		require.NoError(t, err)
		msg, requested, err = from.EncryptToPeer(to.dest, to.GetPublicKey(), cloves, func() { acked[text]++ })
		require.NoError(t, err)
		return msg, requested
	}

	msg, requested := send(alice, bob, "open")
	assert.False(t, requested, "a New Session message cannot ask")
	bob.receive(t, msg, "open")
	msg, requested = send(bob, alice, "answer")
	assert.False(t, requested, "a New Session Reply cannot ask")
	alice.receive(t, msg, "answer")

	msg, requested = send(alice, bob, "from alice")
	assert.True(t, requested)
	bob.receive(t, msg, "from alice")
	_, requested = send(alice, bob, "lost")
	assert.True(t, requested)
	msg, requested = send(bob, alice, "from bob")
	assert.True(t, requested)
	alice.receive(t, msg, "from bob")
	bob.receive(t, alice.encryptTo(t, bob, "done"), "done")

	assert.Equal(t, map[string]int{"from alice": 1, "from bob": 1}, acked)
}
