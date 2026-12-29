package i2cp

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sentCloves routes a message and returns the cloves it was encrypted from.
func sentCloves(t *testing.T, session *Session, dest common.Hash, payload []byte, flags uint16) [][]byte {
	t.Helper()
	var sent [][]byte
	enc := newMockGarlicEncryptor()
	enc.encryptFunc = func(_ common.Hash, _ [32]byte, cloves [][]byte) ([]byte, error) {
		sent = cloves
		return []byte("encrypted"), nil
	}
	router := NewMessageRouter(enc, nil)
	_, _, err := router.buildEncryptedGarlicMessage(session, dest, [32]byte{1}, payload, flags, nil)
	require.NoError(t, err)
	return sent
}

func newSessionWithLeaseSet(t *testing.T) *Session {
	t.Helper()
	session, err := NewSession(1, nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { session.Stop() })
	setupSessionInboundPool(t, session)
	leaseSet, err := session.CreateLeaseSet()
	require.NoError(t, err)
	session.SetCurrentLeaseSet(leaseSet)
	return session
}

// TestLeaseSetAttachedToMessage verifies that a destination gets our LeaseSet
// with the first message, as a LOCAL DatabaseStore under our destination hash. It
// has to come before the data, as peers that don't have it yet can't answer.
func TestLeaseSetAttachedToMessage(t *testing.T) {
	session := newSessionWithLeaseSet(t)
	dest, _ := createTestDestAndPubKey()

	cloves := sentCloves(t, session, dest, []byte("hello"), 0)
	require.Len(t, cloves, 2)

	garlic, err := i2np.ParseECIESGarlicClove(cloves[0])
	require.NoError(t, err)
	assert.Equal(t, byte(0), garlic.Cloves[0].DeliveryInstructions.Flag)
	assert.Equal(t, i2np.I2NPMessageTypeDatabaseStore, garlic.Cloves[0].Message.Type())

	key, err := leaseSetPublicationKey(LeaseSetStoreTypeLeaseSet2, session.CurrentLeaseSet())
	require.NoError(t, err)
	store := i2np.NewDatabaseStore(key, session.CurrentLeaseSet(), i2np.DatabaseStoreTypeLeaseSet2)
	want, err := store.MarshalPayload()
	require.NoError(t, err)
	assert.Equal(t, want, cloves[0][1+i2np.ShortI2NPHeaderSize:])

	assert.Len(t, sentCloves(t, session, dest, []byte("again"), 0), 1, "same LeaseSet is not repeated right away")

	other := common.Hash{0xAA}
	assert.Len(t, sentCloves(t, session, other, []byte("hello"), 0), 2, "each destination gets its own copy")
}

// TestLeaseSetNotAttached verifies the cases where the message goes out alone.
func TestLeaseSetNotAttached(t *testing.T) {
	dest, _ := createTestDestAndPubKey()

	t.Run("client asked not to", func(t *testing.T) {
		assert.Len(t, sentCloves(t, newSessionWithLeaseSet(t), dest, []byte("hi"), sendFlagNoLeaseSet), 1)
	})
	t.Run("large payload", func(t *testing.T) {
		assert.Len(t, sentCloves(t, newSessionWithLeaseSet(t), dest, make([]byte, maxPayloadWithLeaseSet+1), 0), 1)
	})
	t.Run("encrypted LeaseSet", func(t *testing.T) {
		session := newSessionWithLeaseSet(t)
		session.SetCurrentLeaseSetWithType(session.CurrentLeaseSet(), LeaseSetStoreTypeEncryptedLeaseSet)
		assert.Len(t, sentCloves(t, session, dest, []byte("hi"), 0), 1)
	})
	t.Run("no LeaseSet yet", func(t *testing.T) {
		session, err := NewSession(1, nil, nil)
		require.NoError(t, err)
		defer session.Stop()
		assert.Len(t, sentCloves(t, session, dest, []byte("hi"), 0), 1)
	})
}

// TestLeaseSetAttachmentsDue verifies that a changed LeaseSet goes out at once
// and an unchanged one is repeated after leaseSetAttachInterval.
func TestLeaseSetAttachmentsDue(t *testing.T) {
	var a leaseSetAttachments
	dest := createTestHash()
	now := time.Now()

	assert.True(t, a.due(dest, []byte("one"), now))
	assert.False(t, a.due(dest, []byte("one"), now.Add(time.Second)))
	assert.True(t, a.due(dest, []byte("two"), now.Add(2*time.Second)))
	assert.True(t, a.due(dest, []byte("two"), now.Add(2*time.Second+leaseSetAttachInterval)))
}

// TestLeaseSetAttachedUntilAnswered verifies that every message carries our
// LeaseSet until the destination answers, as any of them may get lost.
func TestLeaseSetAttachedUntilAnswered(t *testing.T) {
	session := newSessionWithLeaseSet(t)
	peer, err := i2np.GenerateGarlicSessionManager()
	require.NoError(t, err)
	dest := createTestHash()
	router := NewMessageRouter(nil, nil)

	// send routes a message and returns how many LeaseSets the peer finds in it.
	send := func() int {
		msg, _, err := router.buildEncryptedGarlicMessage(session, dest, peer.GetPublicKey(), []byte("hi"), 0, func() {})
		require.NoError(t, err)
		_, leaseSets, _, err := i2np.ExtractInboundGarlic(peer, msg.(*i2np.BaseI2NPMessage).GetData())
		require.NoError(t, err)
		return len(leaseSets)
	}
	for range 3 {
		assert.Equal(t, 1, send())
	}

	cloves, err := router.buildPlaintextGarlicMessage(session, common.Hash{}, i2np.NewDataMessage([]byte("answer")))
	require.NoError(t, err)
	err = session.WithGarlicSessions(func(ours *i2np.GarlicSessionManager) error {
		answer, _, err := peer.EncryptToPeer(common.Hash{1}, ours.GetPublicKey(), cloves, nil)
		if err != nil {
			return err
		}
		_, _, _, err = i2np.ExtractInboundGarlic(ours, answer)
		return err
	})
	require.NoError(t, err)

	assert.Equal(t, 1, send(), "the last message may have been lost too")
	assert.Equal(t, 0, send())
}
