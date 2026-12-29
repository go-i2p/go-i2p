package i2cp

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOverdueReplyIsSent verifies that a peer gets a reply when the client stays
// quiet, but only once we know the peer's own LeaseSet.
func TestOverdueReplyIsSent(t *testing.T) {
	session, _, transportSend, records, _ := setupMessageRouterTest(t)
	router := NewMessageRouter(nil, transportSend)
	router.SetLeaseResolver(unusedResolver{t})

	peer, err := NewSession(2, nil, nil)
	require.NoError(t, err)
	defer peer.Stop()
	setupSessionInboundPool(t, peer)
	peerLS, err := peer.CreateLeaseSet()
	require.NoError(t, err)
	peerHash, err := leaseSetPublicationKey(LeaseSetStoreTypeLeaseSet2, peerLS)
	require.NoError(t, err)

	var ourKey [32]byte
	require.NoError(t, session.WithGarlicSessions(func(g *i2np.GarlicSessionManager) error {
		ourKey = g.GetPublicKey()
		return nil
	}))
	cloves, err := router.buildPlaintextGarlicMessage(session, common.Hash{1}, i2np.NewDataMessage([]byte("hello")))
	require.NoError(t, err)
	var msg []byte
	require.NoError(t, peer.WithGarlicSessions(func(g *i2np.GarlicSessionManager) error {
		msg, _, err = g.EncryptToPeer(common.Hash{1}, ourKey, cloves, nil)
		return err
	}))
	var sender *[32]byte
	require.NoError(t, session.WithGarlicSessions(func(g *i2np.GarlicSessionManager) error {
		_, _, sender, err = i2np.ExtractInboundGarlic(g, msg)
		return err
	}))
	require.NotNil(t, sender)

	router.sendOverdueReplies(session)
	assert.Empty(t, *records, "the client gets time to reply")
	time.Sleep(600 * time.Millisecond)

	router.sendOverdueReplies(session)
	assert.Empty(t, *records, "we don't know who the peer is")

	otherHash, otherLS := peerLeaseSet(t)
	require.NoError(t, session.StoreReceivedLeaseSet(otherHash, otherLS, sender))
	router.sendOverdueReplies(session)
	assert.Empty(t, *records, "the LeaseSet has another key")

	require.NoError(t, session.StoreReceivedLeaseSet(peerHash, peerLS, sender))
	router.sendOverdueReplies(session)
	assert.Len(t, *records, 1)
	router.sendOverdueReplies(session)
	assert.Len(t, *records, 1, "one reply is enough")
}

// TestOverdueReplyOnOurSession verifies that a peer also gets a reply on a
// garlic session that we opened.
func TestOverdueReplyOnOurSession(t *testing.T) {
	session, _, transportSend, records, _ := setupMessageRouterTest(t)
	router := NewMessageRouter(nil, transportSend)
	router.SetLeaseResolver(unusedResolver{t})

	peer, err := NewSession(2, nil, nil)
	require.NoError(t, err)
	defer peer.Stop()
	setupSessionInboundPool(t, peer)
	peerLS, err := peer.CreateLeaseSet()
	require.NoError(t, err)
	peerHash, err := leaseSetPublicationKey(LeaseSetStoreTypeLeaseSet2, peerLS)
	require.NoError(t, err)
	require.NoError(t, session.StoreReceivedLeaseSet(peerHash, peerLS, nil))

	send := func(from, to *Session, dest common.Hash) {
		cloves, err := router.buildPlaintextGarlicMessage(from, dest, i2np.NewDataMessage([]byte("hello")))
		require.NoError(t, err)
		var msg []byte
		var key [32]byte
		require.NoError(t, to.WithGarlicSessions(func(g *i2np.GarlicSessionManager) error {
			key = g.GetPublicKey()
			return nil
		}))
		require.NoError(t, from.WithGarlicSessions(func(g *i2np.GarlicSessionManager) error {
			msg, _, err = g.EncryptToPeer(dest, key, cloves, nil)
			return err
		}))
		require.NoError(t, to.WithGarlicSessions(func(g *i2np.GarlicSessionManager) error {
			_, err := i2np.ExtractDataPayloadsFromInboundGarlic(g, msg)
			return err
		}))
	}
	send(session, peer, peerHash)
	send(peer, session, common.Hash{1})

	time.Sleep(1100 * time.Millisecond)
	router.sendOverdueReplies(session)
	assert.Len(t, *records, 1)
	router.sendOverdueReplies(session)
	assert.Len(t, *records, 1, "one reply is enough")
}
