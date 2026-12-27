package i2cp

import (
	"testing"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/lease_set2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// peerLeaseSet returns the LeaseSet of another destination and its hash.
func peerLeaseSet(t *testing.T) (common.Hash, []byte) {
	t.Helper()
	peer, err := NewSession(2, nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { peer.Stop() })
	setupSessionInboundPool(t, peer)
	leaseSet, err := peer.CreateLeaseSet()
	require.NoError(t, err)
	key, err := leaseSetPublicationKey(LeaseSetStoreTypeLeaseSet2, leaseSet)
	require.NoError(t, err)
	return key, leaseSet
}

type unusedResolver struct{ t *testing.T }

func (r unusedResolver) ResolveLeases(common.Hash) ([]LeaseTarget, error) {
	r.t.Error("looked up the leases in the NetDB")
	return nil, ErrNoLease
}

func (r unusedResolver) ResolveDestination(common.Hash) ([32]byte, error) {
	r.t.Error("looked up the key in the NetDB")
	return [32]byte{}, ErrNoLease
}

// TestReceivedLeaseSetIsUsed verifies that a peer which sent us its LeaseSet can
// be answered without finding it in the NetDB.
func TestReceivedLeaseSetIsUsed(t *testing.T) {
	session, err := NewSession(1, nil, nil)
	require.NoError(t, err)
	defer session.Stop()
	hash, leaseSet := peerLeaseSet(t)
	require.NoError(t, session.StoreReceivedLeaseSet(hash, leaseSet, nil))
	ls, _, err := lease_set2.ReadLeaseSet2(leaseSet)
	require.NoError(t, err)

	router := NewMessageRouter(nil, nil)
	router.SetLeaseResolver(unusedResolver{t})
	targets, err := router.resolveDestinationLeases(session, hash)
	require.NoError(t, err)
	assert.Equal(t, ls.Leases()[0].TunnelID(), targets[0].TunnelID)

	server := &Server{}
	server.SetDestinationResolver(unusedResolver{t})
	dest := ls.Destination()
	key, err := server.resolveDestinationKeyForPeer(session, &dest, hash)
	require.NoError(t, err)
	assert.Equal(t, ls.EncryptionKeys()[0].KeyData, key[:])
}

// TestStoreReceivedLeaseSetRejects verifies that only a peer's own valid
// LeaseSet is kept.
func TestStoreReceivedLeaseSetRejects(t *testing.T) {
	session, err := NewSession(1, nil, nil)
	require.NoError(t, err)
	defer session.Stop()
	key, leaseSet := peerLeaseSet(t)

	assert.Error(t, session.StoreReceivedLeaseSet(common.Hash{1}, leaseSet, nil), "wrong key")
	assert.Error(t, session.StoreReceivedLeaseSet(key, leaseSet[:40], nil), "truncated")
	forged := append([]byte(nil), leaseSet...)
	forged[len(forged)-1] ^= 1
	assert.Error(t, session.StoreReceivedLeaseSet(key, forged, nil), "bad signature")

	_, ok := session.receivedKey(key)
	assert.False(t, ok)
}

// TestReceivedLeaseSetsMakeRoom verifies that a busy server can still answer new
// peers once the limit is reached.
func TestReceivedLeaseSetsMakeRoom(t *testing.T) {
	_, leaseSet := peerLeaseSet(t)
	ls, _, err := lease_set2.ReadLeaseSet2(leaseSet)
	require.NoError(t, err)

	var received receivedLeaseSets
	for i := range maxReceivedLeaseSets + 10 {
		received.add(common.Hash{byte(i), byte(i >> 8)}, ls, nil)
	}
	assert.Len(t, received.sets, maxReceivedLeaseSets)
	last := maxReceivedLeaseSets + 9
	_, ok := received.get(common.Hash{byte(last), byte(last >> 8)})
	assert.True(t, ok)
}
