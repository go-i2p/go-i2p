package i2cp

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/lease"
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

// TestReceivedLeaseSetIsRefreshed verifies that a newer LeaseSet from the network
// replaces the one a destination sent us, as it can't send another after a
// restart. Destinations that were never found on the network are not looked up.
func TestReceivedLeaseSetIsRefreshed(t *testing.T) {
	peer, bytes := createTestSessionWithLeaseSet(t)
	defer peer.Stop()
	hash, err := leaseSetPublicationKey(LeaseSetStoreTypeLeaseSet2, bytes)
	require.NoError(t, err)
	now := time.Now()
	withTunnel := func(id uint32) []byte {
		return leaseSet2WithLeases(t, peer, bytes, []lease.Lease2{mustLease2(t, common.Hash{1}, id, now.Add(9*time.Minute))})
	}

	for name, published := range map[string]bool{"server": true, "client": false} {
		t.Run(name, func(t *testing.T) {
			fetcher := &refreshingFetcher{newer: withTunnel(2), refreshes: make(chan common.Hash, 2)}
			fetcher.ls2 = withTunnel(1)
			resolver := NewLeaseResolver(fetcher)
			resolver.now = func() time.Time { return now }
			router := NewMessageRouter(nil, nil)
			router.SetLeaseResolver(resolver)
			session, err := NewSession(1, nil, nil)
			require.NoError(t, err)
			defer session.Stop()

			tunnelInUse := func() uint32 {
				targets, err := router.resolveDestinationLeases(session, hash)
				require.NoError(t, err)
				return targets[0].TunnelID
			}
			if published {
				tunnelInUse()
			}
			require.NoError(t, session.StoreReceivedLeaseSet(hash, withTunnel(1), nil))
			assert.Equal(t, uint32(1), tunnelInUse())

			now = now.Add(leaseSetRefreshInterval)
			usesNew := func() bool { return tunnelInUse() == 2 }
			if published {
				assert.Eventually(t, usesNew, 5*time.Second, 10*time.Millisecond)
			} else {
				assert.Never(t, usesNew, 100*time.Millisecond, 10*time.Millisecond)
				assert.Empty(t, fetcher.refreshes)
			}
		})
	}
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
