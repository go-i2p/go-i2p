// Tests that tunnel peer selection uses what is known about the RouterInfo we
// hold now, without reading every RouterInfo again.

package netdb

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/common/signature"
	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func addressAt(host string) testutil.RouterAddressConfig {
	address := testutil.DefaultRouterAddressConfig()
	address.Options = map[string]string{"host": host, "port": "12345"}
	return address
}

// addReachablePeer stores a router that can be a tunnel hop.
func addReachablePeer(t *testing.T, db *StdNetDB, host string) common.Hash {
	t.Helper()
	address := addressAt(host)
	raw, err := testutil.CreateSignedTestRouterInfo(t, map[string]string{"caps": "LR"}, &address).Bytes()
	require.NoError(t, err)
	received, _, err := router_info.ReadRouterInfo(raw)
	require.NoError(t, err)
	hash, err := received.IdentHash()
	require.NoError(t, err)
	db.riCache.put(hash, Entry{RouterInfo: &received})
	return hash
}

// TestSelectPeers_FollowsChanges verifies that a router is selected only while
// the RouterInfo we hold allows it.
func TestSelectPeers_FollowsChanges(t *testing.T) {
	routerDB := newTestRouterNetDB(t)
	db := routerDB.StdNetDB
	address := addressAt("198.51.100.10")
	first, key := testutil.CreateSignedTestRouterInfoAndKey(t, map[string]string{"caps": "LR"}, &address)
	hash, err := first.IdentHash()
	require.NoError(t, err)
	published := time.Now()
	store := func(caps string) {
		published = published.Add(time.Minute)
		ri, err := router_info.NewRouterInfo(first.RouterIdentity(), published, first.RouterAddresses(),
			map[string]string{"caps": caps, "netId": "2", "router.version": "0.9.67"}, key, signature.SIGNATURE_TYPE_EDDSA_SHA512_ED25519)
		require.NoError(t, err)
		db.StoreRouterInfo(*ri)
	}
	selected := func() bool {
		hashes, _ := selectHashes(routerDB, 1)
		return len(hashes) == 1
	}

	store("LU")
	assert.False(t, selected(), "unreachable")
	store("LR")
	assert.True(t, selected(), "a newer RouterInfo made it reachable")
	store("HR")
	assert.False(t, selected(), "a newer RouterInfo made it hidden")

	removals := map[string]func(){
		"expired":   func() { db.removeExpiredRouterInfo(hash) },
		"evicted":   func() { db.riCache.evictSoonestExpiring() },
		"refreshed": func() { db.RequestRouterInfoRefresh(hash) },
	}
	for name, remove := range removals {
		store("LR")
		require.True(t, selected(), name)
		remove()
		assert.False(t, selected(), name)
	}
}

// TestSelectPeers_AgeIsCheckedEachTime verifies that a RouterInfo becomes too old
// while we hold it.
func TestSelectPeers_AgeIsCheckedEachTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		routerDB := newTestRouterNetDB(t)
		hash := addReachablePeer(t, routerDB.StdNetDB, distinctHost(0))

		time.Sleep(maxRouterInfoAge - time.Minute)
		hashes, err := selectHashes(routerDB, 1)
		require.NoError(t, err)
		assert.Equal(t, []common.Hash{hash}, hashes)

		time.Sleep(2 * time.Minute)
		_, held := routerDB.StdNetDB.riCache.get(hash)
		require.True(t, held)
		_, err = selectHashes(routerDB, 1)
		assert.Error(t, err)
	})
}

// TestSelectPeers_FewPeersMostReliableFirst verifies the order when there are no
// more peers than asked for.
func TestSelectPeers_FewPeersMostReliableFirst(t *testing.T) {
	routerDB := newTestRouterNetDB(t)
	db := routerDB.StdNetDB
	var want []common.Hash
	for successes := 10; successes >= 0; successes -= 2 {
		hash := addReachablePeer(t, db, distinctHost(successes))
		want = append(want, hash)
		for i := range 10 {
			db.PeerTracker.RecordAttempt(hash)
			if i < 10-successes {
				db.PeerTracker.RecordFailure(hash, "timeout")
			} else {
				db.PeerTracker.RecordSuccess(hash, 100)
			}
		}
	}
	got, err := selectHashes(routerDB, len(want))
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

// TestSelectPeers_DoesNotParseEveryRouter verifies that a selection allocates
// about as much for many routers as for a few.
func TestSelectPeers_DoesNotParseEveryRouter(t *testing.T) {
	db := newTestStdNetDB(t)
	known := 0
	allocsWith := func(routers int) float64 {
		for ; known < routers; known++ {
			addReachablePeer(t, db, fmt.Sprintf("%d.%d.0.1", 20+known/200, known%200)) // each in its own /16
		}
		return testing.AllocsPerRun(20, func() { _, _ = db.SelectPeers(3, nil) })
	}
	few, many := allocsWith(20), allocsWith(320)
	assert.Less(t, many-few, 2*300.0, "less than two for each further router")
}
