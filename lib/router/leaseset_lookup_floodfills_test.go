package router

import (
	"sync"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/keys"
	"github.com/go-i2p/go-i2p/lib/netdb"
	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/samber/oops"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dialRecorder records which peers are asked for a session and refuses them.
type dialRecorder struct {
	mu     sync.Mutex
	dialed []common.Hash
}

func (d *dialRecorder) GetSession(ri router_info.RouterInfo) (netdb.I2NPSender, error) {
	hash, err := ri.IdentHash()
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dialed = append(d.dialed, hash)
	return nil, oops.Errorf("not connected")
}

func (d *dialRecorder) ReleaseSession() {}

// TestLeaseSetLookupAsksFloodfillsThatStoreIt verifies that lookups go to the
// floodfills closest to today's routing key, which is where LeaseSets are
// published, and not those closest to the destination hash itself.
func TestLeaseSetLookupAsksFloodfillsThatStoreIt(t *testing.T) {
	db := netdb.NewStdNetDB(t.TempDir())
	require.NoError(t, db.Ensure())
	for i := 0; i < 12; i++ {
		db.StoreRouterInfo(*testutil.CreateSignedTestRouterInfo(t, map[string]string{"caps": "Of", "netId": "2"}, nil))
	}
	keystore, err := keys.NewRouterInfoKeystore(t.TempDir(), "test-router")
	require.NoError(t, err)
	peers := &dialRecorder{}
	r := &Router{
		netdb:            db,
		keystore:         keystore,
		leaseSetResolver: netdb.NewKademliaResolverWithTransport(db, nil, netdb.NewDatabaseLookupClient(peers), common.Hash{}),
		running:          true,
	}

	closest := func(key common.Hash) (hashes []common.Hash) {
		floodfills, err := db.SelectFloodfillRouters(key, 8)
		require.NoError(t, err)
		for _, ri := range floodfills {
			hash, err := ri.IdentHash()
			require.NoError(t, err)
			hashes = append(hashes, hash)
		}
		return hashes
	}

	dest := common.Hash{}
	for assert.ObjectsAreEqual(closest(dest), closest(netdb.RoutingKey(dest, time.Now()))) {
		dest[0]++
	}

	assert.False(t, r.lookupLeaseSetFromNetwork(dest))
	assert.ElementsMatch(t, closest(netdb.RoutingKey(dest, time.Now())), peers.dialed)
}
