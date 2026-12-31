// Tests for network LeaseSet lookups: following suggestions, unresponsive
// floodfills, and sharing one lookup between callers.

package netdb

import (
	"context"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/samber/oops"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestFloodfill returns a floodfill RouterInfo and its hash.
func newTestFloodfill(t *testing.T) (router_info.RouterInfo, common.Hash) {
	t.Helper()
	ri := *createTestRouterInfoWithOptions(t, map[string]string{"caps": "fR", "host": "1.2.3.4", "port": "12345", "transport": "NTCP2"})
	hash, err := ri.IdentHash()
	require.NoError(t, err)
	return ri, hash
}

// TestLookupLeaseSet_FollowsSuggestions verifies that a floodfill unknown to us
// is asked for the LeaseSet once a known one suggests it.
func TestLookupLeaseSet_FollowsSuggestions(t *testing.T) {
	seed, seedHash := newTestFloodfill(t)
	holder, holderHash := newTestFloodfill(t)
	target := common.Hash{0xAB}

	db := newMockNetworkDatabase()
	db.StoreRouterInfo(seed)

	transport := &mockLookupTransport{
		sendFunc: func(_ context.Context, peerRI router_info.RouterInfo, lookup *i2np.DatabaseLookup) ([]byte, int, error) {
			peerHash, err := peerRI.IdentHash()
			if err != nil {
				return nil, 0, err
			}
			switch {
			case peerHash == seedHash && lookup.Key == target:
				payload, err := i2np.NewDatabaseSearchReply(target, seedHash, []common.Hash{holderHash}).MarshalPayload()
				return payload, i2np.I2NPMessageTypeDatabaseSearchReply, err
			case peerHash == seedHash && lookup.Key == holderHash:
				return marshalRouterInfoStore(t, holderHash, holder), i2np.I2NPMessageTypeDatabaseStore, nil
			case peerHash == holderHash && lookup.Key == target:
				return nil, i2np.I2NPMessageTypeDatabaseStore, nil
			}
			return nil, 0, oops.Errorf("unexpected lookup")
		},
	}

	resolver := NewKademliaResolverWithTransport(db, nil, transport, common.Hash{1})
	assert.True(t, resolver.LookupLeaseSet(context.Background(), target))
}

// TestLookupLeaseSet_UnresponsiveFloodfills verifies that floodfills which never
// answer do not keep the lookup from asking one that does.
func TestLookupLeaseSet_UnresponsiveFloodfills(t *testing.T) {
	target := common.Hash{0xCD}
	db := newMockNetworkDatabase()
	for range 4 {
		ri, _ := newTestFloodfill(t)
		db.StoreRouterInfo(ri)
	}
	ranked, err := db.SelectFloodfillRouters(RoutingKey(target, time.Now()), 4)
	require.NoError(t, err)
	holderHash, err := ranked[2].IdentHash()
	require.NoError(t, err)

	transport := &mockLookupTransport{
		sendFunc: func(ctx context.Context, peerRI router_info.RouterInfo, _ *i2np.DatabaseLookup) ([]byte, int, error) {
			if hash, _ := peerRI.IdentHash(); hash == holderHash {
				return nil, i2np.I2NPMessageTypeDatabaseStore, nil
			}
			<-ctx.Done()
			return nil, 0, ctx.Err()
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resolver := NewKademliaResolverWithTransport(db, nil, transport, common.Hash{1})
	assert.True(t, resolver.LookupLeaseSet(ctx, target))
}

// TestLookupLeaseSet_SlowFloodfillsDoNotFillEverySlot verifies that further
// floodfills are asked when all those in flight are slow to answer.
func TestLookupLeaseSet_SlowFloodfillsDoNotFillEverySlot(t *testing.T) {
	target := common.Hash{0xCE}
	db := newMockNetworkDatabase()
	for range MaxConcurrentQueries + 1 {
		ri, _ := newTestFloodfill(t)
		db.StoreRouterInfo(ri)
	}
	ranked, err := db.SelectFloodfillRouters(RoutingKey(target, time.Now()), MaxConcurrentQueries+1)
	require.NoError(t, err)
	holderHash, err := ranked[MaxConcurrentQueries].IdentHash()
	require.NoError(t, err)

	transport := &mockLookupTransport{
		sendFunc: func(ctx context.Context, peerRI router_info.RouterInfo, _ *i2np.DatabaseLookup) ([]byte, int, error) {
			if hash, _ := peerRI.IdentHash(); hash == holderHash {
				return nil, i2np.I2NPMessageTypeDatabaseStore, nil
			}
			<-ctx.Done()
			return nil, 0, ctx.Err()
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*leaseSetNextPeerDelay)
	defer cancel()
	resolver := NewKademliaResolverWithTransport(db, nil, transport, common.Hash{1})
	assert.True(t, resolver.LookupLeaseSet(ctx, target))
}

// TestLookupLeaseSet_SlowAnswerCounts verifies that a floodfill may still answer
// after another one was asked.
func TestLookupLeaseSet_SlowAnswerCounts(t *testing.T) {
	target := common.Hash{0xCF}
	db := newMockNetworkDatabase()
	ri, _ := newTestFloodfill(t)
	db.StoreRouterInfo(ri)

	transport := &mockLookupTransport{
		sendFunc: func(context.Context, router_info.RouterInfo, *i2np.DatabaseLookup) ([]byte, int, error) {
			time.Sleep(leaseSetNextPeerDelay + 100*time.Millisecond)
			return nil, i2np.I2NPMessageTypeDatabaseStore, nil
		},
	}
	resolver := NewKademliaResolverWithTransport(db, nil, transport, common.Hash{1})
	assert.True(t, resolver.LookupLeaseSet(context.Background(), target))
}

// slowDialer never finishes connecting until released.
type slowDialer struct {
	release chan struct{}
}

func (d *slowDialer) GetSession(router_info.RouterInfo) (I2NPSender, error) {
	<-d.release
	return nil, oops.Errorf("not connected")
}

func (d *slowDialer) ReleaseSession() {}

// TestDatabaseLookupClient_TimeoutCoversConnecting verifies that a peer that is
// slow to connect to cannot hold a lookup past its deadline.
func TestDatabaseLookupClient_TimeoutCoversConnecting(t *testing.T) {
	dialer := &slowDialer{release: make(chan struct{})}
	defer close(dialer.release)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		lookup := i2np.NewDatabaseLookup(common.Hash{1}, common.Hash{2}, i2np.DatabaseLookupFlagTypeLS, nil)
		_, _, err := NewDatabaseLookupClient(dialer).SendDatabaseLookup(ctx, router_info.RouterInfo{}, lookup)
		done <- err
	}()

	select {
	case err := <-done:
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(2 * time.Second):
		t.Fatal("lookup outlived its deadline while connecting")
	}
}

// TestNetworkLeaseSetLookupIsShared verifies that checking several stores for a
// missing LeaseSet searches the network once.
func TestNetworkLeaseSetLookupIsShared(t *testing.T) {
	db := NewStdNetDB(t.TempDir())
	lookups := 0
	db.SetLeaseSetNetworkLookup(func(common.Hash) bool {
		lookups++
		return false
	})

	_, err := NewDestinationResolver(db).ResolveDestination(common.Hash{0xEF})
	assert.Error(t, err)
	assert.Equal(t, 1, lookups)
}
