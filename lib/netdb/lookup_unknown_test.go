// Tests for the search reply prefetcher. Validates looking up routers that
// other routers mention and that we have no RouterInfo for.

package netdb

import (
	"context"
	"errors"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/testutil"
)

// TestLookupUnknown_FindsRouter verifies that an unknown router is fetched from
// a floodfill and stored before found is called, and not looked up again.
func TestLookupUnknown_FindsRouter(t *testing.T) {
	db := newMockNetworkDatabase()
	db.StoreRouterInfo(*testutil.CreateSignedTestRouterInfo(t, map[string]string{"caps": "fR"}, nil))
	wanted := testutil.CreateSignedTestRouterInfo(t, map[string]string{"caps": "LR"}, nil)
	hash, err := wanted.IdentHash()
	require.NoError(t, err)

	transport := &mockLookupTransport{sendFunc: func(context.Context, router_info.RouterInfo, *i2np.DatabaseLookup) ([]byte, int, error) {
		return marshalRouterInfoStore(t, hash, *wanted), i2np.I2NPMessageTypeDatabaseStore, nil
	}}
	p := NewSearchReplyPrefetcher(db, nil, transport, common.Hash{1}, time.Second, 1)

	found := make(chan struct{})
	require.True(t, p.LookupUnknown(hash, func() { close(found) }))
	select {
	case <-found:
	case <-time.After(5 * time.Second):
		t.Fatal("the router was not found")
	}
	assert.True(t, p.hasLocalRouterInfo(hash))
	assert.False(t, p.LookupUnknown(hash, func() {}), "a known router needs no lookup")
}

// TestLookupUnknown_Limited verifies that the number of running lookups is bounded.
func TestLookupUnknown_Limited(t *testing.T) {
	db := newMockNetworkDatabase()
	db.StoreRouterInfo(*testutil.CreateSignedTestRouterInfo(t, map[string]string{"caps": "fR"}, nil))
	release := make(chan struct{})
	defer close(release)
	transport := &mockLookupTransport{sendFunc: func(context.Context, router_info.RouterInfo, *i2np.DatabaseLookup) ([]byte, int, error) {
		<-release
		return nil, 0, errors.New("no answer")
	}}
	p := NewSearchReplyPrefetcher(db, nil, transport, common.Hash{1}, 5*time.Second, 1)

	for i := 0; i < maxUnknownLookups; i++ {
		require.True(t, p.LookupUnknown(common.Hash{2, byte(i)}, func() {}))
	}
	assert.False(t, p.LookupUnknown(common.Hash{3}, func() {}))
}
