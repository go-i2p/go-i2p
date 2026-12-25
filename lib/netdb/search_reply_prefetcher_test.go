package netdb

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSearchReplyPrefetcher_SkipsWhenBusy verifies that suggestions received
// while all lookups are running are skipped instead of queued.
func TestSearchReplyPrefetcher_SkipsWhenBusy(t *testing.T) {
	db := newMockNetworkDatabase()
	db.StoreRouterInfo(*createTestRouterInfoWithOptions(t, map[string]string{"caps": "fR", "host": "1.2.3.4", "port": "12345", "transport": "NTCP2"}))

	var lookups atomic.Int32
	release := make(chan struct{})
	transport := &mockLookupTransport{
		sendFunc: func(context.Context, router_info.RouterInfo, *i2np.DatabaseLookup) ([]byte, int, error) {
			lookups.Add(1)
			<-release
			return nil, 0, context.Canceled
		},
	}
	p := NewSearchReplyPrefetcher(db, nil, transport, common.Hash{1}, 5*time.Second, 2)

	suggest := func(from, to byte) {
		for i := from; i < to; i++ {
			p.HandleSearchReply(common.Hash{2}, []common.Hash{{3, i}})
		}
	}
	suggest(0, 50)
	require.Eventually(t, func() bool { return lookups.Load() == 2 }, 2*time.Second, 5*time.Millisecond)
	close(release)

	require.Eventually(t, func() bool { return len(p.sem) == 0 }, 2*time.Second, 5*time.Millisecond)
	assert.EqualValues(t, 2, lookups.Load(), "skipped suggestions should not run later")

	suggest(50, 51)
	assert.Eventually(t, func() bool { return lookups.Load() == 3 }, 2*time.Second, 5*time.Millisecond)
}
