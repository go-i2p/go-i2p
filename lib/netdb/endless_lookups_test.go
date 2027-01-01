package netdb

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/i2np"
)

type noLookupTransport struct{}

func (noLookupTransport) SendDatabaseLookup(context.Context, router_info.RouterInfo, *i2np.DatabaseLookup) ([]byte, int, error) {
	return nil, 0, context.Canceled
}

func spreadHash(i int) (h common.Hash) {
	binary.BigEndian.PutUint32(h[:], uint32(i)*2654435761)
	binary.BigEndian.PutUint32(h[28:], uint32(i)+1)
	return h
}

// Suggested routers are looked up, and the explorer runs at its fast pace, until
// the NetDB is nearly full and half of it is recent.
func TestLookupsStopWithEnoughRouters(t *testing.T) {
	const capacity = 1000
	for _, tt := range []struct {
		name        string
		recent, old int
		want        bool
	}{
		{"empty", 0, 0, true},
		{"new user", 100, 0, true},
		{"just below", 799, 0, true},
		{"nearly full", 800, 0, false},
		{"full", 1000, 0, false},
		{"full, half old", 500, 500, false},
		{"full, more than half old", 499, 501, true},
		{"full, all old", 0, 1000, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			db := NewStdNetDB(t.TempDir())
			defer db.Stop()
			db.SetMaxRouterInfos(capacity)
			now := time.Now()
			for i := 0; i < tt.recent+tt.old; i++ {
				age := recentRouterInfoAge / 2
				if i >= tt.recent {
					age = recentRouterInfoAge + time.Hour
				}
				db.riCache.put(spreadHash(i), Entry{})
				db.trackRouterInfoExpiration(spreadHash(i), now.Add(-age))
			}
			p := NewSearchReplyPrefetcher(db, nil, noLookupTransport{}, common.Hash{1}, time.Second, 4)
			suggested := common.Hash{9}
			p.HandleSearchReply(common.Hash{2}, []common.Hash{suggested})
			p.mu.Lock()
			_, got := p.lastAttempt[suggested]
			p.mu.Unlock()
			if got != tt.want {
				t.Errorf("looked up suggested router: %v, want %v", got, tt.want)
			}

			e := NewExplorer(db, nil, DefaultExplorerConfig())
			e.strategy = &AdaptiveStrategy{} // content by itself
			if fast := e.calculateExplorationInterval() == e.minInterval; fast != tt.want {
				t.Errorf("explores at the fast pace: %v, want %v", fast, tt.want)
			}
		})
	}
}

// A well filled NetDB is explored at the slow pace, a small one or one that
// lacks floodfills in a part of the network at the fast one.
func TestExploreOnlyWhenNeeded(t *testing.T) {
	for _, tt := range []struct {
		name              string
		routers, noFFHalf int
		want              bool
	}{
		{"300 routers", 300, -1, true},
		{"2,000 routers", 2000, -1, false},
		{"5,000 routers", 5000, -1, false},
		{"5,000 routers, no floodfills in the other half", 5000, 0, true},
		{"5,000 routers, no floodfills in the next quarter", 5000, 1, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := NewAdaptiveStrategy(common.Hash{})
			s.resetStatistics()
			for i := 0; i < tt.routers; i++ {
				b := s.calculateBucket(spreadHash(i))
				s.bucketStats[b].TotalRouters++
				if i%3 == 0 && b != tt.noFFHalf {
					s.bucketStats[b].FloodfillRouters++
					s.floodfillRouters++
				}
			}
			s.identifyBucketGaps()
			if got := s.ShouldExplore(tt.routers); got != tt.want {
				t.Errorf("urgent: %v, want %v (empty %d, sparse %d)", got, tt.want, len(s.emptyBuckets), len(s.sparseBuckets))
			}
		})
	}
}
