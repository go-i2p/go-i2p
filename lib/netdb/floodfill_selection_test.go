// Tests for selecting floodfill routers by XOR distance in the Kademlia
// key space.

package netdb

import (
	"bytes"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/common/signature"
	"github.com/go-i2p/crypto/rand"
	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSelectFloodfillRouters_NoFloodfills tests selection when no floodfill routers exist
func TestSelectFloodfillRouters_NoFloodfills(t *testing.T) {
	db := NewStdNetDB("")

	targetHash := common.Hash{1, 2, 3, 4, 5}

	// Select from empty database - should return error
	result, err := db.SelectFloodfillRouters(targetHash, 3)

	if err == nil {
		t.Fatal("Expected error for empty NetDB, got nil")
	}

	if len(result) != 0 {
		t.Errorf("Expected 0 floodfills, got %d", len(result))
	}
}

// addRouters stores count routers with the given caps.
func addRouters(t *testing.T, db *StdNetDB, count int, caps string) {
	t.Helper()
	for range count {
		ri := createTestRouterInfoWithOptions(t, map[string]string{"caps": caps})
		hash, err := ri.IdentHash()
		require.NoError(t, err)
		db.riCache.put(hash, Entry{RouterInfo: ri})
	}
}

// routerHashes returns the identity hashes of routers, in order.
func routerHashes(t *testing.T, routers []router_info.RouterInfo) []common.Hash {
	t.Helper()
	hashes := make([]common.Hash, len(routers))
	for i := range routers {
		hash, err := routers[i].IdentHash()
		require.NoError(t, err)
		hashes[i] = hash
	}
	return hashes
}

// TestSelectFloodfillRouters_ClosestInOrder compares the selection with sorting
// all floodfills by their distance.
func TestSelectFloodfillRouters_ClosestInOrder(t *testing.T) {
	db := newTestStdNetDB(t)
	addRouters(t, db, 30, "LR")
	addRouters(t, db, 30, "fR")
	var floodfills []router_info.RouterInfo
	for _, ri := range db.GetAllRouterInfos() {
		if IsFloodfillRouter(ri) {
			floodfills = append(floodfills, ri)
		}
	}
	for _, hash := range routerHashes(t, floodfills)[:10] {
		for range 3 {
			db.PeerTracker.RecordFailure(hash, "timeout")
		}
	}

	for range 50 {
		var target common.Hash
		_, err := rand.Read(target[:])
		require.NoError(t, err)
		for _, count := range []int{1, 8, 30, 100} {
			want := selectClosestByDistance(floodfills, func(ri router_info.RouterInfo) common.Hash {
				hash, _ := ri.IdentHash()
				return hash
			}, target, count)
			got, err := db.SelectFloodfillRouters(target, count)
			require.NoError(t, err)
			require.Equal(t, routerHashes(t, want), routerHashes(t, got))
		}
	}
}

// TestSelectFloodfillRouters_FollowsChanges verifies that a router counts as
// floodfill only while the RouterInfo we hold says so.
func TestSelectFloodfillRouters_FollowsChanges(t *testing.T) {
	db := newTestStdNetDB(t)
	first, key := testutil.CreateSignedTestRouterInfoAndKey(t, map[string]string{"caps": "LR"}, nil)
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
		routers, _ := db.SelectFloodfillRouters(hash, 1)
		return len(routers) == 1
	}

	store("LR")
	assert.False(t, selected(), "not a floodfill yet")
	store("fR")
	assert.True(t, selected(), "a newer RouterInfo made it a floodfill")
	store("LR")
	assert.False(t, selected(), "a newer RouterInfo ended it")

	removals := map[string]func(){
		"expired":   func() { db.removeExpiredRouterInfo(hash) },
		"evicted":   func() { db.riCache.evictSoonestExpiring() },
		"refreshed": func() { db.RequestRouterInfoRefresh(hash) },
	}
	for name, remove := range removals {
		store("fR")
		require.True(t, selected(), name)
		remove()
		assert.False(t, selected(), name)
	}
}

// TestSelectFloodfillRouters_CostIgnoresOtherRouters verifies that routers which
// are no floodfills are neither copied nor parsed.
func TestSelectFloodfillRouters_CostIgnoresOtherRouters(t *testing.T) {
	db := newTestStdNetDB(t)
	addRouters(t, db, 10, "fR")
	allocs := func() float64 {
		return testing.AllocsPerRun(20, func() { _, _ = db.SelectFloodfillRouters(common.Hash{1}, 8) })
	}
	before := allocs()
	addRouters(t, db, 200, "LR")
	assert.InDelta(t, before, allocs(), 10)
}

// TestCalculateXORDistance tests XOR distance calculation
func TestCalculateXORDistance(t *testing.T) {
	tests := []struct {
		name string
		h1   common.Hash
		h2   common.Hash
		want []byte
	}{
		{
			name: "identical hashes",
			h1:   common.Hash{1, 2, 3},
			h2:   common.Hash{1, 2, 3},
			want: []byte{0, 0, 0},
		},
		{
			name: "different first byte",
			h1:   common.Hash{0xFF, 0, 0},
			h2:   common.Hash{0x00, 0, 0},
			want: []byte{0xFF, 0, 0},
		},
		{
			name: "XOR across multiple bytes",
			h1:   common.Hash{0xAA, 0xBB, 0xCC},
			h2:   common.Hash{0x55, 0x44, 0x33},
			want: []byte{0xFF, 0xFF, 0xFF},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CalculateXORDistance(tt.h1, tt.h2)
			if !bytes.Equal(got[:3], tt.want) {
				t.Errorf("calculateXORDistance() = %x, want %x", got[:3], tt.want)
			}
		})
	}
}

// TestCompareXORDistances tests distance comparison
func TestCompareXORDistances(t *testing.T) {
	tests := []struct {
		name string
		d1   []byte
		d2   []byte
		want bool // true if d1 < d2
	}{
		{
			name: "equal distances",
			d1:   []byte{1, 2, 3},
			d2:   []byte{1, 2, 3},
			want: false,
		},
		{
			name: "d1 less than d2",
			d1:   []byte{0, 0, 1},
			d2:   []byte{0, 0, 2},
			want: true,
		},
		{
			name: "d1 greater than d2",
			d1:   []byte{1, 0, 0},
			d2:   []byte{0, 255, 255},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CompareXORDistances(tt.d1, tt.d2)
			if got != tt.want {
				t.Errorf("compareXORDistances() = %v, want %v", got, tt.want)
			}
		})
	}
}
