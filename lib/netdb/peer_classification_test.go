// Tests for classifying peers by speed and capacity to pick better lookup
// targets.

package netdb

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Helper to create test hash with specific suffix
func testPeerHash(suffix byte) common.Hash {
	var hash common.Hash
	for i := range hash {
		hash[i] = suffix
	}
	return hash
}

// setupPeerClassificationDB creates a StdNetDB with 3 test peers registered in the RouterInfos map.
func setupPeerClassificationDB(t *testing.T, suffix1, suffix2, suffix3 byte) (*StdNetDB, common.Hash, common.Hash, common.Hash) {
	t.Helper()
	tempDir := t.TempDir()
	db := NewStdNetDB(tempDir)
	require.NoError(t, db.Create())
	t.Cleanup(func() { db.Stop() })

	hash1 := testPeerHash(suffix1)
	hash2 := testPeerHash(suffix2)
	hash3 := testPeerHash(suffix3)

	db.riCache.put(hash1, Entry{})
	db.riCache.put(hash2, Entry{})
	db.riCache.put(hash3, Entry{})

	return db, hash1, hash2, hash3
}

// TestGetActivePeerCount tests counting peers with recent successful connections
func TestGetActivePeerCount(t *testing.T) {
	db, hash1, hash2, _ := setupPeerClassificationDB(t, 1, 2, 3)

	// Initially should be 0 (no success recorded yet)
	assert.Equal(t, 0, db.GetActivePeerCount())

	// Record peer 1 as active (recent success)
	db.PeerTracker.RecordAttempt(hash1)
	db.PeerTracker.RecordSuccess(hash1, 100)

	// Record peer 2 as inactive - manually modify the internal stats
	// We need to access the internal map directly since RecordSuccess would set LastSuccess to now
	db.PeerTracker.mu.Lock()
	db.PeerTracker.stats[hash2] = &PeerStats{
		Hash:              hash2,
		SuccessCount:      1,
		LastSuccess:       time.Now().Add(-2 * time.Hour), // 2 hours ago
		TotalAttempts:     1,
		AvgResponseTimeMs: 100,
	}
	db.PeerTracker.mu.Unlock()

	// Peer 3 has no connection attempts

	// Should count only peer 1 as active (within last hour)
	activePeers := db.GetActivePeerCount()
	assert.Equal(t, 1, activePeers, "Expected 1 active peer with recent success")
}

// TestGetFastPeerCount tests counting peers with low latency
func TestGetFastPeerCount(t *testing.T) {
	db, hash1, hash2, hash3 := setupPeerClassificationDB(t, 10, 20, 30)

	// Initially should be 0
	assert.Equal(t, 0, db.GetFastPeerCount())

	// Record peer 1 as fast (< 500ms, enough attempts)
	for i := 0; i < 5; i++ {
		db.PeerTracker.RecordAttempt(hash1)
		db.PeerTracker.RecordSuccess(hash1, 200) // 200ms response time
	}

	// Record peer 2 as slow (> 500ms)
	for i := 0; i < 5; i++ {
		db.PeerTracker.RecordAttempt(hash2)
		db.PeerTracker.RecordSuccess(hash2, 800) // 800ms response time
	}

	// Record peer 3 with too few attempts (only 2, needs 3)
	db.PeerTracker.RecordAttempt(hash3)
	db.PeerTracker.RecordSuccess(hash3, 100)
	db.PeerTracker.RecordAttempt(hash3)
	db.PeerTracker.RecordSuccess(hash3, 100)

	// Should count only peer 1 as fast
	fastPeers := db.GetFastPeerCount()
	assert.Equal(t, 1, fastPeers, "Expected 1 fast peer with low latency")
}

// TestGetHighCapacityPeerCount tests counting reliable high-performance peers
func TestGetHighCapacityPeerCount(t *testing.T) {
	tempDir := t.TempDir()
	db := NewStdNetDB(tempDir)
	require.NoError(t, db.Create())
	defer db.Stop()

	// Initially should be 0
	assert.Equal(t, 0, db.GetHighCapacityPeerCount())

	// Create test hashes
	hash1 := testPeerHash(40)
	hash2 := testPeerHash(50)
	hash3 := testPeerHash(60)
	hash4 := testPeerHash(70)

	// Add hashes to RouterInfos map
	db.riCache.put(hash1, Entry{})
	db.riCache.put(hash2, Entry{})
	db.riCache.put(hash3, Entry{})
	db.riCache.put(hash4, Entry{})

	// Record peer 1 as high capacity (high success rate, low latency, enough attempts)
	for i := 0; i < 10; i++ {
		db.PeerTracker.RecordAttempt(hash1)
		db.PeerTracker.RecordSuccess(hash1, 300) // 300ms response time
	}

	// Record peer 2 with low success rate (< 80%)
	for i := 0; i < 10; i++ {
		db.PeerTracker.RecordAttempt(hash2)
		if i < 6 {
			db.PeerTracker.RecordSuccess(hash2, 300)
		} else {
			db.PeerTracker.RecordFailure(hash2, "timeout")
		}
	}

	// Record peer 3 as slow (> 1000ms average)
	for i := 0; i < 10; i++ {
		db.PeerTracker.RecordAttempt(hash3)
		db.PeerTracker.RecordSuccess(hash3, 1500) // 1500ms response time
	}

	// Record peer 4 as stale (consecutive failures)
	for i := 0; i < 5; i++ {
		db.PeerTracker.RecordAttempt(hash4)
		if i < 2 {
			db.PeerTracker.RecordSuccess(hash4, 300)
		} else {
			db.PeerTracker.RecordFailure(hash4, "timeout")
		}
	}

	// Should count only peer 1 as high capacity
	highCapPeers := db.GetHighCapacityPeerCount()
	assert.Equal(t, 1, highCapPeers, "Expected 1 high-capacity peer")
}

// TestPeerClassificationWithNoPeerTracker tests behavior when PeerTracker is nil
func TestPeerClassificationWithNoPeerTracker(t *testing.T) {
	tempDir := t.TempDir()
	db := NewStdNetDB(tempDir)
	db.PeerTracker = nil // Simulate missing peer tracker

	// All methods should return 0 without crashing
	assert.Equal(t, 0, db.GetActivePeerCount())
	assert.Equal(t, 0, db.GetFastPeerCount())
	assert.Equal(t, 0, db.GetHighCapacityPeerCount())
}

// TestPeerClassificationWithEmptyDatabase tests behavior with no peers
func TestPeerClassificationWithEmptyDatabase(t *testing.T) {
	tempDir := t.TempDir()
	db := NewStdNetDB(tempDir)
	require.NoError(t, db.Create())
	defer db.Stop()

	// All methods should return 0 for empty database
	assert.Equal(t, 0, db.GetActivePeerCount())
	assert.Equal(t, 0, db.GetFastPeerCount())
	assert.Equal(t, 0, db.GetHighCapacityPeerCount())
}

// TestMultiplePeerClassifications tests peers can be classified in multiple categories
func TestMultiplePeerClassifications(t *testing.T) {
	tempDir := t.TempDir()
	db := NewStdNetDB(tempDir)
	require.NoError(t, db.Create())
	defer db.Stop()

	// Create a peer that should qualify for all categories
	hash := testPeerHash(100)

	// Add hash to RouterInfos map
	db.riCache.put(hash, Entry{})

	// Record excellent performance
	for i := 0; i < 10; i++ {
		db.PeerTracker.RecordAttempt(hash)
		db.PeerTracker.RecordSuccess(hash, 200) // Fast response time
	}

	// Should be counted in all categories
	assert.Equal(t, 1, db.GetActivePeerCount(), "Should be active")
	assert.Equal(t, 1, db.GetFastPeerCount(), "Should be fast")
	assert.Equal(t, 1, db.GetHighCapacityPeerCount(), "Should be high capacity")
}

// TestGetPeerCounts tests that one pass counts every class, and only peers that are in the cache
func TestGetPeerCounts(t *testing.T) {
	db, fast, slow, stale := setupPeerClassificationDB(t, 110, 120, 130)
	unknown := testPeerHash(140)

	now := time.Now()
	for hash, stats := range map[common.Hash]*PeerStats{
		fast:    {SuccessCount: 5, TotalAttempts: 5, LastSuccess: now, AvgResponseTimeMs: 200},
		slow:    {SuccessCount: 4, TotalAttempts: 5, LastSuccess: now.Add(-2 * time.Hour), AvgResponseTimeMs: 900},
		stale:   {SuccessCount: 20, TotalAttempts: 23, LastSuccess: now, AvgResponseTimeMs: 300, ConsecutiveFails: 3},
		unknown: {SuccessCount: 5, TotalAttempts: 5, LastSuccess: now, AvgResponseTimeMs: 200},
	} {
		db.PeerTracker.stats[hash] = stats
	}

	assert.Equal(t, PeerCounts{Active: 2, Fast: 2, HighCapacity: 2}, db.GetPeerCounts())
}
