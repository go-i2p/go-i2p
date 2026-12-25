// Tests for the peer tracker: success rates, staleness detection, and peer
// scoring used to pick reliable lookup peers.

package netdb

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Helper function to create a test hash
func testHash(suffix byte) common.Hash {
	var hash common.Hash
	for i := range hash {
		hash[i] = suffix
	}
	return hash
}

func TestNewPeerTracker(t *testing.T) {
	pt := NewPeerTracker()
	require.NotNil(t, pt)
	assert.NotNil(t, pt.stats)
}

func TestRecordAttempt(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(1)

	// Record first attempt
	pt.RecordAttempt(hash)
	stats := pt.GetStats(hash)
	require.NotNil(t, stats)
	assert.Equal(t, 1, stats.TotalAttempts)
	assert.False(t, stats.LastAttempt.IsZero())

	// Record second attempt
	pt.RecordAttempt(hash)
	stats = pt.GetStats(hash)
	assert.Equal(t, 2, stats.TotalAttempts)
}

func TestRecordSuccess(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(2)

	pt.RecordSuccess(hash, 100)
	stats := pt.GetStats(hash)
	require.NotNil(t, stats)
	assert.Equal(t, 1, stats.SuccessCount)
	assert.Equal(t, 0, stats.ConsecutiveFails)
	assert.Equal(t, int64(100), stats.AvgResponseTimeMs)
	assert.False(t, stats.LastSuccess.IsZero())
}

func TestRecordFailure(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(3)

	pt.RecordFailure(hash, "timeout")
	stats := pt.GetStats(hash)
	require.NotNil(t, stats)
	assert.Equal(t, 1, stats.FailureCount)
	assert.Equal(t, 1, stats.ConsecutiveFails)
	assert.False(t, stats.LastFailure.IsZero())
}

func TestConsecutiveFailures(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(4)

	// Record 3 failures - "connection refused" is a hard failure (weight 2)
	for i := 0; i < 3; i++ {
		pt.RecordFailure(hash, "connection refused")
	}

	stats := pt.GetStats(hash)
	// Each "connection refused" failure adds weight 2 (hard failure)
	assert.Equal(t, 6, stats.ConsecutiveFails)
	assert.Equal(t, 3, stats.FailureCount)

	// Success resets consecutive failures
	pt.RecordSuccess(hash, 50)
	stats = pt.GetStats(hash)
	assert.Equal(t, 0, stats.ConsecutiveFails)
	assert.Equal(t, 1, stats.SuccessCount)
}

func TestGetSuccessRate(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(5)

	// No data - should return -1.0
	rate := pt.GetSuccessRate(hash)
	assert.Equal(t, -1.0, rate)

	// 3 successes, 1 failure = 75% success rate
	pt.RecordAttempt(hash)
	pt.RecordSuccess(hash, 50)
	pt.RecordAttempt(hash)
	pt.RecordSuccess(hash, 60)
	pt.RecordAttempt(hash)
	pt.RecordSuccess(hash, 70)
	pt.RecordAttempt(hash)
	pt.RecordFailure(hash, "timeout")

	rate = pt.GetSuccessRate(hash)
	assert.InDelta(t, 0.75, rate, 0.01)
}

func TestIsLikelyStale_ConsecutiveFailures(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(6)

	// Not stale with 2 failures
	pt.RecordFailure(hash, "timeout")
	pt.RecordFailure(hash, "timeout")
	assert.False(t, pt.IsLikelyStale(hash))

	// Stale with 3+ consecutive failures
	pt.RecordFailure(hash, "timeout")
	assert.True(t, pt.IsLikelyStale(hash))
}

func TestIsLikelyStale_LowSuccessRate(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(7)

	// Record 5 attempts with 1 success (20% success rate)
	pt.RecordAttempt(hash)
	pt.RecordSuccess(hash, 100)
	for i := 0; i < 4; i++ {
		pt.RecordAttempt(hash)
		pt.RecordFailure(hash, "connection refused")
	}

	// Should be marked as stale (success rate < 25%)
	assert.True(t, pt.IsLikelyStale(hash))
}

func TestIsLikelyStale_NoRecentSuccess(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(8)

	// Old success, then 3 recent failures
	pt.RecordSuccess(hash, 100)
	stats := pt.GetStats(hash)
	stats.LastSuccess = time.Now().Add(-2 * time.Hour) // Modify to simulate old success
	pt.mu.Lock()
	pt.stats[hash] = stats
	pt.mu.Unlock()

	// 3 consecutive failures should mark it as stale
	pt.RecordFailure(hash, "timeout")
	pt.RecordFailure(hash, "timeout")
	pt.RecordFailure(hash, "timeout")

	assert.True(t, pt.IsLikelyStale(hash))
}

func TestGetReliablePeers(t *testing.T) {
	pt := NewPeerTracker()
	hash1 := testHash(10)
	hash2 := testHash(11)
	hash3 := testHash(12)

	// Peer 1: High success rate (4/5 = 80%)
	for i := 0; i < 4; i++ {
		pt.RecordAttempt(hash1)
		pt.RecordSuccess(hash1, 50)
	}
	pt.RecordAttempt(hash1)
	pt.RecordFailure(hash1, "timeout")

	// Peer 2: Low attempts (insufficient data)
	pt.RecordAttempt(hash2)
	pt.RecordSuccess(hash2, 50)

	// Peer 3: Low success rate (1/5 = 20%)
	pt.RecordAttempt(hash3)
	pt.RecordSuccess(hash3, 50)
	for i := 0; i < 4; i++ {
		pt.RecordAttempt(hash3)
		pt.RecordFailure(hash3, "connection refused")
	}

	reliable := pt.GetReliablePeers(3)
	assert.Len(t, reliable, 1)
	assert.Contains(t, reliable, hash1)
	assert.NotContains(t, reliable, hash2) // Insufficient attempts
	assert.NotContains(t, reliable, hash3) // Low success rate
}

func TestPruneOldEntries(t *testing.T) {
	pt := NewPeerTracker()
	hash1 := testHash(20)
	hash2 := testHash(21)

	// Record recent activity for hash1
	pt.RecordAttempt(hash1)

	// Record old activity for hash2
	pt.RecordAttempt(hash2)
	stats := pt.GetStats(hash2)
	stats.LastAttempt = time.Now().Add(-25 * time.Hour)
	pt.mu.Lock()
	pt.stats[hash2] = stats
	pt.mu.Unlock()

	// Prune entries older than 24 hours
	pruned := pt.PruneOldEntries(24 * time.Hour)
	assert.Equal(t, 1, pruned)

	// hash1 should still exist, hash2 should be gone
	assert.NotNil(t, pt.GetStats(hash1))
	assert.Nil(t, pt.GetStats(hash2))
}

func TestGetSummary(t *testing.T) {
	pt := NewPeerTracker()
	hash1 := testHash(30)
	hash2 := testHash(31)

	// Peer 1: 3 attempts — 2 successes, 1 failure
	pt.RecordAttempt(hash1)
	pt.RecordSuccess(hash1, 50)
	pt.RecordAttempt(hash1)
	pt.RecordSuccess(hash1, 60)
	pt.RecordAttempt(hash1)
	pt.RecordFailure(hash1, "timeout")

	// Peer 2: 3 attempts — 1 success, 2 failures
	pt.RecordAttempt(hash2)
	pt.RecordSuccess(hash2, 70)
	pt.RecordAttempt(hash2)
	pt.RecordFailure(hash2, "connection refused")
	pt.RecordAttempt(hash2)
	pt.RecordFailure(hash2, "connection refused")

	summary := pt.GetSummary()
	assert.Equal(t, 2, summary["total_tracked_peers"])
	assert.Equal(t, 6, summary["total_attempts"])
	assert.Equal(t, 3, summary["total_successes"])
	assert.InDelta(t, 0.5, summary["overall_success_rate"], 0.01)
}

func TestAvgResponseTime(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(40)

	pt.RecordSuccess(hash, 100)
	stats := pt.GetStats(hash)
	assert.Equal(t, int64(100), stats.AvgResponseTimeMs)

	pt.RecordSuccess(hash, 200)
	stats = pt.GetStats(hash)
	// Exponential moving average with alpha=0.2: 0.2*200 + 0.8*100 = 120
	assert.Equal(t, int64(120), stats.AvgResponseTimeMs)
}

func TestGetStats_NonExistent(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(99)

	stats := pt.GetStats(hash)
	assert.Nil(t, stats)
}

func TestConcurrentAccess(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(50)

	// Simulate concurrent access
	done := make(chan bool)
	for i := 0; i < 10; i++ {
		go func() {
			pt.RecordAttempt(hash)
			pt.RecordSuccess(hash, 100)
			pt.GetStats(hash)
			pt.IsLikelyStale(hash)
			done <- true
		}()
	}

	// Wait for all goroutines
	for i := 0; i < 10; i++ {
		<-done
	}

	stats := pt.GetStats(hash)
	assert.NotNil(t, stats)
	assert.GreaterOrEqual(t, stats.TotalAttempts, 10)
}

func TestScorePeer_UnknownPeer(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(60)

	score := pt.ScorePeer(hash)
	assert.Equal(t, 0.5, score, "unknown peer should get neutral score")
}

func TestScorePeer_InsufficientData(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(61)

	// Only 2 attempts — below minAttemptsForStats (5)
	pt.RecordAttempt(hash)
	pt.RecordSuccess(hash, 50)
	pt.RecordAttempt(hash)
	pt.RecordSuccess(hash, 60)

	score := pt.ScorePeer(hash)
	assert.Equal(t, 0.5, score, "peer with insufficient data should get neutral score")
}

func TestScorePeer_ReliablePeer(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(62)

	// 5 attempts, all successful
	for i := 0; i < 5; i++ {
		pt.RecordAttempt(hash)
		pt.RecordSuccess(hash, 50)
	}

	score := pt.ScorePeer(hash)
	assert.Equal(t, 1.0, score, "fully reliable peer should score 1.0")
}

func TestScorePeer_UnreliablePeer(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(63)

	// 5 attempts, 1 success (20% rate)
	pt.RecordAttempt(hash)
	pt.RecordSuccess(hash, 50)
	for i := 0; i < 4; i++ {
		pt.RecordAttempt(hash)
		pt.RecordFailure(hash, "timeout")
	}

	score := pt.ScorePeer(hash)
	// successRate = 0.2, penalty = min(4*0.1, 0.3) = 0.3, result = max(0.2 - 0.3, 0.0) = 0.0
	assert.Equal(t, 0.0, score, "unreliable peer should score 0.0")
}

func TestScorePeer_ConsecutiveFailPenalty(t *testing.T) {
	pt := NewPeerTracker()
	hash := testHash(64)

	// 5 successes then 2 failures: 5/7 ≈ 0.714, penalty = 2*0.1 = 0.2
	for i := 0; i < 5; i++ {
		pt.RecordAttempt(hash)
		pt.RecordSuccess(hash, 50)
	}
	for i := 0; i < 2; i++ {
		pt.RecordAttempt(hash)
		pt.RecordFailure(hash, "timeout")
	}

	score := pt.ScorePeer(hash)
	expectedRate := 5.0 / 7.0
	expectedScore := expectedRate - 0.2 // consecutive fail penalty
	assert.InDelta(t, expectedScore, score, 0.01)
}

// TestPeerTracker_ProvenPeers verifies that peers are proven while they accept
// more tunnels than they fail, and that only the best are returned.
func TestPeerTracker_ProvenPeers(t *testing.T) {
	pt := NewPeerTracker()
	good, bad, unknown := common.Hash{1}, common.Hash{2}, common.Hash{3}
	pt.RecordTunnelBuild(good, true)
	pt.RecordTunnelBuild(bad, true)
	pt.RecordTunnelBuild(bad, false)
	pt.RecordTunnelBuild(bad, false)
	assert.Equal(t, map[common.Hash]struct{}{good: {}}, pt.ProvenPeers([]common.Hash{good, bad, unknown}))

	// Old results count less than new ones.
	for range 3 {
		pt.RecordTunnelBuild(bad, true)
	}
	pt.stats[bad].LastTunnel = time.Now().Add(-3 * tunnelResultHalfLife)
	pt.RecordTunnelBuild(bad, false)
	assert.NotContains(t, pt.ProvenPeers([]common.Hash{bad}), bad)

	peers := []common.Hash{good}
	pt.RecordTunnelBuild(good, true)
	for i := range maxProvenPeers {
		peers = append(peers, common.Hash{4, byte(i)})
		pt.RecordTunnelBuild(peers[i+1], true)
	}
	proven := pt.ProvenPeers(peers)
	assert.Len(t, proven, maxProvenPeers)
	assert.Contains(t, proven, good)
}
