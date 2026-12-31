package netdb

import (
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/logger"
)

// PeerStats tracks connection success/failure statistics for a peer.
// It records attempt counts, success and failure timestamps, consecutive
// failures, and an exponential moving average of response time, which the
// tracker uses to judge whether a peer is reliable or stale.
// See also [PeerTracker], [GetStats].
type PeerStats struct {
	Hash              common.Hash
	SuccessCount      int
	FailureCount      int
	LastSuccess       time.Time
	LastFailure       time.Time
	LastAttempt       time.Time
	ConsecutiveFails  int
	TotalAttempts     int
	AvgResponseTimeMs int64

	// Tunnel builds the peer accepted, and those it rejected, that got no reply
	// or whose tunnel lost messages. Both halve every tunnelResultHalfLife.
	TunnelsAccepted float64
	TunnelsFailed   float64
	LastTunnel      time.Time
}

// PeerTracker maintains reputation/connectivity statistics for peers.
// Helps identify stale peers and prioritize reliable ones for tunnel building.
type PeerTracker struct {
	stats map[common.Hash]*PeerStats
	mu    sync.RWMutex
}

// Peer reliability/staleness thresholds.
const (
	lowSuccessRateThreshold  = 0.25 // Below this rate, peer is considered stale
	highSuccessRateThreshold = 0.75 // Above this rate, peer is considered reliable
	minAttemptsForStats      = 5    // Minimum attempts before success rate is meaningful
	consecutiveFailThreshold = 3    // Consecutive failures triggering staleness

	localFailureWeight  = 0 // Local/transient infrastructure issue (do not blame peer)
	ambiguousFailWeight = 1 // Unknown/transient peer path issue
	hardFailureWeight   = 2 // Strong peer-attributable failure signal

	tunnelResultHalfLife = time.Hour
	maxProvenPeers       = 40 // Same as the default maximum of fast peers in Java I2P
)

type peerFailureClass int

const (
	peerFailureClassAmbiguous peerFailureClass = iota
	peerFailureClassLocal
	peerFailureClassHard
)

// NewPeerTracker creates a new peer tracking system.
// It starts with an empty peer map, ready to record connection attempts and
// outcomes so callers can prioritize reliable peers for tunnel building.
// See also [PeerTracker], [PeerStats].
func NewPeerTracker() *PeerTracker {
	log.WithFields(logger.Fields{
		"at":     "NewPeerTracker",
		"reason": "initialization",
	}).Debug("Creating peer tracker for connection statistics")

	return &PeerTracker{
		stats: make(map[common.Hash]*PeerStats),
	}
}

// getOrCreateStats returns the PeerStats for the given hash, creating a new
// entry if one does not exist. The caller must hold pt.mu.
func (pt *PeerTracker) getOrCreateStats(hash common.Hash) *PeerStats {
	stats, exists := pt.stats[hash]
	if !exists {
		stats = &PeerStats{
			Hash: hash,
		}
		pt.stats[hash] = stats
	}
	return stats
}

// RecordAttempt records a connection attempt to a peer.
// It increments the total attempt count and updates the last-attempt time,
// establishing the baseline that success and failure records build on.
// See also [PeerTracker], [RecordSuccess], [RecordFailure].
func (pt *PeerTracker) RecordAttempt(hash common.Hash) {
	pt.mu.Lock()
	defer pt.mu.Unlock()

	stats := pt.getOrCreateStats(hash)

	stats.LastAttempt = time.Now()
	stats.TotalAttempts++

	log.WithFields(logger.Fields{
		"peer_hash":      shortHash(hash.String(), hashLogPrefixHexChars),
		"total_attempts": stats.TotalAttempts,
	}).Debug("Recorded connection attempt")
}

// RecordSuccess records a successful connection to a peer.
// It increments the success count, resets the consecutive-failure counter, and
// folds the response time into the moving average, signaling the peer is healthy.
// See also [PeerTracker], [RecordAttempt], [RecordFailure].
func (pt *PeerTracker) RecordSuccess(hash common.Hash, responseTimeMs int64) {
	pt.mu.Lock()
	defer pt.mu.Unlock()

	stats := pt.getOrCreateStats(hash)

	stats.SuccessCount++
	stats.LastSuccess = time.Now()
	stats.ConsecutiveFails = 0 // Reset consecutive failure counter

	// Update average response time using exponential moving average.
	// Alpha of 0.2 gives new samples 20% weight, providing a stable average
	// that smoothly adapts to changing conditions without being overly
	// reactive to individual outliers.
	if stats.AvgResponseTimeMs == 0 {
		stats.AvgResponseTimeMs = responseTimeMs
	} else {
		stats.AvgResponseTimeMs = int64(EMAAlpha*float64(responseTimeMs) + (1-EMAAlpha)*float64(stats.AvgResponseTimeMs))
	}

	log.WithFields(logger.Fields{
		"peer_hash":        shortHash(hash.String(), hashLogPrefixHexChars),
		"success_count":    stats.SuccessCount,
		"response_time_ms": responseTimeMs,
	}).Debug("Recorded successful connection")
}

// RecordTunnelBuild records whether a peer accepted a tunnel. A build without a
// reply counts as not accepted for each of its hops.
func (pt *PeerTracker) RecordTunnelBuild(hash common.Hash, accepted bool) {
	pt.mu.Lock()
	defer pt.mu.Unlock()

	now := time.Now()
	stats := pt.getOrCreateStats(hash)
	stats.TunnelsAccepted, stats.TunnelsFailed = stats.tunnelResults(now)
	stats.LastTunnel = now
	if accepted {
		stats.TunnelsAccepted++
	} else {
		stats.TunnelsFailed++
	}
}

// tunnelResults returns the tunnel build counts as of now.
func (s *PeerStats) tunnelResults(now time.Time) (accepted, failed float64) {
	decay := math.Exp2(-float64(now.Sub(s.LastTunnel)) / float64(tunnelResultHalfLife))
	return s.TunnelsAccepted * decay, s.TunnelsFailed * decay
}

// ProvenPeers returns up to maxProvenPeers of the given peers that accepted more
// of our recent tunnels than they failed, those with the best record.
func (pt *PeerTracker) ProvenPeers(peers []common.Hash) map[common.Hash]struct{} {
	pt.mu.RLock()
	defer pt.mu.RUnlock()

	now := time.Now()
	scores := make(map[common.Hash]float64)
	var proven []common.Hash
	for _, hash := range peers {
		stats, ok := pt.stats[hash]
		if !ok {
			continue
		}
		accepted, failed := stats.tunnelResults(now)
		if accepted > failed {
			scores[hash] = (accepted + 1) / (accepted + failed + 2)
			proven = append(proven, hash)
		}
	}
	sort.Slice(proven, func(i, j int) bool { return scores[proven[i]] > scores[proven[j]] })

	best := make(map[common.Hash]struct{})
	for _, hash := range proven[:min(len(proven), maxProvenPeers)] {
		best[hash] = struct{}{}
	}
	return best
}

// RecordFailure records a failed connection attempt to a peer.
// It classifies the failure reason and adds a weighted value to the
// consecutive-failure counter, so local or transient issues are blamed less
// than hard peer-attributable failures.
// See also [PeerTracker], [RecordAttempt], [RecordSuccess].
func (pt *PeerTracker) RecordFailure(hash common.Hash, reason string) {
	pt.mu.Lock()
	defer pt.mu.Unlock()

	stats := pt.getOrCreateStats(hash)
	failureClass := classifyFailureReason(reason)
	failWeight := failureWeightForClass(failureClass)

	stats.FailureCount++
	stats.LastFailure = time.Now()
	stats.ConsecutiveFails += failWeight

	log.WithFields(logger.Fields{
		"peer_hash":         shortHash(hash.String(), hashLogPrefixHexChars),
		"failure_count":     stats.FailureCount,
		"consecutive_fails": stats.ConsecutiveFails,
		"failure_weight":    failWeight,
		"failure_class":     failureClass.String(),
		"reason":            reason,
	}).Debug("Recorded connection failure")
}

func failureWeightForClass(class peerFailureClass) int {
	switch class {
	case peerFailureClassLocal:
		return localFailureWeight
	case peerFailureClassHard:
		return hardFailureWeight
	default:
		return ambiguousFailWeight
	}
}

func classifyFailureReason(reason string) peerFailureClass {
	r := strings.ToLower(reason)

	// Issue #55: a gateway we could not dial tells us about our reachability to
	// one address, not about that peer's suitability as a hop. Classifying it
	// as hard burned otherwise-good peers on every transient path failure,
	// which is what stopped pools from converging. Not the peer's fault.
	if containsAny(r, "gateway_unreachable") {
		return peerFailureClassLocal
	}

	// A build that reached the gateway and was refused downstream does
	// implicate the hop set.
	if containsAny(r, "build_failed_refused") {
		return peerFailureClassHard
	}

	// Transport establishment failures are peer-attributable: the peer advertised
	// addresses in their RouterInfo but we couldn't establish a session to them.
	// This indicates the peer is unreachable (firewalled, offline, bad addresses).
	if containsAny(
		r,
		"no transports available",
		"transport unavailable",
		"failed to establish outbound session",
		"failed to get session for gateway",
		"failed to dial",
		"connection refused",
		"no route to host",
		"i/o timeout",
		"handshake",
	) {
		return peerFailureClassHard
	}

	// Local infrastructure issues (not the peer's fault)
	if containsAny(
		r,
		"transport_not_ready",
		"context cancelled",
		"context canceled",
		"startup",
		"reply tunnel unavailable",
		"router identity not yet initialized",
	) {
		return peerFailureClassLocal
	}

	if containsAny(
		r,
		"permanent",
		"incompatible",
		"invalid routerinfo",
		"no valid address",
		"malformed",
		"banned",
	) {
		return peerFailureClassHard
	}

	return peerFailureClassAmbiguous
}

func (c peerFailureClass) String() string {
	switch c {
	case peerFailureClassLocal:
		return "local"
	case peerFailureClassHard:
		return "hard"
	default:
		return "ambiguous"
	}
}

func containsAny(s string, terms ...string) bool {
	for _, term := range terms {
		if strings.Contains(s, term) {
			return true
		}
	}
	return false
}

// RecordPermanentFailure records a structurally permanent connection failure
// (e.g. IPv6-only peer with no local IPv6, malformed RouterInfo with no valid
// address).  Unlike RecordFailure, which increments the consecutive-failure
// counter by one, this method immediately advances it to the staleness
// threshold so that IsLikelyStale() returns true on the very next call,
// preventing repeated wasted dial attempts to permanently unreachable peers.
func (pt *PeerTracker) RecordPermanentFailure(hash common.Hash, reason string) {
	pt.mu.Lock()
	defer pt.mu.Unlock()

	stats := pt.getOrCreateStats(hash)

	stats.FailureCount++
	stats.LastFailure = time.Now()
	if stats.ConsecutiveFails < consecutiveFailThreshold {
		stats.ConsecutiveFails = consecutiveFailThreshold
	}

	log.WithFields(logger.Fields{
		"peer_hash":         shortHash(hash.String(), hashLogPrefixHexChars),
		"failure_count":     stats.FailureCount,
		"consecutive_fails": stats.ConsecutiveFails,
		"reason":            reason,
	}).Debug("Recorded permanent connection failure — peer immediately marked stale")
}

// RecordPermanentFailureTransport implements transport.PeerConnNotifier.
// Called when a peer is structurally unreachable.
func (pt *PeerTracker) RecordPermanentFailureTransport(peerHash [32]byte, transportName, reason string) {
	hash := common.Hash(peerHash)
	pt.RecordPermanentFailure(hash, reason)
}

// RecordTransportSuccess implements transport.PeerConnNotifier.
// Called when a transport handshake completes successfully.
func (pt *PeerTracker) RecordTransportSuccess(peerHash [32]byte, transportName string, responseTimeMs int64) {
	hash := common.Hash(peerHash)
	pt.RecordSuccess(hash, responseTimeMs)
}

// RecordTransportFailure implements transport.PeerConnNotifier.
// Called when a transport dial or handshake fails.
func (pt *PeerTracker) RecordTransportFailure(peerHash [32]byte, transportName, reason string) {
	hash := common.Hash(peerHash)
	pt.RecordFailure(hash, reason)
}

// RecordTransportAttempt implements transport.PeerConnNotifier.
// Called just before a transport dial attempt begins.
func (pt *PeerTracker) RecordTransportAttempt(peerHash [32]byte, transportName string) {
	hash := common.Hash(peerHash)
	pt.RecordAttempt(hash)
}

// GetStats retrieves statistics for a peer.
// It returns a copy of the peer's stats so callers can inspect success rates
// and response times without mutating the tracker's internal state.
// See also [PeerTracker], [PeerStats].
func (pt *PeerTracker) GetStats(hash common.Hash) *PeerStats {
	pt.mu.RLock()
	defer pt.mu.RUnlock()

	if stats, exists := pt.stats[hash]; exists {
		// Return a copy to prevent external modification
		statsCopy := *stats
		return &statsCopy
	}
	return nil
}

// GetSuccessRate calculates the connection success rate for a peer.
// Returns a value between 0.0 and 1.0, or -1.0 if no attempts recorded.
func (pt *PeerTracker) GetSuccessRate(hash common.Hash) float64 {
	pt.mu.RLock()
	defer pt.mu.RUnlock()

	stats, exists := pt.stats[hash]
	if !exists || stats.TotalAttempts == 0 {
		return unknownSuccessRate // Unknown/no data
	}

	return float64(stats.SuccessCount) / float64(stats.TotalAttempts)
}

// isFast reports an average response time under 500ms over at least 3 attempts.
func (s *PeerStats) isFast() bool {
	const thresholdMs, minAttempts = 500, 3
	return s.TotalAttempts >= minAttempts &&
		s.AvgResponseTimeMs > 0 && s.AvgResponseTimeMs < thresholdMs
}

// isHighCapacity reports a success rate of at least 80% and an average response
// time under 1000ms over at least 5 attempts.
func (s *PeerStats) isHighCapacity() bool {
	const minSuccessRate, maxResponseMs, minAttempts = 0.80, 1000, 5
	return s.TotalAttempts >= minAttempts &&
		float64(s.SuccessCount)/float64(s.TotalAttempts) >= minSuccessRate &&
		s.AvgResponseTimeMs > 0 && s.AvgResponseTimeMs < maxResponseMs
}

// IsLikelyStale determines if a peer is likely offline/stale based on failure patterns.
// A peer is considered stale if:
// - It has 3+ consecutive failures, OR
// - Success rate < 25% with at least 5 attempts, OR
// - No successful connection in last hour with recent failures
func (pt *PeerTracker) IsLikelyStale(hash common.Hash) bool {
	pt.mu.RLock()
	defer pt.mu.RUnlock()

	stats, exists := pt.stats[hash]
	if !exists {
		return false // No data - assume peer is fine
	}

	return pt.isLikelyStaleLocked(stats, hash)
}

// isLikelyStaleLocked is IsLikelyStale for callers that hold pt.mu.
func (pt *PeerTracker) isLikelyStaleLocked(stats *PeerStats, hash common.Hash) bool {
	// Define the checks to perform on the peer.
	// All checks have the same signature: func(*PeerStats, common.Hash) bool
	checks := []func(*PeerStats, common.Hash) bool{
		pt.hasExcessiveConsecutiveFailures,
		pt.hasLowSuccessRate,
		pt.hasRecentFailuresWithoutSuccess,
	}

	// Run each check; if any returns true, the peer is stale.
	for _, check := range checks {
		if check(stats, hash) {
			return true
		}
	}

	return false
}

// hasExcessiveConsecutiveFailures checks if the peer has too many consecutive failures.
// Returns true if consecutive failures meet or exceed the threshold of 3.
func (pt *PeerTracker) hasExcessiveConsecutiveFailures(stats *PeerStats, hash common.Hash) bool {
	if stats.ConsecutiveFails >= consecutiveFailThreshold {
		log.WithFields(logger.Fields{
			"peer_hash":         shortHash(hash.String(), hashLogPrefixHexChars),
			"consecutive_fails": stats.ConsecutiveFails,
			"reason":            "high_consecutive_failures",
		}).Debug("Peer marked as likely stale")
		return true
	}
	return false
}

// hasLowSuccessRate checks if the peer's overall success rate is below acceptable threshold.
// Returns true if success rate is below 25% with at least 5 attempts.
func (pt *PeerTracker) hasLowSuccessRate(stats *PeerStats, hash common.Hash) bool {
	if stats.TotalAttempts >= minAttemptsForStats {
		successRate := float64(stats.SuccessCount) / float64(stats.TotalAttempts)
		if successRate < lowSuccessRateThreshold {
			log.WithFields(logger.Fields{
				"peer_hash":    shortHash(hash.String(), hashLogPrefixHexChars),
				"success_rate": successRate,
				"reason":       "low_success_rate",
			}).Debug("Peer marked as likely stale")
			return true
		}
	}
	return false
}

// hasRecentFailuresWithoutSuccess checks if the peer has recent failures with no recent successes.
// Returns true if peer has consecutive failures in the last hour but no success in that period.
func (pt *PeerTracker) hasRecentFailuresWithoutSuccess(stats *PeerStats, hash common.Hash) bool {
	hourAgo := time.Now().Add(-StalenessCheckWindow)
	if stats.ConsecutiveFails >= consecutiveFailThreshold && !stats.LastFailure.IsZero() && stats.LastFailure.After(hourAgo) {
		if stats.LastSuccess.IsZero() || stats.LastSuccess.Before(hourAgo) {
			log.WithFields(logger.Fields{
				"peer_hash":    shortHash(hash.String(), hashLogPrefixHexChars),
				"last_success": stats.LastSuccess,
				"last_failure": stats.LastFailure,
				"reason":       "no_recent_success_with_failures",
			}).Debug("Peer marked as likely stale")
			return true
		}
	}
	return false
}

// GetReliablePeers returns a list of peer hashes that are considered reliable.
// Reliable peers have: success rate >= 75%, or recent successful connections.
func (pt *PeerTracker) GetReliablePeers(minAttempts int) []common.Hash {
	pt.mu.RLock()
	defer pt.mu.RUnlock()

	var reliable []common.Hash

	for hash, stats := range pt.stats {
		// Require minimum attempts for statistical significance
		if stats.TotalAttempts < minAttempts {
			continue
		}

		// Skip peers with no recorded attempts to avoid 0/0 NaN
		if stats.TotalAttempts == 0 {
			continue
		}

		// Check success rate
		successRate := float64(stats.SuccessCount) / float64(stats.TotalAttempts)
		if successRate >= highSuccessRateThreshold {
			reliable = append(reliable, hash)
		}
	}

	log.WithFields(logger.Fields{
		"reliable_count": len(reliable),
		"total_tracked":  len(pt.stats),
		"min_attempts":   minAttempts,
	}).Debug("Retrieved reliable peers")

	return reliable
}

// PruneOldEntries removes tracking data for peers not seen recently.
// Helps prevent unbounded memory growth.
func (pt *PeerTracker) PruneOldEntries(maxAge time.Duration) int {
	pt.mu.Lock()
	defer pt.mu.Unlock()

	cutoff := time.Now().Add(-maxAge)
	pruned := 0

	for hash, stats := range pt.stats {
		// Remove if no recent activity
		if stats.LastAttempt.Before(cutoff) && stats.LastTunnel.Before(cutoff) {
			delete(pt.stats, hash)
			pruned++
		}
	}

	if pruned > 0 {
		log.WithFields(logger.Fields{
			"pruned_count": pruned,
			"max_age":      maxAge.String(),
			"remaining":    len(pt.stats),
		}).Info("Pruned old peer tracking entries")
	}

	return pruned
}

// GetSummary returns overall tracking statistics.
// It aggregates totals across all tracked peers, including the count of peers
// considered stale, for monitoring and debugging the tracker's health.
// See also [PeerTracker], [GetStats].
func (pt *PeerTracker) GetSummary() map[string]interface{} {
	pt.mu.RLock()
	defer pt.mu.RUnlock()

	totalPeers := len(pt.stats)
	totalAttempts := 0
	totalSuccesses := 0
	staleCount := 0

	for _, stats := range pt.stats {
		totalAttempts += stats.TotalAttempts
		totalSuccesses += stats.SuccessCount

		// Inline staleness check to avoid releasing the lock mid-iteration.
		// This mirrors the logic in IsLikelyStale/hasExcessiveConsecutiveFailures/
		// hasLowSuccessRate/hasRecentFailuresWithoutSuccess without acquiring a
		// separate RLock that would require us to drop our own.
		if isStaleUnlocked(stats) {
			staleCount++
		}
	}

	overallSuccessRate := 0.0
	if totalAttempts > 0 {
		overallSuccessRate = float64(totalSuccesses) / float64(totalAttempts)
	}

	return map[string]interface{}{
		"total_tracked_peers":  totalPeers,
		"total_attempts":       totalAttempts,
		"total_successes":      totalSuccesses,
		"overall_success_rate": overallSuccessRate,
		"likely_stale_peers":   staleCount,
	}
}

// ScorePeer returns a reliability score for a peer (0.0 to 1.0).
// Unknown peers (no tracking data) receive 0.5 (neutral).
// Reliable peers score higher; unreliable peers score lower.
func (pt *PeerTracker) ScorePeer(hash common.Hash) float64 {
	pt.mu.RLock()
	defer pt.mu.RUnlock()

	stats, exists := pt.stats[hash]
	if !exists {
		return neutralPeerScore // Unknown peer — neutral score
	}

	if stats.TotalAttempts < minAttemptsForStats {
		return neutralPeerScore // Insufficient data — neutral score
	}

	successRate := float64(stats.SuccessCount) / float64(stats.TotalAttempts)

	// Penalize peers with recent consecutive failures
	if stats.ConsecutiveFails > 0 {
		penalty := float64(stats.ConsecutiveFails) * consecutiveFailPenaltyPerFailure
		if penalty > maxConsecutiveFailPenalty {
			penalty = maxConsecutiveFailPenalty
		}
		successRate -= penalty
	}

	if successRate < 0.0 {
		return 0.0
	}
	return successRate
}

// isStaleUnlocked performs the staleness check without acquiring any locks.
// Caller must hold at least pt.mu.RLock.
func isStaleUnlocked(stats *PeerStats) bool {
	// Excessive consecutive failures (threshold: 3)
	if stats.ConsecutiveFails >= consecutiveFailThreshold {
		return true
	}
	// Low success rate with enough attempts
	if stats.TotalAttempts >= minAttemptsForStats {
		successRate := float64(stats.SuccessCount) / float64(stats.TotalAttempts)
		if successRate < lowSuccessRateThreshold {
			return true
		}
	}
	// Recent failures without recent success
	hourAgo := time.Now().Add(-StalenessCheckWindow)
	if stats.ConsecutiveFails >= consecutiveFailThreshold && !stats.LastFailure.IsZero() && stats.LastFailure.After(hourAgo) {
		if stats.LastSuccess.IsZero() || stats.LastSuccess.Before(hourAgo) {
			return true
		}
	}
	return false
}
