package tunnel

import (
	"sync"
	"sync/atomic"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/session_key"
	"github.com/go-i2p/crypto/rand"
	"github.com/go-i2p/crypto/tunnel"
	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/go-i2p/go-i2p/lib/tunnel/replycodes"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// Build reply codes per I2P specification (TUNNEL-CREATION).
// These are the codes a router returns in a tunnel build reply to tell the
// requester whether the tunnel was accepted or why it was rejected.
// Aliases of the canonical constants in lib/tunnel/replycodes.
// See [I2P Spec: Tunnel Creation ECIES](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/tunnel-creation-ecies.rst) for the tunnel build protocol.
const (
	BuildReplyCodeAccepted            = replycodes.TunnelBuildReplySuccess             // Tunnel accepted (0)
	BuildReplyCodeProbabilisticReject = replycodes.TunnelBuildReplyProbabilisticReject // Rejected: probabilistic reject (10)
	BuildReplyCodeTransientOverload   = replycodes.TunnelBuildReplyTransientOverload   // Rejected: transient overload (20)
	BuildReplyCodeBandwidth           = replycodes.TunnelBuildReplyBandwidth           // Rejected: bandwidth limit (30, used for most rejections)
	BuildReplyCodeCritical            = replycodes.TunnelBuildReplyCritical            // Rejected: critical (50, router shutdown, etc.)
)

// Rejection probability constants for participation load-based throttling.
// The probability ramps from normalZoneBaseProb at the soft limit to
// criticalZoneBaseProb at the critical threshold, then to 1.0 at maxParticipants.
const (
	criticalZoneSize     = 100  // Number of tunnel slots in the critical zone
	criticalZoneBaseProb = 0.90 // Rejection probability entering the critical zone
	criticalZoneScale    = 0.10 // Additional probability fraction across the critical zone
	criticalZoneFallback = 0.95 // Fallback probability when critical range is zero
	normalZoneBaseProb   = 0.50 // Rejection probability entering the normal (soft-limit) zone
	normalZoneScale      = 0.40 // Additional probability fraction across the normal zone
	normalZoneFallback   = 0.70 // Fallback probability when normal range is zero
)

// ParticipantManager coordinates all tunnel operations including participant tracking.
// It manages the lifecycle of tunnels where this router acts as an intermediate hop.
//
// Design decisions:
//   - Separate tracking for participants (where we relay) vs owned tunnels (where we originate)
//   - Automatic cleanup of expired participant tunnels
//   - Thread-safe concurrent access
//   - Simple map-based storage for O(1) lookup
//   - Configurable participation limits to protect against resource exhaustion
//   - Global rate limiting to protect against tunnel build flooding
//   - Note: Rate limiting is global (target-based), not per-source, because the tunnel
//     build protocol does not carry the initiating router's identity at intermediate hops
type ParticipantManager struct {
	// participants tracks tunnels where this router is an intermediate hop
	participants map[TunnelID]*Participant
	mu           sync.RWMutex

	// Participation limits (resource exhaustion protection)
	maxParticipants int  // Hard limit on participating tunnels
	limitsEnabled   bool // Whether limits are enforced

	// Global tunnel-build rate limiting
	sourceLimiter        *SourceLimiter // Rate limiter (global, target-based)
	sourceLimiterEnabled bool           // Whether rate limiting is enabled

	// refuseAllTransit, when non-zero, causes ProcessBuildRequest to reject
	// every incoming tunnel build request. Used by hidden-mode (and any
	// AcceptTunnels=false configuration) to refuse to participate as a transit
	// hop. Atomic for lock-free read/write from the build-request hot path.
	refuseAllTransit atomic.Bool

	// bandwidthLimitKBps is the router's total bandwidth limit in KB/s, used to
	// evaluate transit-tunnel build bandwidth options (i2pd GetBandwidthLimit).
	// Zero disables the bandwidth check. Atomic for lock-free read from the
	// build-request hot path.
	bandwidthLimitKBps atomic.Uint32

	// transitBandwidthFn optionally returns the router's current transit
	// bandwidth usage in bytes/s (i2pd GetTransitBandwidth). Nil/unset is
	// treated as zero usage. Stored atomically for lock-free hot-path reads.
	transitBandwidthFn atomic.Pointer[func() uint32]

	// transitWindowSec/transitWindowBytes track a coarse per-second moving
	// estimate of transit bytes successfully forwarded by this router.
	// This backs the default transit bandwidth provider when no external
	// provider is wired.
	transitWindowSec   atomic.Int64
	transitWindowBytes atomic.Uint64

	// Rejection statistics (atomic for lock-free access)
	rejectCountTotal  uint64 // Total rejections due to limits
	rejectCountRecent uint64 // Recent rejections (reset periodically)

	// endpointHandler and endpointForwarder receive the messages leaving tunnels
	// that end here. Guarded by mu.
	endpointHandler   func(TunnelID) MessageHandler
	endpointForwarder MessageForwarder

	// stopChan signals the cleanup goroutine to stop
	stopChan chan struct{}
	// stopOnce ensures Stop() is idempotent and safe to call multiple times
	stopOnce sync.Once
	// wg tracks background goroutines
	wg sync.WaitGroup
}

// NewManager creates a new tunnel manager with default configuration.
// Starts a background goroutine to clean up expired participants.
// For custom limits, use NewManagerWithConfig instead.
func NewManager() *ParticipantManager {
	return NewManagerWithConfig(config.Defaults().Tunnel)
}

// NewManagerWithConfig creates a new tunnel manager with the specified configuration.
// This allows customizing participation limits and other tunnel settings.
//
// Parameters:
// - cfg: TunnelDefaults containing limit configuration
//
// The manager will start a background cleanup goroutine automatically.
// If rate limiting is enabled, a SourceLimiter will also be created.
func NewManagerWithConfig(cfg config.TunnelDefaults) *ParticipantManager {
	maxParticipants := cfg.MaxParticipatingTunnels
	if maxParticipants <= 0 {
		maxParticipants = 15000 // Match config.TunnelDefaults default
		log.WithField("default_max", maxParticipants).Info("MaxParticipatingTunnels was zero, using default")
	}
	m := &ParticipantManager{
		participants:         make(map[TunnelID]*Participant),
		maxParticipants:      maxParticipants,
		limitsEnabled:        cfg.ParticipatingLimitsEnabled,
		sourceLimiterEnabled: cfg.PerSourceRateLimitEnabled,
		stopChan:             make(chan struct{}),
	}

	// Initialize rate limiter if enabled
	if cfg.PerSourceRateLimitEnabled {
		m.sourceLimiter = NewSourceLimiterWithConfig(cfg)
	}

	// Start background cleanup routine
	m.wg.Add(1)
	go m.cleanupLoop()

	log.WithFields(logger.Fields{
		"at":                     "NewManagerWithConfig",
		"phase":                  "tunnel_build",
		"reason":                 "tunnel manager initialized",
		"cleanup_interval":       managerCleanupInterval.String(),
		"max_participants":       m.maxParticipants,
		"limits_enabled":         m.limitsEnabled,
		"soft_limit":             m.softLimit(),
		"source_limiter_enabled": m.sourceLimiterEnabled,
	}).Info("tunnel manager started")
	return m
}

// AddParticipant registers a new participant tunnel.
// This is called when this router accepts a tunnel build request
// and agrees to relay traffic as an intermediate hop.
//
// Parameters:
// - p: the participant tunnel to track
//
// Returns an error if the participant is nil or already exists.
func (m *ParticipantManager) AddParticipant(p *Participant) error {
	if p == nil {
		log.WithFields(logger.Fields{
			"at":     "Manager.AddParticipant",
			"phase":  "tunnel_build",
			"reason": "nil_participant_rejected",
		}).Error("cannot add nil participant")
		return oops.Errorf("cannot add nil participant")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	tunnelID := p.TunnelID()
	if _, exists := m.participants[tunnelID]; exists {
		log.WithFields(logger.Fields{
			"at":        "Manager.AddParticipant",
			"phase":     "tunnel_build",
			"reason":    "duplicate_tunnel_id",
			"tunnel_id": tunnelID,
		}).Warn("participant already exists, rejecting duplicate")
		return oops.Errorf("participant with tunnel ID %d already exists", tunnelID)
	}

	m.participants[tunnelID] = p
	log.WithFields(logger.Fields{
		"at":                "Manager.AddParticipant",
		"phase":             "tunnel_build",
		"reason":            "registered_for_relay",
		"tunnel_id":         tunnelID,
		"participant_count": len(m.participants),
	}).Debug("added participant tunnel")

	return nil
}

// RemoveParticipant removes a participant tunnel by its tunnel ID.
// This is called when a tunnel expires or is no longer needed.
//
// Returns true if the participant was found and removed, false otherwise.
func (m *ParticipantManager) RemoveParticipant(tunnelID TunnelID) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	if p, exists := m.participants[tunnelID]; exists {
		p.stop()
		delete(m.participants, tunnelID)
		log.WithFields(logger.Fields{
			"at":        "Manager.RemoveParticipant",
			"reason":    "cleanup_or_expiry",
			"tunnel_id": tunnelID,
		}).Debug("removed participant tunnel")
		return true
	}

	log.WithFields(logger.Fields{
		"at":        "Manager.RemoveParticipant",
		"reason":    "not_found",
		"tunnel_id": tunnelID,
	}).Debug("participant tunnel not found for removal")
	return false
}

// GetParticipant retrieves a participant tunnel by its ID.
// Returns nil if no participant exists with the given ID.
//
// This is used when processing incoming TunnelData messages to find
// the appropriate participant to handle decryption and forwarding.
func (m *ParticipantManager) GetParticipant(tunnelID TunnelID) *Participant {
	m.mu.RLock()
	defer m.mu.RUnlock()

	participant := m.participants[tunnelID]
	if participant == nil {
		log.WithFields(logger.Fields{
			"at":        "Manager.GetParticipant",
			"reason":    "not_found",
			"tunnel_id": tunnelID,
		}).Debug("participant tunnel not found")
	}
	return participant
}

// ParticipantCount returns the current number of participant tunnels.
// This is useful for monitoring and statistics.
func (m *ParticipantManager) ParticipantCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return len(m.participants)
}

// MaxParticipants returns the maximum allowed number of participant tunnels.
// This is the hard limit used for congestion monitoring (PROP_162).
func (m *ParticipantManager) MaxParticipants() int {
	return m.maxParticipants
}

// softLimit returns 50% of maxParticipants.
// This is always derived, not independently configured.
// Probabilistic rejection starts at the soft limit.
func (m *ParticipantManager) softLimit() int {
	return m.maxParticipants / softLimitDivisor
}

// CanAcceptParticipant checks if we can accept a new participating tunnel.
// This implements a two-tier rejection system:
// 1. Soft limit (50% of max): probabilistic rejection starts, increasing toward hard limit
// 2. Hard limit (max): always reject
//
// The probabilistic rejection uses dynamic scaling:
// - From soft limit to critical threshold (last 100): 50% → 90% rejection
// - In critical zone (last 100 tunnels): 90% → 100% rejection
//
// Returns:
// - canAccept: true if the tunnel build request should be accepted
// - reason: human-readable reason if rejected (empty string if accepted)
func (m *ParticipantManager) CanAcceptParticipant() (bool, string) {
	if !m.limitsEnabled {
		return true, ""
	}

	m.mu.RLock()
	count := len(m.participants)
	m.mu.RUnlock()

	if rejected, reason := m.checkHardLimit(count); rejected {
		return false, reason
	}

	if rejected, reason := m.checkSoftLimit(count); rejected {
		return false, reason
	}

	return true, ""
}

// checkHardLimit verifies if we've reached the maximum participant count.
// Returns (rejected, reason) where rejected is true if at hard limit.
func (m *ParticipantManager) checkHardLimit(count int) (bool, string) {
	if count < m.maxParticipants {
		return false, ""
	}

	atomic.AddUint64(&m.rejectCountTotal, 1)
	atomic.AddUint64(&m.rejectCountRecent, 1)
	log.WithFields(logger.Fields{
		"at":                "Manager.CanAcceptParticipant",
		"phase":             "tunnel_build",
		"reason":            "hard_limit_reached",
		"participant_count": count,
		"max_participants":  m.maxParticipants,
	}).Debug("rejecting tunnel build: hard limit reached")
	return true, "hard_limit_reached"
}

// checkSoftLimit applies probabilistic rejection based on current load.
// Returns (rejected, reason) where rejected is true if probabilistically rejected.
func (m *ParticipantManager) checkSoftLimit(count int) (bool, string) {
	softLimitValue := m.softLimit()
	if count < softLimitValue {
		return false, ""
	}

	rejectProb := m.calculateRejectProbability(count, softLimitValue)

	if rand.Float64() < rejectProb {
		atomic.AddUint64(&m.rejectCountTotal, 1)
		atomic.AddUint64(&m.rejectCountRecent, 1)
		log.WithFields(logger.Fields{
			"at":                 "Manager.CanAcceptParticipant",
			"phase":              "tunnel_build",
			"reason":             "soft_limit_probabilistic_reject",
			"participant_count":  count,
			"soft_limit":         softLimitValue,
			"reject_probability": rejectProb,
		}).Debug("rejecting tunnel build: soft limit probabilistic rejection")
		return true, "soft_limit_probabilistic_reject"
	}

	return false, ""
}

// calculateRejectProbability computes the rejection probability based on load.
// Uses dynamic scaling with a critical zone for the last 100 tunnels.
func (m *ParticipantManager) calculateRejectProbability(count, softLimitValue int) float64 {
	criticalThreshold := m.maxParticipants - criticalZoneSize
	if criticalThreshold < softLimitValue {
		criticalThreshold = softLimitValue
	}

	if count >= criticalThreshold {
		return m.calculateCriticalZoneProbability(count, criticalThreshold)
	}
	return m.calculateNormalZoneProbability(count, softLimitValue, criticalThreshold)
}

// calculateCriticalZoneProbability returns rejection probability for critical zone (90% → 100%).
func (m *ParticipantManager) calculateCriticalZoneProbability(count, criticalThreshold int) float64 {
	criticalRange := float64(m.maxParticipants - criticalThreshold)
	if criticalRange > 0 {
		criticalRatio := float64(count-criticalThreshold) / criticalRange
		return criticalZoneBaseProb + (criticalZoneScale * criticalRatio)
	}
	return criticalZoneFallback
}

// calculateNormalZoneProbability returns rejection probability for soft limit zone (50% → 90%).
func (m *ParticipantManager) calculateNormalZoneProbability(count, softLimitValue, criticalThreshold int) float64 {
	normalRange := float64(criticalThreshold - softLimitValue)
	if normalRange > 0 {
		normalRatio := float64(count-softLimitValue) / normalRange
		return normalZoneBaseProb + (normalZoneScale * normalRatio)
	}
	return normalZoneFallback
}

// GetRejectStats returns the current rejection statistics.
// Returns total rejections and recent rejections since last reset.
func (m *ParticipantManager) GetRejectStats() (total, recent uint64) {
	return atomic.LoadUint64(&m.rejectCountTotal), atomic.LoadUint64(&m.rejectCountRecent)
}

// ResetRecentRejectCount resets the recent rejection counter.
// This is typically called periodically for monitoring purposes.
func (m *ParticipantManager) ResetRecentRejectCount() {
	atomic.StoreUint64(&m.rejectCountRecent, 0)
}

// GetLimitConfig returns the current participation limit configuration.
// Returns maxParticipants, softLimit, and whether limits are enabled.
func (m *ParticipantManager) GetLimitConfig() (maxParticipants, softLimit int, limitsEnabled bool) {
	return m.maxParticipants, m.softLimit(), m.limitsEnabled
}

// SetRefuseAllTransit toggles unconditional rejection of incoming tunnel build
// requests. When true, ProcessBuildRequest rejects every request before any
// other limit check. Used by hidden-mode operation and by AcceptTunnels=false
// to ensure the router never serves as a transit hop.
func (m *ParticipantManager) SetRefuseAllTransit(refuse bool) {
	m.refuseAllTransit.Store(refuse)
	log.WithFields(logger.Fields{
		"at":     "Manager.SetRefuseAllTransit",
		"refuse": refuse,
	}).Info("transit-tunnel acceptance policy updated")
}

// RefuseAllTransit reports whether the manager is currently rejecting all
// incoming tunnel build requests.
func (m *ParticipantManager) RefuseAllTransit() bool {
	return m.refuseAllTransit.Load()
}

// ProcessBuildRequest validates a tunnel build request against all limits.
// This should be called before accepting any participating tunnel.
//
// Parameters:
// - sourceHash: The router hash of the requester (from BuildRequestRecord.OurIdent)
//
// Returns:
// - accepted: Whether the request should be accepted
// - rejectCode: I2P-compliant rejection code if not accepted (0 if accepted)
// - reason: Human-readable reason for logging (empty if accepted)
//
// Note: Per I2P specification, we use BuildReplyCodeBandwidth (30) for most
// rejections to hide the specific rejection reason from peers.
func (m *ParticipantManager) ProcessBuildRequest(targetHash common.Hash) (accepted bool, rejectCode byte, reason string) {
	// Check 0: hidden / no-transit mode — reject everything before consulting
	// participation limits or rate limiters.
	if m.refuseAllTransit.Load() {
		log.WithFields(logger.Fields{
			"at":     "Manager.ProcessBuildRequest",
			"phase":  "tunnel_build",
			"target": truncateHash(targetHash),
			"reason": "transit_refused_hidden_or_no_transit_mode",
			"action": "reject_build_request",
		}).Debug("rejecting tunnel build request: router is configured to refuse all transit")
		return false, BuildReplyCodeBandwidth, "transit_refused"
	}

	// Check 1: Global participating tunnel limit
	if canAccept, limitReason := m.CanAcceptParticipant(); !canAccept {
		log.WithFields(logger.Fields{
			"at":                "Manager.ProcessBuildRequest",
			"phase":             "tunnel_build",
			"target":            truncateHash(targetHash),
			"reason":            limitReason,
			"action":            "reject_build_request",
			"participant_count": m.ParticipantCount(),
		}).Warn("rejecting tunnel build request due to global limit")

		// Use BANDWIDTH to hide specific rejection reason per I2P spec
		return false, BuildReplyCodeBandwidth, limitReason
	}

	// Source limiter intentionally bypassed here: this call path only has the
	// target hash from the build record (typically our own hash), not a true
	// requester identity. Using it as a source key causes global self-throttling.

	return true, 0, ""
}

// SetBandwidthLimitKBps configures the router's total bandwidth limit in KB/s
// used when evaluating transit-tunnel build bandwidth options. A value of zero
// disables the bandwidth check (build requests are accepted regardless of the
// "m"/"r" options). Safe for concurrent use.
func (m *ParticipantManager) SetBandwidthLimitKBps(kbps uint32) {
	m.bandwidthLimitKBps.Store(kbps)
}

// SetTransitBandwidthProvider sets the callback that reports the router's
// current transit bandwidth usage in bytes/s. Passing nil clears the provider,
// in which case usage is treated as zero. Safe for concurrent use.
func (m *ParticipantManager) SetTransitBandwidthProvider(fn func() uint32) {
	if fn == nil {
		m.transitBandwidthFn.Store(nil)
		return
	}
	m.transitBandwidthFn.Store(&fn)
}

// ObserveTransitForwardedBytes records bytes successfully forwarded through
// transit participation paths. The counter is maintained in 1-second buckets
// so it can be queried as an approximate bytes/second usage signal.
func (m *ParticipantManager) ObserveTransitForwardedBytes(n int) {
	if n <= 0 {
		return
	}
	nowSec := time.Now().Unix()
	prevSec := m.transitWindowSec.Load()
	if prevSec != nowSec {
		if m.transitWindowSec.CompareAndSwap(prevSec, nowSec) {
			m.transitWindowBytes.Store(0)
		}
	}
	m.transitWindowBytes.Add(uint64(n))
}

// GetTransitBandwidthBytesPerSecond returns the current per-second transit
// forwarding estimate in bytes/s. If no bytes were observed in the current
// second, it returns 0.
func (m *ParticipantManager) GetTransitBandwidthBytesPerSecond() uint32 {
	nowSec := time.Now().Unix()
	if m.transitWindowSec.Load() != nowSec {
		return 0
	}
	b := m.transitWindowBytes.Load()
	if b > uint64(^uint32(0)) {
		return ^uint32(0)
	}
	return uint32(b)
}

// EvaluateBuildBandwidth applies the i2pd transit-tunnel bandwidth policy to a
// build request's bandwidth options (minKBps from the "m" option and
// requestedKBps from the "r" option, both in KB/s; zero means unspecified).
//
// It returns:
//   - rejectCode: BuildReplyCodeBandwidth (30) when the requested minimum cannot
//     be honored, otherwise 0.
//   - availableKBps: the bandwidth (KB/s) to advertise back to the tunnel creator
//     in the reply's "b" option, or 0 when there is nothing to advertise.
//
// This mirrors i2pd's TransitTunnel build-record handling: bandwidth options are
// expressed in KB/s while the configured limit and current usage are compared in
// bytes/s. When no bandwidth limit is configured the request is accepted and
// nothing is advertised.
func (m *ParticipantManager) EvaluateBuildBandwidth(minKBps, requestedKBps uint32) (rejectCode byte, availableKBps uint32) {
	limitKBps := m.bandwidthLimitKBps.Load()
	if limitKBps == 0 {
		return 0, 0
	}
	limitBytes := uint64(limitKBps) * bytesPerKiB

	var useBytes uint64
	if fnPtr := m.transitBandwidthFn.Load(); fnPtr != nil {
		useBytes = uint64((*fnPtr)())
	}

	// Minimum bandwidth gate: reject if the required minimum plus current usage
	// would exceed the configured limit.
	if minKBps > 0 {
		if uint64(minKBps)*bytesPerKiB+useBytes > limitBytes {
			return BuildReplyCodeBandwidth, 0
		}
	}

	// Requested bandwidth: compute what we can actually offer back to the creator.
	if requestedKBps > 0 {
		if useBytes < limitBytes {
			availBytes := limitBytes - useBytes
			if uint64(requestedKBps)*bytesPerKiB > availBytes {
				availableKBps = uint32(availBytes / bytesPerKiB)
			} else {
				availableKBps = requestedKBps
			}
		} else {
			return BuildReplyCodeBandwidth, 0
		}
	}

	return 0, availableKBps
}

// RegisterParticipant creates and registers a new participating tunnel.
// This is called after ProcessBuildRequest returns accepted=true.
//
// Parameters:
// - tunnelID: The tunnel ID for the participating tunnel
// - sourceHash: The router hash of the requester (used for tracking)
// - expiry: When the tunnel participation expires
// - layerKey, ivKey: Keys for tunnel layer decryption
// - nextHopIdent: Router hash of the next hop for routing (may be empty)
// - nextHopTunnel: Tunnel ID at the next hop for routing (0 = direct to router)
// - flag: The build record's flag, FlagIBGW or FlagOBEP at the ends of a tunnel
//
// Returns an error if registration fails.
func (m *ParticipantManager) RegisterParticipant(tunnelID TunnelID, sourceHash common.Hash, expiry time.Time, layerKey, ivKey session_key.SessionKey, nextHopIdent common.Hash, nextHopTunnel TunnelID, flag int) error {
	// Calculate lifetime from expiry
	lifetime := time.Until(expiry)
	if lifetime <= 0 {
		return oops.Errorf("tunnel expiry is in the past")
	}

	// F062 defense-in-depth: zero layer/IV keys are never valid on the wire.
	// For STBM builds the keys are HKDF-derived from the Noise chaining key
	// (see i2np.decryptShortRecord); a zero key here means the derivation was
	// skipped, and registering it would create a participant tunnel that cannot
	// decrypt any real tunnel data.
	if layerKey == (session_key.SessionKey{}) {
		return oops.Errorf("cannot register participant for tunnel %d: layer key is zero", tunnelID)
	}
	if ivKey == (session_key.SessionKey{}) {
		return oops.Errorf("cannot register participant for tunnel %d: IV key is zero", tunnelID)
	}

	// Create the tunnel encryption using the layer and IV keys from the build request
	// Convert session_key.SessionKey to tunnel.TunnelKey (both are [32]byte)
	var tunnelLayerKey, tunnelIVKey tunnel.TunnelKey
	copy(tunnelLayerKey[:], layerKey[:])
	copy(tunnelIVKey[:], ivKey[:])

	encryption, err := tunnel.NewAESEncryptor(tunnelLayerKey, tunnelIVKey)
	if err != nil {
		return oops.Errorf("failed to create tunnel encryption: %w", err)
	}

	// Create the participant with proper encryption and next hop routing info
	now := time.Now()
	participant := &Participant{
		tunnelID:      tunnelID,
		createdAt:     now,
		encryption:    encryption,
		nextHopIdent:  nextHopIdent,
		nextHopTunnel: nextHopTunnel,
	}
	// Pin the previous hop to the build request's source: only that router holds
	// the layer key and may feed this tunnel. A zero sourceHash leaves the
	// participant unpinned (any source accepted).
	participant.PinPrevHop(sourceHash)
	// Initialize atomic fields
	participant.lifetime.Store(int64(lifetime))
	participant.lastActivity.Store(now.UnixNano())
	participant.idleTimeout.Store(int64(DefaultIdleTimeout))

	if err := m.assignRole(participant, flag); err != nil {
		return err
	}

	// Add to tracking
	err = m.AddParticipant(participant)
	if err != nil {
		participant.stop()
		return oops.Errorf("failed to add participant: %w", err)
	}

	log.WithFields(logger.Fields{
		"at":              "Manager.RegisterParticipant",
		"phase":           "tunnel_build",
		"tunnel_id":       tunnelID,
		"source_hash":     logutil.HashPrefix(sourceHash),
		"next_hop_ident":  logutil.HashPrefix(nextHopIdent),
		"next_hop_tunnel": nextHopTunnel,
		"lifetime":        lifetime,
	}).Debug("registered participating tunnel")

	return nil
}

// SetEndpointDelivery configures where messages go when they leave a tunnel that
// ends at this router: handler gets those addressed to us, forwarder the rest.
func (m *ParticipantManager) SetEndpointDelivery(handler func(TunnelID) MessageHandler, forwarder MessageForwarder) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.endpointHandler = handler
	m.endpointForwarder = forwarder
}

// assignRole sets up the participant as a gateway or endpoint if flag says so.
func (m *ParticipantManager) assignRole(p *Participant, flag int) error {
	// The participant adds our layer itself, so its gateway or endpoint has none.
	noLayers := &LayeredEncryptor{}
	switch flag & (FlagIBGW | FlagOBEP) {
	case FlagIBGW | FlagOBEP:
		return oops.Errorf("tunnel %d cannot have us as both gateway and endpoint", p.tunnelID)
	case FlagIBGW:
		gateway, err := NewGateway(p.tunnelID, noLayers, p.nextHopTunnel)
		if err != nil {
			return oops.Wrapf(err, "failed to create gateway for tunnel %d", p.tunnelID)
		}
		p.gateway = gateway
	case FlagOBEP:
		m.mu.RLock()
		handler, forwarder := m.endpointHandler, m.endpointForwarder
		m.mu.RUnlock()
		if handler == nil || forwarder == nil {
			return oops.Errorf("cannot be the endpoint of tunnel %d: delivery not configured", p.tunnelID)
		}
		endpoint, err := NewEndpoint(p.tunnelID, noLayers, handler(p.tunnelID))
		if err != nil {
			return oops.Wrapf(err, "failed to create endpoint for tunnel %d", p.tunnelID)
		}
		endpoint.SetForwarder(forwarder)
		p.endpoint = endpoint
	}
	return nil
}

// GetSourceLimiterStats returns statistics about per-source rate limiting.
// Returns nil if source limiting is not enabled.
func (m *ParticipantManager) GetSourceLimiterStats() *SourceLimiterStats {
	if m.sourceLimiter == nil {
		return nil
	}
	stats := m.sourceLimiter.GetStats()
	return &stats
}

// TunnelLimitStats provides visibility into protection mechanisms.
// It exposes the counters behind the manager's two-tier participant
// rejection (soft limit and probabilistic rejection) so operators can see
// how often builds are being turned away.
type TunnelLimitStats struct {
	// Global limits
	CurrentParticipants    int
	MaxParticipants        int
	SoftLimitParticipants  int // Always 50% of MaxParticipants
	GlobalRejectionsTotal  uint64
	GlobalRejectionsRecent uint64

	// Per-source limits (nil if not enabled)
	SourceLimiter *SourceLimiterStats

	// Health indicators
	AtSoftLimit bool
	AtHardLimit bool
}

// GetLimitStats returns comprehensive statistics about all protection mechanisms.
func (m *ParticipantManager) GetLimitStats() TunnelLimitStats {
	current := m.ParticipantCount()
	total, recent := m.GetRejectStats()
	softLimit := m.softLimit()

	stats := TunnelLimitStats{
		CurrentParticipants:    current,
		MaxParticipants:        m.maxParticipants,
		SoftLimitParticipants:  softLimit,
		GlobalRejectionsTotal:  total,
		GlobalRejectionsRecent: recent,
		AtSoftLimit:            current >= softLimit,
		AtHardLimit:            current >= m.maxParticipants,
	}

	if m.sourceLimiter != nil {
		sourceLimiterStats := m.sourceLimiter.GetStats()
		stats.SourceLimiter = &sourceLimiterStats
	}

	return stats
}

// cleanupLoop runs in a background goroutine and periodically
// removes expired participant tunnels.
//
// Design decisions:
// - Runs every managerCleanupInterval (tunnels typically last 10 minutes)
// - Logs statistics about cleaned up tunnels
// - Gracefully stops when stopChan is closed
func (m *ParticipantManager) cleanupLoop() {
	defer m.wg.Done()

	ticker := time.NewTicker(managerCleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopChan:
			log.WithFields(logger.Fields{
				"at":     "Manager.cleanupLoop",
				"reason": "shutdown_signal",
			}).Debug("tunnel manager cleanup loop stopping")
			return
		case <-ticker.C:
			m.cleanupExpiredParticipants()
		}
	}
}

// cleanupExpiredParticipants removes participant tunnels that have expired or are idle.
// Tunnels are considered expired after their configured lifetime (typically 10 minutes).
// Tunnels are considered idle if no data has been processed within the idle timeout (2 minutes).
// Dropping idle tunnels helps mitigate resource exhaustion attacks where attackers
// request excessive tunnels but send no data through them.
func (m *ParticipantManager) cleanupExpiredParticipants() {
	m.mu.Lock()
	defer m.mu.Unlock()

	expired, idle := m.categorizeParticipants()
	m.removeParticipants(expired, idle)
	m.logCleanupResults(expired, idle)
}

// categorizeParticipants separates participants into expired and idle lists.
func (m *ParticipantManager) categorizeParticipants() (expired, idle []TunnelID) {
	now := time.Now()
	for id, p := range m.participants {
		if p.IsExpired(now) {
			expired = append(expired, id)
		} else if p.IsIdle(now) {
			idle = append(idle, id)
		}
	}
	return expired, idle
}

// removeParticipants deletes the specified tunnel IDs from the participants map.
func (m *ParticipantManager) removeParticipants(expired, idle []TunnelID) {
	for _, ids := range [][]TunnelID{expired, idle} {
		for _, id := range ids {
			m.participants[id].stop()
			delete(m.participants, id)
		}
	}
}

// logCleanupResults logs information about cleaned up tunnels.
func (m *ParticipantManager) logCleanupResults(expired, idle []TunnelID) {
	if len(expired) > 0 {
		log.WithFields(logger.Fields{
			"at":        "Manager.cleanupExpiredParticipants",
			"phase":     "tunnel_build",
			"reason":    "expiry_maintenance",
			"count":     len(expired),
			"remaining": len(m.participants),
		}).Info("cleaned up expired participant tunnels")
	}

	if len(idle) > 0 {
		log.WithFields(logger.Fields{
			"at":        "Manager.cleanupExpiredParticipants",
			"phase":     "tunnel_build",
			"reason":    "idle_tunnel_dropped",
			"count":     len(idle),
			"remaining": len(m.participants),
		}).Warn("dropped idle participant tunnels (potential resource exhaustion attack mitigation)")
	}
}

// Stop gracefully stops the tunnel manager.
// Waits for background goroutines to finish.
// Also stops the source limiter if it was enabled.
//
// This should be called during router shutdown.
func (m *ParticipantManager) Stop() {
	log.WithFields(logger.Fields{
		"at":     "Manager.Stop",
		"reason": "shutdown_requested",
	}).Info("stopping tunnel manager")
	m.stopOnce.Do(func() {
		close(m.stopChan)
	})
	m.wg.Wait()

	// Stop the source limiter if it exists
	if m.sourceLimiter != nil {
		m.sourceLimiter.Stop()
	}

	m.mu.Lock()
	participantCount := len(m.participants)
	for _, p := range m.participants {
		p.stop()
	}
	m.participants = make(map[TunnelID]*Participant)
	m.mu.Unlock()

	log.WithFields(logger.Fields{
		"at":                   "Manager.Stop",
		"reason":               "shutdown_complete",
		"cleared_participants": participantCount,
	}).Info("tunnel manager stopped")
}
