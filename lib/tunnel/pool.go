package tunnel

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/go-i2p/go-i2p/lib/tunnel/replycodes"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// TunnelState represents the current state of a tunnel during building.
// The pool tracks one TunnelState per tunnel so it can decide when to
// rebuild, expire, or select tunnels for message delivery.
type TunnelState struct {
	mu              sync.RWMutex
	ID              TunnelID
	GatewayTunnelID TunnelID         // Inbound gateway receive tunnel ID (for reply routing)
	Hops            []common.Hash    // Router hashes for each hop
	State           TunnelBuildState // Current build state
	CreatedAt       time.Time        // When tunnel building started
	ResponseCount   int              // Number of responses received
	Responses       []BuildResponse  // Responses from each hop
	IsInbound       bool             // True if this is an inbound tunnel

	// Layers holds each hop's tunnel layer and IV key plus the tunnel IDs that
	// hop reads, in tunnel PATH order: index 0 is hop 0 (the gateway) and the
	// last index is the endpoint. The tunnel creator must apply every hop's
	// layer to an outbound message, because each hop removes exactly one layer
	// and forwards the rest; without all of them the endpoint can never decrypt.
	//
	// These keys are the ones the builder derived and installed on the build
	// records (see i2np.TunnelManager.updateLayerKeys), so they are byte-for-byte
	// the keys each remote hop installs on itself when it accepts the build.
	// Populating them here is what makes the creator-side gateway path usable at
	// runtime: before this, the per-hop layer keys were discarded as soon as the
	// build reply arrived and the pending build was deleted, so nothing in the
	// process could build a correctly layered tunnel message.
	Layers []TunnelLayer

	// GatewayHash is the hop-0 router's identity hash, i.e. the peer the
	// layered TunnelData records must be addressed to. It is the first entry of
	// Hops, stored separately so callers do not have to index into a slice they
	// may mutate.
	GatewayHash common.Hash

	// gatewayMemo caches the creator-side gateway built from Layers so sends do
	// not rebuild one AES encryptor per hop per message. Guarded by mu.
	gatewayMemo *Gateway
}

// CreatorGateway returns the gateway for sending as this tunnel's creator,
// building it once from the retained layers and caching the result.
//
// Returns ErrNoLayerKeys / ErrLayerKeyIncomplete if the build did not retain a
// complete key set; callers must treat that as "this tunnel cannot carry
// outbound traffic" rather than falling back to sending unencapsulated data.
func (t *TunnelState) CreatorGateway() (*Gateway, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.gatewayMemo != nil {
		return t.gatewayMemo, nil
	}
	gw, err := newGatewayFromStateLocked(t)
	if err != nil {
		return nil, err
	}
	t.gatewayMemo = gw
	return gw, nil
}

// TunnelLayer is one hop's encryption layer and the routing identifiers that
// hop reads, captured by the tunnel creator at build time.
type TunnelLayer struct {
	// LayerKey and IVKey are the AES keys this hop uses for its tunnel layer.
	LayerKey [32]byte
	IVKey    [32]byte

	// ReceiveTunnel is the tunnel ID this hop looks incoming records up by. For
	// hop 0 it is the ID written in the clear at the front of every record we
	// send into the tunnel.
	ReceiveTunnel TunnelID

	// NextTunnel is the tunnel ID this hop forwards to. For the endpoint hop it
	// is the reply tunnel rather than a forward target.
	NextTunnel TunnelID
}

// LayerCount returns the number of retained hop layers.
func (t *TunnelState) LayerCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.Layers)
}

// SetLayers records the per-hop layers retained from a build. Replaces any
// previously retained set.
func (t *TunnelState) SetLayers(layers []TunnelLayer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(layers) == 0 {
		t.Layers = nil
		return
	}
	cp := make([]TunnelLayer, len(layers))
	copy(cp, layers)
	t.Layers = cp
	// New keys mean the cached creator-side gateway is stale.
	t.gatewayMemo = nil
}

// GetLayers returns a copy of the retained per-hop layers in path order, or nil
// if the tunnel's build did not retain them.
func (t *TunnelState) GetLayers() []TunnelLayer {
	return t.snapshotLayers()
}

// snapshotLayers copies the retained layers so callers can build encryptors
// without holding the state lock or racing a tunnel reset.
func (t *TunnelState) snapshotLayers() []TunnelLayer {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if len(t.Layers) == 0 {
		return nil
	}
	out := make([]TunnelLayer, len(t.Layers))
	copy(out, t.Layers)
	return out
}

// SetState updates the tunnel build state with proper synchronization.
func (t *TunnelState) SetState(s TunnelBuildState) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.State = s
}

// GetState reads the tunnel build state with proper synchronization.
func (t *TunnelState) GetState() TunnelBuildState {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.State
}

// TunnelBuildState represents different states during tunnel building
type TunnelBuildState int

const (
	// TunnelBuilding indicates that tunnel construction is currently in progress.
	// The pool tracks these tunnels so it can expire them if the build does not
	// complete within the build timeout.
	TunnelBuilding TunnelBuildState = iota
	// TunnelReady indicates the tunnel has been built and can carry traffic.
	// Only tunnels in this state are returned by GetActiveTunnels and
	// SelectTunnel.
	TunnelReady
	// TunnelFailed indicates the tunnel build failed or the tunnel expired.
	// The pool removes these tunnels and may retry the build.
	TunnelFailed
)

const (
	// tunnelBuildTimeout is the maximum time a tunnel may remain in the
	// TunnelBuilding state before being treated as an expired in-flight build.
	// Matches the I2P spec's 90-second VTBRM deadline.
	tunnelBuildTimeout = 90 * time.Second

	// BuildTimeout is the exported form of tunnelBuildTimeout for packages
	// that need to schedule operations relative to the build deadline
	// (e.g. the startup reachability check in the router).
	BuildTimeout = tunnelBuildTimeout

	// autoFallbackThreshold is the number of consecutive exploratory build
	// timeouts that trigger the hop-reduction auto-fallback when no public
	// address is available.
	autoFallbackThreshold = 3

	defaultPeerCooldown   = 5 * time.Minute
	localFailureCooldown  = 90 * time.Second
	ambiguousFailureDecay = 3 * time.Minute
	hardFailureCooldown   = 10 * time.Minute
	minAdaptiveCooldown   = 30 * time.Second
	maxAdaptiveCooldown   = 15 * time.Minute

	// softRejectBaseCooldown is the starting penalty for a SOFT build rejection
	// (reply code 10 probabilistic, 30 bandwidth). Unlike a critical rejection
	// (code 50) or a transport failure, a soft rejection does not mean the peer
	// is unusable - it means the peer is momentarily full or load-balancing and
	// will likely accept us shortly. A flat 10-minute hard cooldown on these
	// decimates the candidate pool when a cold router is rate-limited network-wide
	// (L-02), so the base is short and grows exponentially per consecutive soft
	// rejection from that peer (see softRejectCooldown).
	softRejectBaseCooldown = 60 * time.Second

	// softRejectStreakCap bounds the exponential exponent. 60s doubled 7 times
	// (streak 8) already exceeds maxAdaptiveCooldown, so higher streaks add
	// nothing; capping keeps the multiplier bounded and the math cheap.
	softRejectStreakCap = 8

	// softRejectStreakDecay is how long a peer may go without another soft
	// rejection before its backoff streak resets to a fresh start. A peer that
	// was full an hour ago and has since been quiet should not still be at the
	// top of its backoff curve.
	softRejectStreakDecay = 30 * time.Minute
)

// reasonSoftReject is the failure-reason string for a recoverable build
// rejection (reply code 10 or 30). It is kept distinct from
// "tunnel_build_failed_permanent" so the cooldown path can apply exponential
// backoff instead of the flat hard penalty.
const reasonSoftReject = "tunnel_build_failed_soft_reject"

// softRejectStreak tracks how many consecutive soft rejections (reply code 10
// or 30) a peer has issued, and when the most recent one was seen. The count
// drives an exponential backoff; the timestamp lets the streak decay so a peer
// that has been quiet since is not penalized as if it were still full.
type softRejectStreak struct {
	count int
	last  time.Time
}

// BuildResponse represents a response from a tunnel hop.
// Each hop in the build chain replies with its own success or rejection
// code, which the pool uses to attribute build failures to specific peers.
// See [I2P Spec: Tunnel Creation ECIES](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/tunnel-creation-ecies.rst) for the reply codes.
type BuildResponse struct {
	HopIndex int    // Index of the hop that responded
	Success  bool   // Whether the hop accepted the tunnel
	Reply    []byte // Raw response data
}

// PeerSelector defines interface for selecting peers for tunnel building.
// The pool asks a PeerSelector for candidate hops each time it builds a
// tunnel; implementations may filter or score peers before returning them.
// See also [DefaultPeerSelector].
type PeerSelector interface {
	SelectPeers(count int, exclude []common.Hash) ([]router_info.RouterInfo, error)
}

// BuildTunnelResult contains the result of a tunnel build attempt.
// It provides the generated tunnel ID and the hashes of the peers
// that were selected for this build, enabling callers to track which
// peers participated in failed builds for exclusion on retry.
type BuildTunnelResult struct {
	TunnelID   TunnelID      // The assigned tunnel ID (0 on failure)
	PeerHashes []common.Hash // Hashes of peers selected for this build attempt
}

// BuilderInterface defines interface for building tunnels.
// The pool calls this to turn a BuildTunnelRequest into an actual tunnel
// build on the wire, keeping the pool decoupled from the builder internals.
// See also [TunnelBuilder].
type BuilderInterface interface {
	// BuildTunnel initiates building a new tunnel with the specified parameters.
	// Returns a BuildTunnelResult containing the tunnel ID and selected peer hashes.
	BuildTunnel(req BuildTunnelRequest) (*BuildTunnelResult, error)
}

// PoolConfig defines configuration parameters for a tunnel pool.
// It controls how many tunnels the pool keeps, how long they live, and how
// aggressively the pool retries failed builds.
// See also [DefaultPoolConfig].
type PoolConfig struct {
	// MinTunnels is the minimum number of tunnels to maintain
	MinTunnels int
	// MaxTunnels is the maximum number of tunnels to allow
	MaxTunnels int
	// TunnelLifetime is how long tunnels should live before expiring
	TunnelLifetime time.Duration
	// RebuildThreshold is when to start building replacement tunnels (before expiry)
	RebuildThreshold time.Duration
	// BuildRetryDelay is the initial delay before retrying failed builds
	BuildRetryDelay time.Duration
	// MaxBuildRetries is the maximum number of build retries before giving up
	MaxBuildRetries int
	// HopCount is the number of hops for tunnels in this pool
	HopCount int
	// MaintenanceInterval is how often the pool runs its maintenance cycle
	// (build/expiry/replacement checks). Zero means poolMaintenanceInterval.
	MaintenanceInterval time.Duration
	// IsInbound indicates if this pool manages inbound tunnels
	IsInbound bool
	// IsClientPool indicates this pool belongs to an I2CP client session (vs exploratory router pools).
	// When true, successful builds are counted as client tunnel successes for I2PControl stats.
	IsClientPool bool
}

// DefaultPoolConfig returns a configuration with sensible defaults.
// Use this when the application has no specific tuning requirements; the
// values match the I2P spec's recommended tunnel lifetime and hop count.
func DefaultPoolConfig() PoolConfig {
	return PoolConfig{
		MinTunnels:          defaultPoolMinTunnels,
		MaxTunnels:          defaultPoolMaxTunnels,
		TunnelLifetime:      poolTunnelLifetime,
		RebuildThreshold:    poolRebuildThreshold,
		BuildRetryDelay:     defaultPoolBuildRetryDelay, // exponential backoff increases this from the first retry
		MaxBuildRetries:     defaultPoolMaxBuildRetries,
		HopCount:            defaultPoolHopCount,
		MaintenanceInterval: poolMaintenanceInterval,
		IsInbound:           false,
	}
}

// PoolConfigFromTunnelDefaults builds a PoolConfig from the operator's tunnel
// configuration so the documented tunnel.* knobs (min/max_pool_size, length,
// lifetime, build_retries, replace_before_expiration, maintenance_interval)
// actually reach the pools that enforce them. Without this, NewTunnelManager
// built every pool from DefaultPoolConfig() and silently ignored every one of
// those settings.
//
// Each knob falls back to the built-in pool default when the operator left it
// at zero, so a partially-populated config never disables a bound. Lifetime is
// mapped with the same headroom DefaultPoolConfig uses (poolTunnelLifetime sits
// one minute above defaultParticipantLifetime so a tunnel is replaced ahead of
// the wire expiry, not at the boundary): the pool's internal replacement age is
// cfg.lifetime + that headroom.
func PoolConfigFromTunnelDefaults(cfg config.TunnelDefaults) PoolConfig {
	pc := DefaultPoolConfig()
	if cfg.MinPoolSize > 0 {
		pc.MinTunnels = cfg.MinPoolSize
	}
	if cfg.MaxPoolSize > 0 {
		pc.MaxTunnels = cfg.MaxPoolSize
	}
	if cfg.TunnelLength > 0 {
		pc.HopCount = cfg.TunnelLength
	}
	if cfg.TunnelLifetime > 0 {
		pc.TunnelLifetime = cfg.TunnelLifetime + (poolTunnelLifetime - defaultParticipantLifetime)
	}
	if cfg.ReplaceBeforeExpiration > 0 {
		pc.RebuildThreshold = cfg.ReplaceBeforeExpiration
	}
	if cfg.BuildRetries > 0 {
		pc.MaxBuildRetries = cfg.BuildRetries
	}
	if cfg.MaintenanceInterval > 0 {
		pc.MaintenanceInterval = cfg.MaintenanceInterval
	}
	return pc
}

// Pool manages a collection of tunnels with automatic maintenance.
// A pool keeps a steady set of tunnels in the TunnelReady state so that
// message senders always have a path to forward layered-encrypted data
// through. It builds, expires, and rebuilds tunnels in the background.
// See also [TunnelState] and [PoolConfig].
type Pool struct {
	tunnels              map[TunnelID]*TunnelState
	mutex                sync.RWMutex
	peerSelector         PeerSelector
	tunnelBuilder        BuilderInterface
	config               PoolConfig
	clientSessionID      uint16        // Session ID for I2CP client pools; 0 for exploratory pools
	lastBuildTime        time.Time     // Track last build attempt for backoff
	buildFailures        int           // Consecutive build failures
	activeBatches        atomic.Int32  // Build batches still starting their builds
	rebuild              chan struct{} // Wakes the maintenance loop to replace a failed build or removed tunnel
	ctx                  context.Context
	cancel               context.CancelFunc
	maintWg              sync.WaitGroup                       // Track maintenance goroutine
	failedPeers          map[common.Hash]time.Time            // FIX #5: Track failed peer connection attempts
	failedPeerCooldown   map[common.Hash]time.Duration        // Adaptive cooldown per failed peer
	softRejectStreaks    map[common.Hash]softRejectStreak     // L-02: consecutive soft rejections (code 10/30) per peer, drives exponential backoff
	failedPeersMu        sync.RWMutex                         // FIX #5: Protect failed peers map
	peerTracker          PeerTracker                          // Optional peer reputation tracking (netdb integration)
	cachedActive         atomic.Value                         // []*TunnelState - lock-free cached sorted active tunnels
	cachedDirty          atomic.Bool                          // True when cache needs rebuild
	inFlightExpiredCount int                                  // Consecutive inbound build timeouts (no VTBRM received)
	autoFallbackFn       func() bool                          // Returns true when no public address is available
	fullHopCount         int                                  // Hop count to return to after a fallback; 0 = no fallback
	routerHash           common.Hash                          // Our router's identity hash, used as ReplyGateway in build requests
	startupGate          <-chan struct{}                      // BUG-1: closed when pre-conditions for first build are met
	replyTunnelProvider  func() (TunnelID, common.Hash, bool) // Returns reply tunnel ID + gateway hash for reply routing (nil = direct delivery)
	counters             buildCounters                        // Build/penalty counters, atomic; see BuildStats
}

// SetStartupGate sets a channel that maintenanceLoop waits on before
// executing its first maintainPool() call. This allows the outbound pool to
// delay its initial build attempt until the inbound pool has at least one
// active tunnel ready to receive build replies (BUG-1 fix).
// The gate must be closed (not just sent to) to unblock the loop.
// A nil channel means no gate — the initial build runs immediately.
func (p *Pool) SetStartupGate(gate <-chan struct{}) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.startupGate = gate
}

// SetReplyTunnelProvider sets a function that the pool calls when building
// tunnel requests to obtain an active inbound tunnel ID to use as the
// ReplyTunnelID. When the provider returns a non-zero tunnel ID, build
// requests use TUNNEL delivery mode (wrapping the reply in a TunnelGateway
// on the existing NTCP2 session) rather than ROUTER delivery mode (direct
// type-26 to our router address, which fails behind NAT).
// A nil provider (default) leaves ReplyTunnelID=0 (ROUTER delivery).
func (p *Pool) SetReplyTunnelProvider(fn func() (TunnelID, common.Hash, bool)) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.replyTunnelProvider = fn
}

// SetRouterHash sets our router's identity hash so it can be used as the
// ReplyGateway field in outgoing tunnel build requests. This tells the last
// hop in the build chain where to send the build reply.
func (p *Pool) SetRouterHash(hash common.Hash) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.routerHash = hash
}

// PeerTracker interface for recording peer connection outcomes.
// This allows Pool to report connection results to NetDB for reputation tracking.
type PeerTracker interface {
	RecordFailure(hash common.Hash, reason string)
	RecordSuccess(hash common.Hash, responseTimeMs int64)
}

// peerScorer is an optional capability exposed by NetDB peer trackers.
// When available we use it to bias failed-peer cooldown length.
type peerScorer interface {
	ScorePeer(hash common.Hash) float64
}

// NewTunnelPool creates a new tunnel pool with the given peer selector and default configuration.
// The pool starts empty; call StartMaintenance to begin building tunnels in
// the background.
func NewTunnelPool(selector PeerSelector) *Pool {
	return NewTunnelPoolWithConfig(selector, DefaultPoolConfig())
}

// NewTunnelPoolWithConfig creates a new tunnel pool with custom configuration.
// Use this when the application needs non-default tunnel counts, lifetimes,
// or hop counts, for example a client pool with application-specified hops.
func NewTunnelPoolWithConfig(selector PeerSelector, config PoolConfig) *Pool {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Pool{
		tunnels:            make(map[TunnelID]*TunnelState),
		peerSelector:       selector,
		config:             config,
		lastBuildTime:      time.Time{}, // Zero time
		rebuild:            make(chan struct{}, 1),
		failedPeers:        make(map[common.Hash]time.Time), // FIX #5: Track failed connection attempts
		failedPeerCooldown: make(map[common.Hash]time.Duration),
		softRejectStreaks:  make(map[common.Hash]softRejectStreak), // L-02: per-peer soft-rejection backoff streaks
		ctx:                ctx,
		cancel:             cancel,
		peerTracker:        nil, // Will be set via SetPeerTracker if NetDB integration is enabled
	}
	// Initialize atomic fields
	p.cachedDirty.Store(true)
	return p
}

// SetPeerTracker sets the peer tracker for NetDB integration.
// This allows the pool to report connection results for reputation tracking.
func (p *Pool) SetPeerTracker(tracker PeerTracker) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.peerTracker = tracker
	log.WithFields(logger.Fields{
		"at":     "Pool.SetPeerTracker",
		"reason": "enabling peer reputation tracking",
	}).Debug("peer tracker configured for pool")
}

// SetClientSessionID sets the I2CP session ID for this pool.
// Must be called for client pools (IsClientPool=true in config) so that
// tunnel endpoint registration can identify which session owns the tunnel.
func (p *Pool) SetClientSessionID(sessionID uint16) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.clientSessionID = sessionID
	log.WithFields(logger.Fields{
		"at":         "Pool.SetClientSessionID",
		"session_id": sessionID,
		"is_inbound": p.config.IsInbound,
		"is_client":  p.config.IsClientPool,
	}).Debug("client session ID configured for pool")
}

// SetTunnelBuilder sets the tunnel builder for this pool.
// Must be called before starting pool maintenance.
func (p *Pool) SetTunnelBuilder(builder BuilderInterface) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.tunnelBuilder = builder
}

// SetAutoFallbackCheck registers a callback that the pool calls when
// autoFallbackThreshold consecutive inbound build timeouts have occurred.
// The callback should return true when the router has no publicly-reachable
// address, which is the condition under which 0-hop inbound tunnels make
// sense. Passing nil disables auto-fallback.
func (p *Pool) SetAutoFallbackCheck(fn func() bool) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.autoFallbackFn = fn
}

// RecordInboundBuildTimeout is called by TunnelManager whenever an inbound
// tunnel build times out. It increments the in-flight expired counter and
// triggers checkAutoFallback when the threshold is reached. This is the
// authoritative notification path: pool.cleanupExpiredTunnelsLocked cannot
// reliably observe TunnelFailed state because TunnelManager removes those
// tunnels from the pool within ~1 s of marking them failed — well inside the
// 30-second pool-maintenance interval.
// No-op for client pools: client tunnel hop counts are application-specified
// and must never be reduced by the auto-fallback mechanism.
func (p *Pool) RecordInboundBuildTimeout() {
	p.recordBuildTimeout(true)
}

// RecordOutboundBuildTimeout is called by TunnelManager whenever an outbound
// tunnel build times out. After autoFallbackThreshold consecutive timeouts with
// no public address, the pool falls back to 1-hop outbound tunnels so that the
// single OBEP (which we just dialled) can reply via the existing session.
// No-op for client pools: client tunnel hop counts are application-specified
// and must never be reduced by the auto-fallback mechanism.
func (p *Pool) RecordOutboundBuildTimeout() {
	p.recordBuildTimeout(false)
}

// checkAutoFallback switches this pool to reduced-hop tunnels when the

// recordBuildTimeout is the shared implementation of RecordInboundBuildTimeout
// and RecordOutboundBuildTimeout.  It is a no-op when the pool direction or
// client-pool flag do not match expectIsInbound.
func (p *Pool) recordBuildTimeout(expectIsInbound bool) {
	if p.config.IsInbound != expectIsInbound || p.config.IsClientPool {
		return
	}
	p.mutex.Lock()
	p.inFlightExpiredCount++
	count := p.inFlightExpiredCount
	p.mutex.Unlock()

	if count >= autoFallbackThreshold {
		p.checkAutoFallback()
	}
}

// registered callback confirms no public address is available.
//   - Inbound pool: falls back to 0-hop (we are our own IBGW/IBEP).
//   - Outbound pool: falls back to 1-hop (the single OBEP we dialled can reply
//     via the already-open session, bypassing the need for inbound reachability).
//
// It is a no-op for client pools (hop count is application-specified), if the
// hop-count is already at the fallback minimum, or if no callback was registered.

// autoFallbackConfig holds the configuration needed for auto-fallback checks.

// getAutoFallbackConfig retrieves the configuration for auto-fallback checks.

// shouldSkipAutoFallback determines if auto-fallback should be skipped.

// performAutoFallback reduces hop count for inbound or outbound pools when needed.

// fallbackInbound reduces inbound pool to zero-hop tunnels if needed.

// fallbackOutbound reduces outbound pool to one-hop tunnels if needed.

// TriggerAutoFallbackCheck immediately evaluates the auto-fallback condition
// against the registered callback (e.g. "do we have a public address?"). Unlike
// the counter-based paths (RecordInboundBuildTimeout / RecordOutboundBuildTimeout),
// this bypasses the threshold check and fires unconditionally. It is intended for
// use by the router's startup goroutine so that a firewalled router can switch to
// reduced hops after one build-timeout period rather than waiting for
// autoFallbackThreshold consecutive failures.
// No-op for client pools (their hop count is application-specified).

// RunMaintenanceNow triggers an immediate pool maintenance cycle outside the
// normal 30-second ticker interval. It is intended for use by startup logic
// that needs tunnels to be built without waiting for the next scheduled tick,
// for example after switching to zero-hop mode via TriggerAutoFallbackCheck.
func (p *Pool) RunMaintenanceNow() {
	p.maintainPool()
}

// ResetBuildFailures clears the exponential backoff counter. This should be called
// when new tunnel resources become available (e.g., reply tunnels) so that builds
// can retry immediately instead of waiting for the backoff delay to expire.
func (p *Pool) ResetBuildFailures() {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	oldFailures := p.buildFailures

	p.buildFailures = 0
	p.lastBuildTime = time.Time{}

	log.WithFields(logger.Fields{
		"at":                "Pool.ResetBuildFailures",
		"previous_failures": oldFailures,
	}).Debug("Reset exponential backoff counter for reply tunnel availability")
}

// RetryNow starts missing tunnels at once instead of after the retry delay.
func (p *Pool) RetryNow() {
	p.ResetBuildFailures()
	p.requestRebuild()
}

// SetHopCount overrides the configured per-tunnel hop count for this pool.
// HopCount=0 is only permitted on inbound pools, where it requests a
// zero-hop inbound tunnel (we are simultaneously gateway and endpoint).
// Returns an error if hopCount is out of range or 0 is requested on an
// outbound pool.
func (p *Pool) SetHopCount(hopCount int) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	minHops := minOutboundHops
	if p.config.IsInbound {
		minHops = minInboundHops
	}
	if hopCount < minHops || hopCount > maxHops {
		return oops.Errorf("hop count must be between %d and %d, got %d", minHops, maxHops, hopCount)
	}
	p.config.HopCount = hopCount
	log.WithFields(logger.Fields{
		"at":         "Pool.SetHopCount",
		"hop_count":  hopCount,
		"is_inbound": p.config.IsInbound,
	}).Debug("pool hop count updated")
	return nil
}

// HopCount returns the configured hop count for this pool.
// The hop count determines how many routers make up each tunnel chain the
// pool builds; more hops give more layers of encryption but add latency.
func (p *Pool) HopCount() int {
	p.mutex.RLock()
	defer p.mutex.RUnlock()
	return p.config.HopCount
}

// getTunnelBuilder returns the tunnel builder, safely read under the lock.
func (p *Pool) getTunnelBuilder() BuilderInterface {
	p.mutex.RLock()
	defer p.mutex.RUnlock()
	return p.tunnelBuilder
}

// GetTunnel retrieves a tunnel by ID.
// Callers use this to inspect a specific tunnel's state, for example when
// handling a build reply for a known tunnel.
func (p *Pool) GetTunnel(id TunnelID) (*TunnelState, bool) {
	p.mutex.RLock()
	defer p.mutex.RUnlock()
	tunnel, exists := p.tunnels[id]
	return tunnel, exists
}

// AddTunnel adds a new tunnel to the pool.
// The tunnel builder calls this once a build request has been sent, so the
// pool can track the tunnel through its building and ready states.
func (p *Pool) AddTunnel(tunnel *TunnelState) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.tunnels[tunnel.ID] = tunnel
	p.cachedDirty.Store(true)
	ts := tunnel.GetState()
	log.WithFields(logger.Fields{
		"at":           "(Pool) AddTunnel",
		"phase":        "tunnel_build",
		"reason":       "tunnel registered in pool",
		"tunnel_id":    tunnel.ID,
		"tunnel_state": ts,
		"hop_count":    len(tunnel.Hops),
		"pool_size":    len(p.tunnels),
	}).Debug("added tunnel to pool")
}

// ReanchorBuildStart resets the CreatedAt timestamp of a still-building tunnel
// to the current time. It is called once the build message has actually been
// sent on the wire, because the pool's build-expiry clock (tunnelBuildTimeout)
// otherwise starts when the TunnelState is first registered — before the
// potentially slow sendBuildMessage step (NetDB lookup plus transport
// handshake, up to tens of seconds). Without re-anchoring, that pre-send delay
// is silently subtracted from the 90-second reply window, prematurely expiring
// tunnels whose build replies are still legitimately in flight.
//
// It is a no-op if the tunnel is unknown or no longer in the building state, so
// it can never resurrect or extend the lifetime of an established tunnel.
func (p *Pool) ReanchorBuildStart(id TunnelID) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	tunnel, exists := p.tunnels[id]
	if !exists {
		return
	}
	state := tunnel.GetState()
	if state != TunnelBuilding {
		return
	}
	tunnel.CreatedAt = time.Now()
}

// InvalidateActiveCache marks the active tunnel cache dirty so the next
// selection or active-list read rebuilds from current tunnel states.
// This must be called when tunnel readiness changes in-place without
// adding/removing entries from p.tunnels.
func (p *Pool) InvalidateActiveCache() {
	p.cachedDirty.Store(true)
}

// RemoveTunnel removes a tunnel from the pool.
// This is called when a tunnel has failed or been explicitly closed, so the
// pool can replace it.
func (p *Pool) RemoveTunnel(id TunnelID) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	tunnel, existed := p.tunnels[id]
	delete(p.tunnels, id)
	p.cachedDirty.Store(true)
	var tsStr string
	if existed {
		ts := tunnel.GetState()
		tsStr = fmt.Sprintf("%v", ts)
		// A build that could not be sent is retried by the caller.
		if ts != TunnelBuilding {
			p.requestRebuild()
		}
	} else {
		tsStr = "unknown"
	}
	log.WithFields(logger.Fields{
		"at":           "(Pool) RemoveTunnel",
		"phase":        "tunnel_build",
		"reason":       "tunnel removed from pool",
		"tunnel_id":    id,
		"existed":      existed,
		"tunnel_state": tsStr,
		"pool_size":    len(p.tunnels),
	}).Debug("removed tunnel from pool")
}

// GetActiveTunnels returns all active tunnels.
// Only tunnels in the TunnelReady state are returned, so callers can safely
// use them to forward messages without further state checks.
func (p *Pool) GetActiveTunnels() []*TunnelState {
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	var active []*TunnelState
	for _, tunnel := range p.tunnels {
		state := tunnel.GetState()
		if state == TunnelReady {
			active = append(active, tunnel)
		}
	}
	log.WithFields(logger.Fields{
		"at":           "(Pool) GetActiveTunnels",
		"phase":        "tunnel_build",
		"reason":       "filtered tunnels by ready state",
		"active_count": len(active),
		"total_count":  len(p.tunnels),
	}).Debug("retrieved active tunnels")
	return active
}

// activeTunnelHops returns the router hashes of every hop currently committed
// to a tunnel in this pool, across both ready and still-building tunnels.
//
// I2P-010: the spec says a router is "generally not used across two tunnels
// within a pool". Pool builds previously excluded only recently-failed peers,
// so a freshly built sibling's hops were invisible to the next build and two
// tunnels in one pool could share a hop, correlating their traffic for that
// shared router. Feeding these hashes into ExcludePeers makes each new build
// avoid hops already in use.
//
// Building tunnels are included because the builder registers a tunnel with
// its hops populated (TunnelState.Hops) before the build reply arrives, so a
// sibling launched in the same maintenance pass is already visible here. Zero
// hashes (from hops whose identity could not be extracted) are skipped so they
// neither pollute the exclusion set nor accidentally exclude a real peer.
func (p *Pool) activeTunnelHops() []common.Hash {
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	seen := make(map[common.Hash]struct{})
	var hops []common.Hash
	for _, tunnel := range p.tunnels {
		// p.tunnels only ever holds tunnels in the building or ready state
		// (failed/expired tunnels are removed), so iterating it covers exactly
		// the "ready + in-flight" set the fix targets.
		tunnel.mu.RLock()
		for _, h := range tunnel.Hops {
			if h == (common.Hash{}) {
				continue
			}
			if _, dup := seen[h]; dup {
				continue
			}
			seen[h] = struct{}{}
			hops = append(hops, h)
		}
		tunnel.mu.RUnlock()
	}
	return hops
}

// Stop gracefully stops the pool maintenance goroutine.
// Call this during router shutdown so the pool stops building tunnels and
// releases its background goroutine.
func (p *Pool) Stop() {
	if p.cancel != nil {
		p.cancel()
	}
	p.maintWg.Wait() // Wait for maintenance goroutine to exit
	poolSize := p.getTunnelCount()
	log.WithFields(logger.Fields{
		"at":        "(Pool) Stop",
		"phase":     "tunnel_build",
		"reason":    "pool maintenance shutdown completed",
		"pool_size": poolSize,
	}).Info("tunnel pool stopped")
}

// CleanupExpiredTunnels removes tunnels that have been building for too long.
// Builds that exceed the I2P spec's 90-second reply deadline are dropped so
// the pool can retry them with fresh peers.
// See [I2P Spec: Tunnel Creation ECIES](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/tunnel-creation-ecies.rst) for the build deadline.
func (p *Pool) CleanupExpiredTunnels(maxAge time.Duration) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	now := time.Now()
	var expired []TunnelID

	for id, tunnel := range p.tunnels {
		state := tunnel.GetState()
		if state == TunnelBuilding && now.Sub(tunnel.CreatedAt) > maxAge {
			expired = append(expired, id)
		}
	}

	for _, id := range expired {
		delete(p.tunnels, id)
	}

	if len(expired) > 0 {
		p.cachedDirty.Store(true)
		log.WithFields(logger.Fields{
			"at":            "(Pool) cleanupExpiredTunnels",
			"phase":         "tunnel_build",
			"reason":        "expired tunnels removed from pool",
			"expired_count": len(expired),
			"max_age":       maxAge,
			"pool_size":     len(p.tunnels),
		}).Warn("cleaned up expired tunnels")
	}
}

// StartMaintenance begins the pool maintenance goroutine.
// This monitors tunnel health and builds new tunnels as needed.

// maintenanceLoop is the background goroutine that maintains the tunnel pool

// waitForStartupGate waits for the startup gate signal or context cancellation.
// Returns true if gate passed, false if context cancelled.

// runMaintenanceTicker runs the maintenance loop with periodic checks.

// logMaintenanceShutdown logs when the maintenance loop stops.

// maintainPool checks pool health and builds tunnels if needed

// rebuildTunnels handles failed-peer cleanup, backoff, and async tunnel building.

// cleanupExpiredTunnelsLocked removes expired tunnels (must hold mutex).
// It also tracks in-flight build timeouts to support the auto-fallback
// heuristic: three consecutive timeouts on an inbound pool with no public
// address will cause the pool to switch to zero-hop inbound tunnels.

// checkTunnelExpiration determines if a tunnel should be expired and logs the reason.

// isBuildTimeout checks if this is an inbound build timeout for the auto-fallback heuristic.

// removeTunnels deletes the specified tunnel IDs from the pool.

// updateFallbackCounter updates the in-flight expired counter for the auto-fallback heuristic.

// logCleanup logs the cleanup operation if any tunnels were removed.

// countTunnelsLocked counts active tunnels and those near expiry (must hold mutex)

// calculateNeededTunnels determines how many tunnels to build

// checkAndUpdateBackoff checks if a build should proceed based on exponential backoff,
// and updates the lastBuildTime if so. Must be called with p.mutex held (write lock).
// Returns true if building should proceed, false if still in backoff.

// launchAsyncBuild starts a goroutine to build tunnels.
// MUST be called WITHOUT holding p.mutex to prevent deadlock:
// the goroutine calls validateTunnelBuilder which acquires RLock.

// attemptBuildTunnelsAsync builds tunnels asynchronously and updates failure count

// attemptBuildTunnels attempts to build the specified number of tunnels. It
// returns false if the pool should back off before it tries again.
func (p *Pool) attemptBuildTunnels(count int) bool {
	return p.startBuilds(count)()
}

// startBuilds starts the specified number of builds. The returned function waits
// until they are sent and returns false if the pool should back off.
func (p *Pool) startBuilds(count int) func() bool {
	if !p.validateTunnelBuilder() {
		return func() bool { return false }
	}

	excludeFailed := p.getAndLogFailedPeers()

	var succeeded, noReplyTunnel atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		if noReplyTunnel.Load() || p.isContextCancelled(i, count) {
			break
		}

		done := make(chan struct{})
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer close(done)
			tunnelID, req, err := p.buildSiblingTunnel(excludeFailed)
			if err == nil {
				succeeded.Store(true)
				p.logBuildInitiated(i, tunnelID, req)
			}
			if errors.Is(err, ErrNoReplyTunnel) {
				noReplyTunnel.Store(true)
			}
		}()

		// By then the build has registered its hops, so the next one avoids them.
		select {
		case <-done:
		case <-time.After(slowBuildDelay):
		case <-p.ctx.Done():
		}
	}

	// A stopped pool doesn't wait for builds that are still dialing a peer. They
	// end when the transports close.
	return func() bool {
		built := make(chan struct{})
		go func() {
			wg.Wait()
			close(built)
		}()
		select {
		case <-built:
		case <-p.ctx.Done():
		}
		return succeeded.Load() || noReplyTunnel.Load()
	}
}

// buildSiblingTunnel builds one tunnel in a pool, avoiding hops already used by
// the pool's other tunnels (I2P-010).
//
// It excludes both recently-failed peers and the hops of every currently
// committed tunnel (ready or in-flight), so a new sibling does not reuse a peer
// another tunnel in the same pool already relies on. The active-hop set is
// recomputed here — once per sibling — because the builder registers each
// tunnel with its hops before returning, so siblings built earlier in the same
// maintenance pass are already visible to this one.
//
// The exclusion is soft, matching the spec's "generally not used across two
// tunnels": if excluding active hops starves selection (the pool is large
// relative to the reachable peer set), the build is retried with only the
// failed-peer exclusion, allowing hop reuse rather than failing outright.
//
// Returns the built tunnel's ID and the request it was built with (for logging),
// or an error if both the strict and relaxed attempts failed.
func (p *Pool) buildSiblingTunnel(excludeFailed []common.Hash) (TunnelID, BuildTunnelRequest, error) {
	activeHops := p.activeTunnelHops()

	// Strict attempt: exclude failed peers AND active sibling hops.
	req := p.prepareBuildRequest(mergeExclusions(excludeFailed, activeHops))
	tunnelID, err := p.executeBuildWithRetry(&req)
	if err == nil {
		return tunnelID, req, nil
	}

	// Soft fallback: only the strict attempt starved selection (not enough
	// candidates once active hops are excluded) is it correct to relax. Any
	// other failure (gateway unreachable, build refused) is a real problem and
	// must not be papered over by reusing a hop.
	if !errors.Is(err, ErrInsufficientPeers) || len(activeHops) == 0 {
		return 0, req, err
	}

	p.logSiblingHopFallback(len(activeHops))
	relaxed := p.prepareBuildRequest(excludeFailed)
	tunnelID, err = p.executeBuildWithRetry(&relaxed)
	if err != nil {
		return 0, relaxed, err
	}
	return tunnelID, relaxed, nil
}

// mergeExclusions concatenates two exclusion lists, dropping duplicates and
// zero hashes so the combined set neither double-counts a peer nor accidentally
// excludes on a zero value.
func mergeExclusions(a, b []common.Hash) []common.Hash {
	if len(b) == 0 {
		return a
	}
	seen := make(map[common.Hash]struct{}, len(a)+len(b))
	out := make([]common.Hash, 0, len(a)+len(b))
	for _, list := range [][]common.Hash{a, b} {
		for _, h := range list {
			if h == (common.Hash{}) {
				continue
			}
			if _, dup := seen[h]; dup {
				continue
			}
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	return out
}

// logSiblingHopFallback records that sibling-hop avoidance had to be relaxed
// because excluding active hops left too few candidates.
func (p *Pool) logSiblingHopFallback(activeHopCount int) {
	log.WithFields(logger.Fields{
		"at":            "Pool.buildSiblingTunnel",
		"phase":         "tunnel_build",
		"reason":        "sibling_hop_avoidance_starved",
		"excluded_hops": activeHopCount,
		"is_inbound":    p.config.IsInbound,
		"impact":        "relaxing sibling-hop exclusion; new tunnel may share a hop",
	}).Debug("pool too small to avoid sibling hops; allowing hop reuse")
}

// isContextCancelled checks if the pool context has been cancelled.
// Logs the interruption with build progress details and returns true if cancelled.
func (p *Pool) isContextCancelled(completed, total int) bool {
	select {
	case <-p.ctx.Done():
		log.WithFields(logger.Fields{
			"at":        "(Pool) attemptBuildTunnels",
			"phase":     "tunnel_build",
			"reason":    "context cancelled, aborting build attempts",
			"completed": completed,
			"total":     total,
		}).Debug("tunnel build loop interrupted by context cancellation")
		return true
	default:
		return false
	}
}

// logBuildInitiated logs a successful tunnel build initiation.
func (p *Pool) logBuildInitiated(step int, tunnelID TunnelID, req BuildTunnelRequest) {
	log.WithFields(logger.Fields{
		"at":         "(Pool) attemptBuildTunnels",
		"phase":      "tunnel_build",
		"step":       step + 1,
		"reason":     "tunnel build initiated",
		"tunnel_id":  tunnelID,
		"hop_count":  req.HopCount,
		"is_inbound": req.IsInbound,
	}).Debug("initiated tunnel build")
}

// validateTunnelBuilder checks if the tunnel builder is configured.
// Returns true if builder is set, false otherwise with error logging.
func (p *Pool) validateTunnelBuilder() bool {
	p.mutex.RLock()
	builder := p.tunnelBuilder
	p.mutex.RUnlock()
	if builder == nil {
		log.WithFields(logger.Fields{
			"at":     "(Pool) attemptBuildTunnels",
			"phase":  "tunnel_build",
			"reason": "tunnel builder not configured",
		}).Error("cannot build tunnels: tunnel builder not set")
		return false
	}
	return true
}

// getAndLogFailedPeers retrieves the list of failed peers and logs if any exist.
// This prevents wasted retry attempts on peers that recently failed.
func (p *Pool) getAndLogFailedPeers() []common.Hash {
	excludePeers := p.GetFailedPeers()
	if len(excludePeers) > 0 {
		log.WithFields(logger.Fields{
			"at":            "Pool.attemptBuildTunnels",
			"phase":         "tunnel_build",
			"exclude_count": len(excludePeers),
			"reason":        "excluding recently failed peers from tunnel selection",
		}).Debug("excluding failed peers from tunnel building")
	}
	return excludePeers
}

// prepareBuildRequest creates a BuildTunnelRequest with progressive peer exclusion.
// Copies the base exclusion list to allow per-request modifications during retries.
func (p *Pool) prepareBuildRequest(excludePeers []common.Hash) BuildTunnelRequest {
	progressiveExclude := make([]common.Hash, len(excludePeers))
	copy(progressiveExclude, excludePeers)

	p.mutex.RLock()
	ourHash := p.routerHash
	provider := p.replyTunnelProvider
	sessionID := p.clientSessionID
	p.mutex.RUnlock()

	// CRITICAL VALIDATION: Ensure router identity is set
	// This prevents sending builds with zero identity that peers can't decrypt responses for
	if len(ourHash) == 0 {
		log.WithFields(logger.Fields{
			"at":         "prepareBuildRequest",
			"is_inbound": p.config.IsInbound,
			"hop_count":  p.config.HopCount,
		}).Warn("Router identity not yet initialized; using zero hash for now (this may cause decryption failures)")
	}

	replyTunnelID := TunnelID(0)
	replyGateway := ourHash
	// Inbound tunnels must terminate at this router (IBEP -> us). If we inject a
	// non-zero ReplyTunnelID here, the built tunnel endpoint forwards onward into
	// another tunnel instead of delivering locally, which can blackhole return
	// traffic such as DeliveryStatus ACKs.
	if !p.config.IsInbound && provider != nil {
		if id, gw, ok := provider(); ok {
			replyTunnelID = id
			if gw != (common.Hash{}) {
				replyGateway = gw
			}
		}
	}

	return BuildTunnelRequest{
		HopCount:                  p.config.HopCount,
		IsInbound:                 p.config.IsInbound,
		IsClientTunnel:            p.config.IsClientPool,
		ClientSessionID:           sessionID,
		OwnerPool:                 p,
		UseShortBuild:             true, // Use modern STBM by default
		ExcludePeers:              progressiveExclude,
		RequireDirectConnectivity: true,          // FIX: Only select directly-contactable peers
		OurIdentity:               ourHash,       // Our router hash for reply routing
		ReplyGateway:              replyGateway,  // Last hop sends reply to inbound tunnel gateway (IBGW)
		ReplyTunnelID:             replyTunnelID, // Non-zero = TUNNEL delivery via existing session (NAT-safe)
	}
}

// executeBuildWithRetry attempts to build a tunnel with progressive peer exclusion on retries.
// Each retry excludes peers from previous failed attempts to improve diversity.
// Returns the tunnel ID on success or an error after all retries exhausted.
//
// The terminal error names the failure mode, because issue #55 was debuggable
// only from 290 MB of debug log: "no dialable candidates exist for the selected
// hop set" (every attempt failed locally, before reaching a peer) and "builds
// were attempted and refused" (we reached peers and were rejected) are different
// diagnoses, and collapsing both into `tunnel build failed after 3 retries`
// hid which one a fix should address. The returned error wraps
// [ErrNoDialableCandidates] or [ErrBuildsRefused] so callers classify it with
// errors.Is rather than by reading prose.
func (p *Pool) executeBuildWithRetry(req *BuildTunnelRequest) (TunnelID, error) {
	maxRetries := p.maxBuildRetries()
	var lastBuildPeers []common.Hash

	// Per-loop tally, reported on exhaustion. localFailures counts attempts that
	// never reached a peer; refused counts attempts that did and were rejected.
	var localFailures, refused int
	var lastErr error

	for retry := 0; retry < maxRetries; retry++ {
		if err := p.checkRetryContext(); err != nil {
			return 0, err
		}

		p.excludePreviouslyFailedPeers(req, retry, lastBuildPeers)

		builder := p.getTunnelBuilder()
		if builder == nil {
			return 0, oops.Errorf("tunnel builder not set")
		}

		p.recordBuildAttempt()
		result, err := builder.BuildTunnel(*req)
		if errors.Is(err, ErrNoReplyTunnel) {
			return 0, err
		}
		if err != nil {
			lastErr = err
			if IsGatewayUnreachable(err) {
				localFailures++
				p.recordBuildNoDialableCandidate()
			} else {
				refused++
				p.recordBuildRefused()
			}
			p.logBuildFailure(err, retry, maxRetries, req)
			lastBuildPeers = p.extractAndMarkFailedPeersForError(result, err)
			continue
		}

		// BuildTunnelFromRequest already adds the tunnel to the pool,
		// so return immediately on success.
		return result.TunnelID, nil
	}

	return 0, p.exhaustedBuildError(maxRetries, localFailures, refused, lastErr)
}

// maxBuildRetries resolves the attempt cap for this pool. The cap was
// previously a hardcoded constant in executeBuildWithRetry, so
// PoolConfig.MaxBuildRetries -- which every caller already sets, including the
// I2CP session pools -- had no effect on the inner retry loop. Requirement 4 of
// issue #55 asks for a real bound, and a bound nobody can configure is not one.
// Falls back to the package default when the config leaves it unset.
func (p *Pool) maxBuildRetries() int {
	p.mutex.RLock()
	capped := p.config.MaxBuildRetries
	p.mutex.RUnlock()

	if capped <= 0 {
		return defaultPoolMaxBuildRetries
	}
	return capped
}

// exhaustedBuildError builds the terminal error for an exhausted retry loop,
// distinguishing the two failure modes and carrying the counts that make the
// failure attributable without a debug-level log.
func (p *Pool) exhaustedBuildError(maxRetries, localFailures, refused int, lastErr error) error {
	attempts := fmt.Sprintf("%d attempts, %d could not reach a gateway, %d refused",
		maxRetries, localFailures, refused)

	if localFailures > 0 && refused == 0 {
		return oops.Wrapf(
			fmt.Errorf("%w: %s: %w", ErrNoDialableCandidates, attempts, lastErr),
			"tunnel build failed after %d retries", maxRetries,
		)
	}
	if refused > 0 && localFailures == 0 {
		return oops.Wrapf(
			fmt.Errorf("%w: %s: %w", ErrBuildsRefused, attempts, lastErr),
			"tunnel build failed after %d retries", maxRetries,
		)
	}
	// Mixed, or nothing classifiable: report the dominant mode but keep both
	// counts so the mix is still visible.
	return oops.Wrapf(
		fmt.Errorf("tunnel build exhausted retries: %s: %w", attempts, lastErr),
		"tunnel build failed after %d retries", maxRetries,
	)
}

// checkRetryContext verifies the pool context is still active before a retry attempt.
func (p *Pool) checkRetryContext() error {
	select {
	case <-p.ctx.Done():
		return oops.Errorf("tunnel build cancelled: context done")
	default:
		return nil
	}
}

// excludePreviouslyFailedPeers appends peers from the last failed build attempt
// to the exclusion list on retry, improving peer diversity.
func (p *Pool) excludePreviouslyFailedPeers(req *BuildTunnelRequest, retry int, lastBuildPeers []common.Hash) {
	if retry > 0 && len(lastBuildPeers) > 0 {
		req.ExcludePeers = append(req.ExcludePeers, lastBuildPeers...)
		log.WithFields(logger.Fields{
			"at":                  "Pool.executeBuildWithRetry",
			"phase":               "tunnel_build",
			"retry":               retry + 1,
			"excluded_from_retry": len(lastBuildPeers),
			"total_excluded":      len(req.ExcludePeers),
		}).Debug("excluding peers from previous failed attempt")
	}
}

// logBuildFailure logs detailed information about a tunnel build failure.
// Failures are typically caused by session establishment failures.
func (p *Pool) logBuildFailure(err error, retry, maxRetries int, req *BuildTunnelRequest) {
	log.WithFields(logger.Fields{
		"at":             "Pool.attemptBuildTunnels",
		"phase":          "tunnel_build",
		"operation":      "build_tunnel",
		"reason":         "tunnel build request failed",
		"error":          err.Error(),
		"retry":          retry + 1,
		"max_retries":    maxRetries,
		"hop_count":      req.HopCount,
		"is_inbound":     req.IsInbound,
		"pool_size":      p.getTunnelCount(),
		"excluded_peers": len(req.ExcludePeers),
	}).Warn("failed to build tunnel")
}

// SelectTunnel selects a tunnel from the pool using cryptographically secure
// random selection. It returns an active tunnel chosen uniformly at random from
// the cached active set, and returns nil if no active tunnels are available.
//
// Selection must be unpredictable: the I2P tunnel-implementation spec requires
// random tunnel selection, and i2pd weights its choice randomly. A deterministic
// scheme (the previous round-robin counter) lets a gateway or other observer
// predict which tunnel carries the next message and correlate flows across it,
// weakening anonymity. We draw the index from math/rand/v2's global source, a
// per-P ChaCha8 CSPRNG: it is unpredictable to an observer while staying
// lock-free and syscall-free, which matters because this is a hot path called
// on every message send. (go-i2p/crypto/rand would also be secure but performs
// an OS getrandom syscall under a global lock per call, which is too costly
// here.) Uniform selection also avoids the traffic-analysis bias of always
// preferring the first or last tunnel.
func (p *Pool) SelectTunnel() *TunnelState {
	// Lock-free read of cached active tunnels
	active := p.UsableTunnels()
	if len(active) == 0 {
		log.WithFields(logger.Fields{
			"at":          "(Pool) SelectTunnel",
			"phase":       "tunnel_build",
			"reason":      "no active tunnels available for selection",
			"pool_size":   p.getTunnelCount(),
			"min_tunnels": p.config.MinTunnels,
			"impact":      "traffic cannot be routed until tunnels are built",
		}).Warn("no active tunnels available")
		return nil
	}

	// Lock-free CSPRNG selection. UintN never returns >= len(active) and never
	// panics for n >= 1, which the len check above guarantees.
	index := rand.UintN(uint(len(active)))
	return active[index]
}

// UsableTunnels returns the active tunnels that have not reached their lifetime.
func (p *Pool) UsableTunnels() []*TunnelState {
	return p.withoutExpired(p.getActiveTunnels())
}

// withoutExpired leaves out tunnels past their lifetime, which their hops have
// already dropped but maintenance has not removed yet.
func (p *Pool) withoutExpired(tunnels []*TunnelState) []*TunnelState {
	oldest := time.Now().Add(-p.config.TunnelLifetime)
	return slices.DeleteFunc(slices.Clone(tunnels), func(t *TunnelState) bool {
		return t.CreatedAt.Before(oldest)
	})
}

// SelectReplyTunnel picks the inbound tunnel for the next reply: a random one,
// so that a dead tunnel doesn't swallow every reply. Zero-hop tunnels are only
// used when there is nothing else. Returns nil if no tunnel is active.
func (p *Pool) SelectReplyTunnel() *TunnelState {
	active := p.withoutExpired(p.GetActiveTunnels())
	withHops := make([]*TunnelState, 0, len(active))
	for _, t := range active {
		if len(t.Hops) > 0 {
			withHops = append(withHops, t)
		}
	}
	if len(withHops) > 0 {
		active = withHops
	}
	if len(active) == 0 {
		return nil
	}
	return active[rand.UintN(uint(len(active)))]
}

// getActiveTunnels returns the cached active tunnel slice with lock-free read.
// If the cache is dirty, it rebuilds the cache under a write lock.
func (p *Pool) getActiveTunnels() []*TunnelState {
	// Fast path: lock-free read of cached value
	if !p.cachedDirty.Load() {
		if cached := p.cachedActive.Load(); cached != nil {
			return cached.([]*TunnelState)
		}
	}

	// Slow path: rebuild cache under write lock
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return p.rebuildActiveCacheLocked()
}

// rebuildActiveCacheLocked rebuilds the active tunnel cache (must hold write lock).
func (p *Pool) rebuildActiveCacheLocked() []*TunnelState {
	// Check again after acquiring lock (another goroutine may have rebuilt it)
	if !p.cachedDirty.Load() {
		if cached := p.cachedActive.Load(); cached != nil {
			return cached.([]*TunnelState)
		}
	}

	var active []*TunnelState
	for _, tunnel := range p.tunnels {
		state := tunnel.GetState()
		if state == TunnelReady {
			active = append(active, tunnel)
		}
	}
	sort.Slice(active, func(i, j int) bool {
		return active[i].ID < active[j].ID
	})

	// Atomic store of new cache
	p.cachedActive.Store(active)
	p.cachedDirty.Store(false)
	return active
}

// getTunnelCount returns the number of tunnels in the pool (lock-free read).
func (p *Pool) getTunnelCount() int {
	p.mutex.RLock()
	defer p.mutex.RUnlock()
	return len(p.tunnels)
}

// GetPoolStats returns statistics about the pool.
// Useful for monitoring how many tunnels are ready, building, or failing,
// and how close the ready ones are to expiration.
func (p *Pool) GetPoolStats() PoolStats {
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	var stats PoolStats
	now := time.Now()

	for _, tunnel := range p.tunnels {
		state := tunnel.GetState()
		switch state {
		case TunnelBuilding:
			stats.Building++
		case TunnelReady:
			stats.Active++
			age := now.Sub(tunnel.CreatedAt)
			if age > p.config.TunnelLifetime-p.config.RebuildThreshold {
				stats.NearExpiry++
			}
		case TunnelFailed:
			stats.Failed++
		}
	}

	stats.Total = len(p.tunnels)
	return stats
}

// PoolStats contains statistics about a tunnel pool.
// It is a point-in-time snapshot returned by GetPoolStats for monitoring
// and diagnostics.
type PoolStats struct {
	Total      int // Total tunnels in pool
	Active     int // Ready for use
	Building   int // Currently building
	Failed     int // Failed builds
	NearExpiry int // Active but near expiration
}

// RetryTunnelBuild retries building a tunnel that previously timed out.
// This method is called by the ReplyProcessor when a tunnel build times out
// and automatic retry is configured.
//
// Parameters:
//   - tunnelID: The ID of the tunnel that timed out (for logging correlation)
//   - isInbound: Direction of the tunnel (true=inbound, false=outbound)
//   - hopCount: Number of hops for the tunnel
//
// Returns error if the tunnel cannot be built (e.g., peer selection fails).
func (p *Pool) RetryTunnelBuild(tunnelID TunnelID, isInbound bool, hopCount int) error {
	log.WithFields(logger.Fields{
		"at":         "Pool.RetryTunnelBuild",
		"tunnel_id":  tunnelID,
		"is_inbound": isInbound,
		"hop_count":  hopCount,
	}).Debug("retrying tunnel build after timeout")

	if err := p.checkRetryContext(); err != nil {
		return err
	}

	builder := p.getTunnelBuilder()
	if builder == nil {
		return oops.Errorf("tunnel builder not set; cannot retry tunnel build for tunnel %d", tunnelID)
	}

	p.mutex.RLock()
	routerHash := p.routerHash
	provider := p.replyTunnelProvider
	sessionID := p.clientSessionID
	p.mutex.RUnlock()

	replyTunnelID := TunnelID(0)
	replyGateway := routerHash
	if provider != nil {
		if id, gw, ok := provider(); ok {
			replyTunnelID = id
			if gw != (common.Hash{}) {
				replyGateway = gw
			}
		}
	}

	req := BuildTunnelRequest{
		IsInbound:                 isInbound,
		IsClientTunnel:            p.config.IsClientPool,
		ClientSessionID:           sessionID,
		OwnerPool:                 p,
		HopCount:                  hopCount,
		UseShortBuild:             true, // Modern STBM (type 25); legacy VTB (type 21) is rejected by current peers
		ExcludePeers:              p.GetFailedPeers(),
		RequireDirectConnectivity: true,
		OurIdentity:               routerHash,
		ReplyGateway:              replyGateway,
		ReplyTunnelID:             replyTunnelID, // Non-zero = TUNNEL delivery via existing session (NAT-safe)
	}

	result, err := builder.BuildTunnel(req)
	if err != nil {
		p.extractAndMarkFailedPeersForError(result, err)
		p.logRetryFailure(tunnelID, isInbound, hopCount, err)
		return err
	}

	log.WithFields(logger.Fields{
		"at":          "Pool.RetryTunnelBuild",
		"original_id": tunnelID,
		"new_id":      result.TunnelID,
		"is_inbound":  isInbound,
	}).Debug("tunnel retry build initiated")

	return nil
}

// logRetryFailure logs a tunnel build retry failure, downgrading to Warn for transport unavailability.
func (p *Pool) logRetryFailure(tunnelID TunnelID, isInbound bool, hopCount int, err error) {
	fields := logger.Fields{
		"at":          "Pool.RetryTunnelBuild",
		"original_id": tunnelID,
		"is_inbound":  isInbound,
		"hop_count":   hopCount,
	}
	if IsGatewayUnreachable(err) {
		log.WithError(err).WithFields(fields).Warn("tunnel build retry failed (gateway unreachable)")
	} else {
		log.WithError(err).WithFields(fields).Error("failed to retry tunnel build after timeout")
	}
}

// extractAndMarkFailedPeers extracts peer hashes from a build result and marks
// each peer as failed. Returns the peer hashes for progressive exclusion on retry.
// Safe to call with a nil result (returns nil).
func (p *Pool) extractAndMarkFailedPeers(result *BuildTunnelResult) []common.Hash {
	return p.extractAndMarkFailedPeersWithReason(result, "tunnel_build_failed")
}

// extractAndMarkFailedPeersWithReason marks each failed peer with a classified
// reason so cooldown and tracker penalties can distinguish local/transient
// failures from hard peer-attributable failures.
func (p *Pool) extractAndMarkFailedPeersWithReason(result *BuildTunnelResult, reason string) []common.Hash {
	if result == nil || len(result.PeerHashes) == 0 {
		return nil
	}

	for _, peerHash := range result.PeerHashes {
		p.MarkPeerFailedWithReason(peerHash, reason)
	}

	log.WithFields(logger.Fields{
		"at":             "Pool.extractAndMarkFailedPeers",
		"phase":          "tunnel_build",
		"peer_count":     len(result.PeerHashes),
		"reason":         "marked peers from failed build for cooldown exclusion",
		"failure_reason": reason,
	}).Debug("extracted and marked failed peers from build result")

	return result.PeerHashes
}

// extractAndMarkFailedPeersForError performs failure attribution that respects
// which hops are actually implicated by the failure, avoiding over-penalizing
// innocent hops.
//
// Attribution rules:
//   - Gateway-only failures (we could not establish a transport session to the
//     first hop / could not send the build request): ONLY the gateway
//     (PeerHashes[0]) is penalized. Hops 2..N never received the build message,
//     so blaming them for a first-hop transport failure would wrongly poison
//     otherwise-good peers (e.g. penalizing all 3 hops when only the gateway is
//     unreachable). The remaining hops are still returned so they can be
//     temporarily excluded from the immediate retry for path diversity, but
//     they are NOT recorded as failed with the peer-tracker and receive no
//     cooldown penalty.
//   - All other failures (build timeout, rejection reply, ambiguous): the
//     specific culprit is unknown, so every selected hop is marked as before.
//
// Returns the peer hashes to exclude on the next retry attempt (always the full
// set, so retries pick a fresh path regardless of who was penalized).
func (p *Pool) extractAndMarkFailedPeersForError(result *BuildTunnelResult, err error) []common.Hash {
	if result == nil || len(result.PeerHashes) == 0 {
		return nil
	}

	reason := classifyTunnelBuildFailureReason(err)

	if isGatewayOnlyFailure(err) {
		gateway := result.PeerHashes[0]
		p.MarkPeerFailedWithReason(gateway, reason)

		log.WithFields(logger.Fields{
			"at":             "Pool.extractAndMarkFailedPeersForError",
			"phase":          "tunnel_build",
			"total_hops":     len(result.PeerHashes),
			"penalized_hops": 1,
			"penalized_peer": logutil.HashPrefix(gateway),
			"failure_reason": reason,
			"reason":         "gateway/transport send failure attributed to first hop only; remaining hops not contacted, not penalized",
		}).Debug("scoped tunnel build failure attribution to gateway")

		return result.PeerHashes
	}

	// Culprit unknown (timeout/rejection/ambiguous): mark all selected hops.
	for _, peerHash := range result.PeerHashes {
		p.MarkPeerFailedWithReason(peerHash, reason)
	}

	log.WithFields(logger.Fields{
		"at":             "Pool.extractAndMarkFailedPeersForError",
		"phase":          "tunnel_build",
		"total_hops":     len(result.PeerHashes),
		"penalized_hops": len(result.PeerHashes),
		"failure_reason": reason,
		"reason":         "unattributable build failure; all selected hops marked for cooldown exclusion",
	}).Debug("marked all hops for unattributable tunnel build failure")

	return result.PeerHashes
}

// isGatewayOnlyFailure reports whether a tunnel build error occurred at the
// step of sending the build request to the gateway (first hop) — before any
// hop-to-hop forwarding could occur. For these failures only the gateway is
// implicated; the remaining hops never received the build record and must not
// be penalized.
//
// Classification is by sentinel (errors.Is) with a prose fallback; see
// [IsGatewayUnreachable]. Issue #55: a dial failure says something about our
// reachability to an address, not about a peer's suitability as a hop, so it
// must be told apart from a downstream refusal.
func isGatewayOnlyFailure(err error) bool {
	return IsGatewayUnreachable(err)
}

// MarkFailedHopsFromReply applies penalties based on per-hop reply codes from a
// tunnel build reply. This enables per-hop attribution: only hops that actually
// rejected the build are penalized, while hops that accepted are not penalized.
//
// Parameters:
//   - hops: The peer hashes for each hop in the tunnel (index = hop index)
//   - responses: Per-hop build responses from the reply, containing Success and Reply code
//
// Returns the peer hashes that were penalized (for retry exclusion).
func (p *Pool) MarkFailedHopsFromReply(hops []common.Hash, responses []BuildResponse) []common.Hash {
	if len(hops) == 0 || len(responses) == 0 {
		return nil
	}

	var penalized []common.Hash

	for _, resp := range responses {
		if resp.HopIndex < 0 || resp.HopIndex >= len(hops) {
			log.WithFields(logger.Fields{
				"at":         "Pool.MarkFailedHopsFromReply",
				"hop_index":  resp.HopIndex,
				"total_hops": len(hops),
			}).Warn("invalid hop index in build response, skipping")
			continue
		}

		if !resp.Success {
			peerHash := hops[resp.HopIndex]
			reason := classifyReplyCodeToReason(resp.Reply)
			p.MarkPeerFailedWithReason(peerHash, reason)
			penalized = append(penalized, peerHash)

			log.WithFields(logger.Fields{
				"at":             "Pool.MarkFailedHopsFromReply",
				"phase":          "tunnel_build",
				"hop_index":      resp.HopIndex,
				"peer_hash":      logutil.HashPrefix(peerHash),
				"reply_code":     resp.Reply[0],
				"failure_reason": reason,
			}).Debug("penalized rejecting hop from tunnel build reply")
		}
	}

	log.WithFields(logger.Fields{
		"at":              "Pool.MarkFailedHopsFromReply",
		"phase":           "tunnel_build",
		"total_hops":      len(hops),
		"penalized_hops":  len(penalized),
		"penalized_peers": len(penalized),
	}).Debug("per-hop tunnel build failure attribution from reply")

	return penalized
}

// classifyReplyCodeToReason maps a tunnel build reply code to a failure reason string
// for consistent penalty classification and cooldown calculation.
//
// Wire codes per tunnel-creation.rst: 0 = accepted, 10 = probabilistic reject,
// 20 = transient overload, 30 = bandwidth, 50 = critical. Any non-zero code is
// a rejection; code 20 is transient (the peer may recover), all others are
// treated as permanent for penalty purposes.
func classifyReplyCodeToReason(reply []byte) string {
	if len(reply) == 0 {
		return "tunnel_build_failed_ambiguous"
	}
	code := reply[0]
	if code == replycodes.TunnelBuildReplySuccess {
		return "tunnel_build_failed_ambiguous"
	}
	if code == replycodes.TunnelBuildReplyTransientOverload {
		return "tunnel_build_failed_transient"
	}
	// L-02: a probabilistic reject (10) or a bandwidth reject (30) is a SOFT
	// rejection - the peer is momentarily full or load-balancing, not unusable.
	// Treating these as permanent (a flat 10-minute hard cooldown) decimated the
	// candidate pool when a cold router was rate-limited network-wide, so they
	// now draw an exponential backoff that starts short and grows only while the
	// peer keeps refusing us. A critical reject (50) stays permanent.
	if code == replycodes.TunnelBuildReplyProbabilisticReject ||
		code == replycodes.TunnelBuildReplyBandwidth {
		return reasonSoftReject
	}
	return "tunnel_build_failed_permanent"
}

// MarkPeerFailed records that a peer failed to establish a connection.
// This peer will be avoided for a cooldown period to prevent wasted retry attempts.
// If a PeerTracker is configured, the failure is also reported for reputation tracking.
func (p *Pool) MarkPeerFailed(peerHash common.Hash) {
	p.MarkPeerFailedWithReason(peerHash, "tunnel_build_failed")
}

// MarkPeerFailedWithReason records that a peer failed to establish a connection.
// This peer will be avoided for a reason-aware cooldown period.
// If a PeerTracker is configured, the failure is also reported for reputation tracking.
func (p *Pool) MarkPeerFailedWithReason(peerHash common.Hash, reason string) {
	cooldown := p.computePeerCooldown(peerHash, reason)
	p.recordPeerPenalized(reason)

	p.failedPeersMu.Lock()
	p.failedPeers[peerHash] = time.Now()
	p.failedPeerCooldown[peerHash] = cooldown
	p.failedPeersMu.Unlock()

	// Read peerTracker under p.mutex (same lock used by SetPeerTracker)
	// to prevent a data race between MarkPeerFailed and SetPeerTracker.
	p.mutex.RLock()
	tracker := p.peerTracker
	p.mutex.RUnlock()

	// Report to NetDB peer tracker if configured (outside lock to avoid deadlock)
	if tracker != nil {
		tracker.RecordFailure(peerHash, reason)
	}

	log.WithFields(logger.Fields{
		"at":             "Pool.MarkPeerFailed",
		"phase":          "tunnel_build",
		"peer_hash":      logutil.HashPrefix(peerHash),
		"reason":         "peer connection failed, marking for cooldown",
		"failure_reason": reason,
		"cooldown":       cooldown,
		"impact":         "peer will be excluded from tunnel building temporarily",
		"tracked":        tracker != nil,
	}).Debug("marked peer as failed")
}

func (p *Pool) computePeerCooldown(peerHash common.Hash, reason string) time.Duration {
	// L-02: a soft rejection (reply code 10/30) gets an exponential backoff keyed
	// to how many consecutive soft rejections this peer has issued, rather than
	// the flat base the other reasons use. The streak is recorded here because
	// this is the single point every failure marking flows through.
	if reason == reasonSoftReject {
		return p.softRejectCooldown(peerHash)
	}

	base := baseCooldownForFailureReason(reason)

	p.mutex.RLock()
	tracker := p.peerTracker
	p.mutex.RUnlock()

	scorer, ok := tracker.(peerScorer)
	if !ok {
		return base
	}

	score := scorer.ScorePeer(peerHash)
	cooldown := base
	if score >= highPeerScoreThreshold {
		cooldown = time.Duration(float64(base) * highScoreCooldownFactor)
	} else if score <= lowPeerScoreThreshold {
		cooldown = time.Duration(float64(base) * lowScoreCooldownFactor)
	}

	if cooldown < minAdaptiveCooldown {
		cooldown = minAdaptiveCooldown
	}
	if cooldown > maxAdaptiveCooldown {
		cooldown = maxAdaptiveCooldown
	}

	return cooldown
}

// softRejectCooldown records one more consecutive soft rejection from peerHash
// and returns the resulting exponential backoff: softRejectBaseCooldown doubled
// once per consecutive rejection, capped at softRejectStreakCap doublings and
// bounded by the adaptive cooldown floor/ceiling. A peer that has been quiet
// longer than softRejectStreakDecay starts a fresh streak, so a peer that was
// full an hour ago is not still held at the top of its backoff curve.
func (p *Pool) softRejectCooldown(peerHash common.Hash) time.Duration {
	now := time.Now()

	p.failedPeersMu.Lock()
	streak := p.softRejectStreaks[peerHash]
	if streak.count == 0 || now.Sub(streak.last) > softRejectStreakDecay {
		streak.count = 0
	}
	streak.count++
	streak.last = now
	p.softRejectStreaks[peerHash] = streak
	count := streak.count
	p.failedPeersMu.Unlock()

	exp := count
	if exp > softRejectStreakCap {
		exp = softRejectStreakCap
	}
	cooldown := softRejectBaseCooldown
	for i := 1; i < exp; i++ {
		cooldown *= 2
	}

	if cooldown < minAdaptiveCooldown {
		cooldown = minAdaptiveCooldown
	}
	if cooldown > maxAdaptiveCooldown {
		cooldown = maxAdaptiveCooldown
	}

	log.WithFields(logger.Fields{
		"at":             "Pool.softRejectCooldown",
		"phase":          "tunnel_build",
		"peer_hash":      logutil.HashPrefix(peerHash),
		"streak":         count,
		"cooldown":       cooldown,
		"failure_reason": reasonSoftReject,
	}).Debug("applying exponential backoff for soft build rejection")

	return cooldown
}

// ResetSoftRejectStreaks clears the L-02 soft-rejection backoff streak for each
// peer that just accepted a tunnel build. A peer that accepted is demonstrably
// not full, so its escalating backoff must not carry over from earlier refusals;
// without this, a peer that soft-rejected a few times before eventually
// accepting would stay penalized even after proving healthy.
func (p *Pool) ResetSoftRejectStreaks(hops []common.Hash) {
	if len(hops) == 0 {
		return
	}
	p.failedPeersMu.Lock()
	for _, h := range hops {
		delete(p.softRejectStreaks, h)
	}
	p.failedPeersMu.Unlock()
}

func baseCooldownForFailureReason(reason string) time.Duration {
	r := strings.ToLower(reason)

	// A gateway we could not dial says something about our reachability to one
	// address, not about that peer's suitability as a hop. Blaming it hard
	// burns a usable peer because of a transient path problem, which is
	// precisely the non-convergence loop issue #55 reported. Short cooldown,
	// so the peer is eligible again quickly.
	if containsAnySubstring(r, "gateway_unreachable") {
		return localFailureCooldown
	}

	// A build that reached the gateway and was refused downstream implicates
	// the hop set, so it draws the full penalty.
	if containsAnySubstring(r, "build_failed_refused", "tunnel_build_failed_permanent") {
		return hardFailureCooldown
	}

	// Transport establishment failures are peer-attributable
	if containsAnySubstring(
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
		return hardFailureCooldown
	}

	if containsAnySubstring(
		r,
		"local",
		"transport_not_ready",
		"context cancelled",
		"context canceled",
		"startup",
		"reply tunnel unavailable",
	) {
		return localFailureCooldown
	}

	if containsAnySubstring(
		r,
		"permanent",
		"incompatible",
		"invalid_routerinfo",
		"no valid address",
		"banned",
	) {
		return hardFailureCooldown
	}

	return ambiguousFailureDecay
}

// classifyTunnelBuildFailureReason maps a build error onto the reason string
// the pool and the NetDB peer tracker use to pick a penalty and a cooldown.
//
// Sentinel-first: a wrapped tunnel.ErrGatewayUnreachable or
// tunnel.ErrBuildRefused classifies deterministically, and prose matching
// remains only as the fallback for builders that carry no sentinel. Issue #55
// required this because the two failure modes must not draw the same penalty.
func classifyTunnelBuildFailureReason(err error) string {
	if err == nil {
		return "tunnel_build_failed"
	}

	if errors.Is(err, ErrGatewayUnreachable) {
		return "tunnel_build_failed_gateway_unreachable"
	}
	if errors.Is(err, ErrBuildRefused) {
		return "tunnel_build_failed_refused"
	}

	errText := strings.ToLower(err.Error())
	if containsAnySubstring(
		errText,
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
		return "tunnel_build_failed_permanent"
	}

	if containsAnySubstring(
		errText,
		"context cancelled",
		"context canceled",
		"reply tunnel unavailable",
		"router identity not yet initialized",
	) {
		return "tunnel_build_failed_local"
	}

	if containsAnySubstring(
		errText,
		"incompatible",
		"invalid routerinfo",
		"no valid address",
		"banned",
		"permanent",
	) {
		return "tunnel_build_failed_permanent"
	}

	return "tunnel_build_failed_ambiguous"
}

func containsAnySubstring(s string, terms ...string) bool {
	for _, term := range terms {
		if strings.Contains(s, term) {
			return true
		}
	}
	return false
}

// IsPeerFailed checks if a peer is currently in the failed state.
// Returns true if the peer failed recently and is still in cooldown.
func (p *Pool) IsPeerFailed(peerHash common.Hash) bool {
	p.failedPeersMu.RLock()
	defer p.failedPeersMu.RUnlock()
	failTime, exists := p.failedPeers[peerHash]
	if !exists {
		return false
	}
	cooldownPeriod := defaultPeerCooldown
	if custom, ok := p.failedPeerCooldown[peerHash]; ok && custom > 0 {
		cooldownPeriod = custom
	}
	return time.Since(failTime) < cooldownPeriod
}

// CleanupFailedPeers removes failed peer entries that have exceeded the cooldown period.
// Should be called periodically as part of pool maintenance.
func (p *Pool) CleanupFailedPeers() {
	p.failedPeersMu.Lock()
	defer p.failedPeersMu.Unlock()

	now := time.Now()
	var cleaned []common.Hash

	for hash, failTime := range p.failedPeers {
		cooldownPeriod := defaultPeerCooldown
		if custom, ok := p.failedPeerCooldown[hash]; ok && custom > 0 {
			cooldownPeriod = custom
		}
		if now.Sub(failTime) > cooldownPeriod {
			cleaned = append(cleaned, hash)
			delete(p.failedPeers, hash)
			delete(p.failedPeerCooldown, hash)
		}
	}

	// L-02: evict soft-rejection backoff streaks that have decayed (no rejection
	// for softRejectStreakDecay). A peer that has been quiet is no longer
	// considered full, so its escalating backoff must not linger indefinitely.
	var streaksCleaned int
	for hash, streak := range p.softRejectStreaks {
		if now.Sub(streak.last) > softRejectStreakDecay {
			delete(p.softRejectStreaks, hash)
			streaksCleaned++
		}
	}

	if len(cleaned) > 0 || streaksCleaned > 0 {
		log.WithFields(logger.Fields{
			"at":                "Pool.CleanupFailedPeers",
			"phase":             "tunnel_build",
			"cleaned_count":     len(cleaned),
			"remaining":         len(p.failedPeers),
			"streaks_cleaned":   streaksCleaned,
			"streaks_remaining": len(p.softRejectStreaks),
			"cooldown":          "adaptive",
		}).Debug("cleaned up expired failed peer entries and soft-reject streaks")
	}
}

// GetFailedPeers returns a list of peer hashes currently marked as failed.
// This is used to exclude failed peers from tunnel building attempts.
func (p *Pool) GetFailedPeers() []common.Hash {
	p.failedPeersMu.RLock()
	defer p.failedPeersMu.RUnlock()

	if len(p.failedPeers) == 0 {
		return nil
	}

	// Create slice with only peers still in cooldown
	now := time.Now()
	failed := make([]common.Hash, 0, len(p.failedPeers))

	for hash, failTime := range p.failedPeers {
		cooldownPeriod := defaultPeerCooldown
		if custom, ok := p.failedPeerCooldown[hash]; ok && custom > 0 {
			cooldownPeriod = custom
		}
		if now.Sub(failTime) < cooldownPeriod {
			failed = append(failed, hash)
		}
	}

	return failed
}
