package netdb

import (
	"context"
	"sync"
	"time"

	"github.com/go-i2p/crypto/rand"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/samber/oops"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/logger"
)

// Explorer handles periodic database exploration to discover new routers.
// Database exploration sends DatabaseLookup messages with the exploration flag
// to discover non-floodfill routers and expand NetDB knowledge.
type Explorer struct {
	// netdb to store discovered routers
	db NetworkDatabase

	// tunnel pool to use for lookups
	pool *tunnel.Pool

	// transport for sending lookup messages to peers
	transport LookupTransport

	// exploration strategy (adaptive or random)
	strategy ExplorationStrategy

	// our router hash for bucket calculations
	ourHash common.Hash

	// fieldMu protects transport, ourHash, and cachedResolver from concurrent read/write access
	fieldMu sync.RWMutex

	// cachedResolver reuses a single KademliaResolver across exploration lookups
	// instead of creating a new one per lookup. Invalidated when transport or
	// ourHash changes via SetTransport/SetOurHash.
	cachedResolver *KademliaResolver

	// exploration control
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// configuration
	interval       time.Duration // base exploration interval
	minInterval    time.Duration // minimum interval when NetDB is sparse
	maxInterval    time.Duration // maximum interval when NetDB is healthy
	concurrency    int           // how many parallel explorations
	lookupTimeout  time.Duration // timeout for each lookup
	useAdaptive    bool          // whether to use adaptive strategy
	statsUpdateInt time.Duration // how often to update strategy stats
}

// ExplorerConfig holds configuration for database exploration.
// It controls how often the explorer runs, how many lookups it issues in
// parallel, and whether it uses the adaptive bucket-aware strategy.
// See also [Explorer], [DefaultExplorerConfig].
type ExplorerConfig struct {
	// Interval between exploration rounds (default: 5 minutes)
	Interval time.Duration

	// MinInterval is the minimum exploration interval when NetDB is sparse (default: 1 minute)
	MinInterval time.Duration

	// MaxInterval is the maximum exploration interval when NetDB is healthy (default: 15 minutes)
	MaxInterval time.Duration

	// Number of concurrent exploration lookups (default: 3)
	Concurrency int

	// Timeout for individual lookups (default: 30 seconds)
	LookupTimeout time.Duration

	// UseAdaptive enables adaptive exploration strategy (default: true)
	// When true, uses bucket-aware exploration targeting sparse regions
	// When false, uses simple random exploration
	UseAdaptive bool

	// OurHash is our router's identity hash for bucket calculations
	// Required for adaptive strategy
	OurHash common.Hash

	// Transport is the lookup transport for sending DatabaseLookup messages.
	// Required for the explorer to perform actual network lookups.
	Transport LookupTransport

	// StatsUpdateInterval determines how often to update strategy statistics (default: 1 minute)
	StatsUpdateInterval time.Duration
}

// DefaultExplorerConfig returns the default explorer configuration.
// It uses a 5-minute interval, 3 concurrent lookups, and the adaptive
// strategy enabled, which is a sensible starting point for most routers.
// See also [ExplorerConfig], [NewExplorer].
func DefaultExplorerConfig() ExplorerConfig {
	return ExplorerConfig{
		Interval:            defaultExplorerInterval,
		MinInterval:         defaultExplorerMinInterval,
		MaxInterval:         defaultExplorerMaxInterval,
		Concurrency:         defaultExplorerConcurrency,
		LookupTimeout:       defaultLookupTimeout,
		UseAdaptive:         true,
		StatsUpdateInterval: defaultStatsUpdateInterval,
	}
}

// NewExplorer creates a new database explorer.
// The explorer performs periodic lookups to discover new routers and expand
// the NetDB beyond just floodfill routers.
func NewExplorer(db NetworkDatabase, pool *tunnel.Pool, config ExplorerConfig) *Explorer {
	ctx, cancel := context.WithCancel(context.Background())

	explorer := &Explorer{
		db:             db,
		pool:           pool,
		transport:      config.Transport,
		ctx:            ctx,
		cancel:         cancel,
		interval:       config.Interval,
		minInterval:    config.MinInterval,
		maxInterval:    config.MaxInterval,
		concurrency:    config.Concurrency,
		lookupTimeout:  config.LookupTimeout,
		useAdaptive:    config.UseAdaptive,
		ourHash:        config.OurHash,
		statsUpdateInt: config.StatsUpdateInterval,
	}

	// Initialize exploration strategy
	if config.UseAdaptive {
		explorer.strategy = NewAdaptiveStrategy(config.OurHash)
	}
	// If not adaptive, strategy remains nil and we use simple random exploration

	return explorer
}

// Start begins periodic database exploration.
// Exploration runs in a background goroutine until Stop is called.
func (e *Explorer) Start() error {
	if e.transport == nil {
		return oops.Errorf("lookup transport required for exploration")
	}

	log.WithFields(logger.Fields{
		"interval":     e.interval,
		"concurrency":  e.concurrency,
		"use_adaptive": e.useAdaptive,
	}).Info("Starting database exploration")

	e.wg.Add(1)
	safeGo("Explorer.explorationLoop", e.explorationLoop)

	// Start stats update loop if using adaptive strategy
	if e.strategy != nil {
		e.wg.Add(1)
		safeGo("Explorer.statsUpdateLoop", e.statsUpdateLoop)
	}

	return nil
}

// Stop halts database exploration and waits for in-flight lookups to complete.
// It cancels the explorer's context and blocks until the exploration and stats
// goroutines have finished, so it is safe to call during shutdown.
// See also [Explorer], [Start].
func (e *Explorer) Stop() {
	log.WithFields(logger.Fields{
		"at":     "(Explorer) Stop",
		"reason": "shutdown_requested",
	}).Info("stopping database exploration")
	e.cancel()
	e.wg.Wait()
	log.WithFields(logger.Fields{
		"at":     "(Explorer) Stop",
		"reason": "shutdown_complete",
	}).Info("database exploration stopped")
}

// SetTransport sets the lookup transport for network-based exploration lookups.
// This should be called before Start() to enable the explorer to query remote peers.
func (e *Explorer) SetTransport(transport LookupTransport) {
	e.fieldMu.Lock()
	e.transport = transport
	e.cachedResolver = nil // invalidate: transport changed
	e.fieldMu.Unlock()
	log.WithFields(logger.Fields{
		"at":     "(Explorer) SetTransport",
		"reason": "transport_configured",
	}).Debug("lookup transport set on explorer")
}

// SetOurHash sets our router's identity hash for lookup message construction.
// The hash is used to compute Kademlia bucket distances, so it must be set
// before exploration begins for the adaptive strategy to work correctly.
// See also [Explorer], [SetTransport].
func (e *Explorer) SetOurHash(hash common.Hash) {
	e.fieldMu.Lock()
	e.ourHash = hash
	e.cachedResolver = nil // invalidate: ourHash changed
	e.fieldMu.Unlock()
}

// SetInboundPool sets the inbound tunnel pool for tunnel-reply discovery lookups.
// This enables firewalled routers to receive responses via tunnel-reply lookups
// instead of only direct-reply lookups. Call this after the inbound pool is ready.
func (e *Explorer) SetInboundPool(pool *tunnel.Pool) {
	e.fieldMu.Lock()
	defer e.fieldMu.Unlock()

	// Set the inbound pool on the cached resolver if it exists,
	// so in-flight lookups can use tunnel-reply immediately.
	if e.cachedResolver != nil {
		e.cachedResolver.SetInboundPool(pool)
	}

	log.WithFields(logger.Fields{
		"at":       "(Explorer) SetInboundPool",
		"reason":   "inbound_pool_configured",
		"has_pool": pool != nil,
	}).Debug("inbound tunnel pool set on explorer for tunnel-reply lookups")
}

// explorationLoop runs periodic exploration rounds
func (e *Explorer) explorationLoop() {
	defer e.wg.Done()

	interval := e.calculateExplorationInterval()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	e.performExplorationRound()
	e.runExplorationTicker(ticker, &interval)
}

// runExplorationTicker manages the main exploration ticker loop
func (e *Explorer) runExplorationTicker(ticker *time.Ticker, interval *time.Duration) {
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			e.performExplorationRoundSafe()
			e.adjustIntervalIfNeeded(ticker, interval)
		}
	}
}

// performExplorationRoundSafe runs one exploration round with panic recovery so
// a panic in a round cannot permanently stop the exploration loop.
func (e *Explorer) performExplorationRoundSafe() {
	defer func() {
		if r := recover(); r != nil {
			logAt("Explorer.explorationLoop").WithField("panic", r).
				Error("recovered from panic in exploration round; continuing loop")
		}
	}()
	e.performExplorationRound()
}

// adjustIntervalIfNeeded recalculates and updates the exploration interval when using adaptive strategy
func (e *Explorer) adjustIntervalIfNeeded(ticker *time.Ticker, currentInterval *time.Duration) {
	if !e.useAdaptive {
		return
	}

	newInterval := e.calculateExplorationInterval()
	if newInterval == *currentInterval {
		return
	}

	*currentInterval = newInterval
	ticker.Reset(newInterval)
	log.WithFields(logger.Fields{
		"at":           "(Explorer) adjustExplorationInterval",
		"reason":       "dynamic_interval_adjustment",
		"new_interval": newInterval,
	}).Debug("adjusted exploration interval")
}

// performExplorationRound executes one round of exploration with configured concurrency
func (e *Explorer) performExplorationRound() {
	log.WithFields(logger.Fields{
		"at":     "(Explorer) exploreRound",
		"reason": "periodic_network_discovery",
	}).Debug("starting exploration round")

	// Generate exploration keys using strategy
	var keys []common.Hash
	var err error

	if e.strategy != nil {
		// Use adaptive strategy to generate targeted keys
		keys, err = e.strategy.GenerateExplorationKeys(e.concurrency)
		if err != nil {
			log.WithError(err).Warn("Failed to generate strategic exploration keys, using random")
			keys = e.generateRandomKeys(e.concurrency)
		}
	} else {
		// Use simple random exploration
		keys = e.generateRandomKeys(e.concurrency)
	}

	// Create semaphore for concurrency control
	sem := make(chan struct{}, e.concurrency)
	var wg sync.WaitGroup

	// Perform lookups for generated keys
	for i, key := range keys {
		wg.Add(1)
		sem <- struct{}{} // acquire

		go func(index int, hash common.Hash) {
			defer wg.Done()
			defer func() { <-sem }() // release
			defer func() {
				if r := recover(); r != nil {
					logAt("Explorer.exploreRound").WithField("index", index).
						WithField("panic", r).
						Error("recovered from panic in exploratory lookup goroutine")
				}
			}()

			if err := e.performExploratoryLookup(index, hash); err != nil {
				log.WithError(err).WithField("index", index).Debug("Exploratory lookup failed")
			}
		}(i, key)
	}

	wg.Wait()
	log.WithFields(logger.Fields{
		"at":     "(Explorer) exploreRound",
		"reason": "round_completed",
	}).Debug("exploration round completed")
}

// performExploratoryLookup executes a single exploratory lookup with the given hash
func (e *Explorer) performExploratoryLookup(index int, lookupHash common.Hash) error {
	log.WithFields(logger.Fields{
		"index": index,
		"hash":  logutil.HashPrefix(lookupHash),
	}).Debug("Performing exploratory lookup")

	// Reuse a cached transport-capable resolver so lookups can reach the network.
	// The resolver is invalidated when transport or ourHash changes.
	e.fieldMu.Lock()
	resolver := e.cachedResolver
	if resolver == nil && e.transport != nil {
		resolver = NewKademliaResolverWithTransport(e.db, e.pool, e.transport, e.ourHash)
		// Mark the resolver as exploratory so its DatabaseLookup messages use the
		// exploration lookup type, prompting floodfills to return routers we don't
		// yet know about rather than treating the random hash as a direct RI lookup.
		resolver.SetExploration(true)
		// Parent the resolver's lookups on the explorer's lifecycle context so
		// Stop() cancels in-flight lookups instead of leaving them running until
		// their own per-lookup timeout expires. Without this, a lookup spawned
		// just before shutdown keeps its fire-and-forget query goroutines alive
		// past Explorer.Stop(), which only waits on its own WaitGroup.
		resolver.SetContext(e.ctx)
		e.cachedResolver = resolver
	}
	e.fieldMu.Unlock()

	if resolver == nil {
		log.WithFields(logger.Fields{"at": "performExploratoryLookup"}).Warn("Exploratory lookup skipped: no transport available, cannot reach network peers")
		return oops.Errorf("no transport available for exploratory lookup")
	}

	// Perform lookup with timeout.
	// We expect most exploratory lookups to fail (no exact match for random hash).
	// The value is in the DatabaseSearchReply messages we receive, which contain
	// references to non-floodfill routers that get stored in NetDB via iterative lookup.
	_, err := resolver.Lookup(lookupHash, e.lookupTimeout)
	if err != nil {
		log.WithFields(logger.Fields{
			"index": index,
			"error": err.Error(),
		}).Trace("Exploratory lookup returned error (expected for random hash)")
	}

	return nil
}

// generateRandomKeys creates multiple cryptographically random hashes for exploration.
// If rand.Read fails for a particular key, that slot is skipped so that the returned
// slice never contains zero-filled (predictable) hashes — predictable exploration
// targets can enable traffic correlation attacks against the local router.
func (e *Explorer) generateRandomKeys(count int) []common.Hash {
	keys := make([]common.Hash, 0, count)
	for i := 0; i < count; i++ {
		var h common.Hash
		if _, err := rand.Read(h[:]); err != nil {
			log.WithError(err).Warn("generateRandomKeys: crypto/rand failed; skipping slot to avoid zero-filled exploration key")
			continue
		}
		keys = append(keys, h)
	}
	return keys
}

// statsUpdateLoop periodically updates exploration strategy statistics
func (e *Explorer) statsUpdateLoop() {
	defer e.wg.Done()

	ticker := time.NewTicker(e.statsUpdateInt)
	defer ticker.Stop()

	e.updateStrategyStatsIfPresent()
	e.runStatsUpdateLoop(ticker)
}

// updateStrategyStatsIfPresent updates strategy statistics if a strategy is configured.
func (e *Explorer) updateStrategyStatsIfPresent() {
	if e.strategy != nil {
		e.fieldMu.RLock()
		hash := e.ourHash
		e.fieldMu.RUnlock()
		e.strategy.UpdateStats(e.db, hash)
	}
}

// runStatsUpdateLoop runs the main stats update loop until context is cancelled.
func (e *Explorer) runStatsUpdateLoop(ticker *time.Ticker) {
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			e.updateStrategyStatsIfPresent()
		}
	}
}

// calculateExplorationInterval determines the exploration interval based on NetDB state
func (e *Explorer) calculateExplorationInterval() time.Duration {
	if !e.useAdaptive || e.strategy == nil {
		return e.interval
	}

	// Get NetDB size using Size() to avoid copying all RouterInfos
	netdbSize := e.db.Size()

	// Check if exploration is urgently needed
	enough, known := enoughRouters(e.db)
	if e.strategy.ShouldExplore(netdbSize) || known && !enough {
		// Use minimum interval for frequent exploration
		return e.minInterval
	}

	// NetDB is healthy - use maximum interval
	return e.maxInterval
}

// ExploreOnce performs a single exploration round and returns immediately.
// Useful for testing or manual exploration triggers.
func (e *Explorer) ExploreOnce() error {
	if e.transport == nil {
		return oops.Errorf("lookup transport required for exploration")
	}

	log.WithFields(logger.Fields{
		"at":     "(Explorer) ExploreOnce",
		"reason": "manual_exploration_triggered",
	}).Info("performing one-time exploration")
	e.performExplorationRound()
	return nil
}

// GetStats returns statistics about exploration activity.
// It reports the explorer's configuration and, when the adaptive strategy is
// in use, the bucket-level statistics from the strategy.
// See also [Explorer], [ExplorerStats].
func (e *Explorer) GetStats() ExplorerStats {
	stats := ExplorerStats{
		Interval:      e.interval,
		Concurrency:   e.concurrency,
		LookupTimeout: e.lookupTimeout,
		IsRunning:     e.ctx.Err() == nil,
		UseAdaptive:   e.useAdaptive,
	}

	if e.strategy != nil {
		strategyStats := e.strategy.GetStats()
		stats.TotalRouters = strategyStats.TotalRouters
		stats.FloodfillRouters = strategyStats.FloodfillRouters
		stats.SparseBuckets = len(strategyStats.SparseBuckets)
		stats.EmptyBuckets = len(strategyStats.EmptyBuckets)
	}

	return stats
}

// ExplorerStats contains statistics about explorer activity.
// It captures the explorer's configuration and, when the adaptive strategy is
// active, the total router and floodfill counts plus sparse/empty bucket counts.
// See also [Explorer], [GetStats].
type ExplorerStats struct {
	Interval         time.Duration
	Concurrency      int
	LookupTimeout    time.Duration
	IsRunning        bool
	UseAdaptive      bool
	TotalRouters     int
	FloodfillRouters int
	SparseBuckets    int
	EmptyBuckets     int
}

// Compile-time interface check
var _ interface {
	Start() error
	Stop()
	ExploreOnce() error
} = (*Explorer)(nil)
