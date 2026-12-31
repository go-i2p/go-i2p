package router

import (
	"context"
	"math"
	"strconv"
	"time"

	"github.com/go-i2p/go-i2p/lib/bootstrap"
	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/samber/oops"

	"github.com/go-i2p/logger"
)

const (
	inNetworkPeerTarget = 500
	// emergencyReseedFloor is the built-in default RouterInfo count below
	// which startup is gated and the watchdog escalates to an emergency
	// reseed. Operators override it with bootstrap.emergency_reseed_floor;
	// router.testnet suppresses the floor entirely. See
	// [Router.emergencyReseedThreshold].
	emergencyReseedFloor = config.DefaultEmergencyReseedFloor

	// noPeerFloor is the threshold a router expresses when it must not gate
	// startup or recovery on a RouterInfo count (testnet mode). See
	// [Router.emergencyReseedThreshold].
	noPeerFloor = 0

	// startupReseedMaxAttempts bounds how many times the router retries an
	// initial reseed before giving up and stopping. A single transient reseed
	// failure (all reseed servers briefly unreachable, a slow first fetch, etc.)
	// must not kill the router before the NetDB watchdog can take over.
	startupReseedMaxAttempts = 5

	// startupReseedBaseBackoff is the initial delay between startup reseed
	// attempts; it doubles on each subsequent attempt (5s, 10s, 20s, 40s, ...).
	// Each attempt is itself bounded to ~30s by reseed.DefaultDialTimeout, so the
	// worst-case startup retry budget is a few minutes.
	startupReseedBaseBackoff = 5 * time.Second
)

// ensureNetDBReady validates NetDB state and performs reseed if needed.
// Returns an error if the router's StdNetDB is nil (e.g. during shutdown).
func (r *Router) ensureNetDBReady() error {
	if r.netdb == nil {
		return oops.Errorf("StdNetDB is nil (router may be shutting down)")
	}
	if err := r.netdb.Ensure(); err != nil {
		log.WithError(err).Error("Failed to ensure NetDB")
		return err
	}

	if sz := r.netdb.Size(); sz >= 0 {
		log.WithField("size", sz).Debug("NetDB Size: " + strconv.Itoa(sz))
	} else {
		log.WithFields(logger.Fields{"at": "ensureNetDBReady"}).Warn("Unable to determine NetDB size")
	}

	threshold := r.emergencyReseedThreshold()
	if threshold == noPeerFloor {
		// The RouterInfo count must not gate startup: seed a completely empty
		// NetDB once, best-effort, and continue regardless of the result.
		if r.netdb.Size() == 0 {
			r.reseedWithoutFloor()
		}
		return nil
	}

	if r.netdb.Size() < threshold {
		return r.reseedUntilReady()
	}
	return nil
}

// reseedWithoutFloor performs a single best-effort bootstrap for a router that
// expresses no peer floor (testnet mode).
//
// Unlike reseedUntilReady it neither retries nor reports a shortfall to the
// startup path: a small test network is not expected to reach production peer
// counts, and blocking here would stop the router before I2PControl ever came
// up. The configured bootstrap source is still consulted once — a reseed file
// or a local netDb directory is how a testnet is normally seeded — and
// in-network discovery takes over from whatever it produced.
func (r *Router) reseedWithoutFloor() {
	if r.cfg == nil || r.cfg.Bootstrap == nil {
		return
	}
	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if r.cfg.Bootstrap.ReseedTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.cfg.Bootstrap.ReseedTimeout)
		defer cancel()
	}

	if err := r.performReseedWithContext(ctx); err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at":     "ensureNetDBReady",
			"phase":  "bootstrap",
			"reason": "no bootstrap peer floor configured; startup does not depend on it",
		}).Info("best-effort bootstrap did not complete; relying on in-network discovery")
	}
}

// reseedUntilReady retries the initial reseed with a short exponential backoff
// until the NetDB reaches the emergency floor, the router is stopped, or the
// attempt budget is exhausted.
//
// This is the startup path only: it is called from ensureNetDBReady before the
// NetDB watchdog exists, so a single transient reseed failure would otherwise
// stop the router entirely. Once startup succeeds, the watchdog
// (maintainNetDBPeerFloor) takes over ongoing reseed retries with its own
// cooldown, so this loop is not used for steady-state recovery.
func (r *Router) reseedUntilReady() error {
	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return r.reseedUntilReadyWith(ctx, r.performReseedWithContext, startupReseedMaxAttempts, startupReseedBaseBackoff)
}

// reseedUntilReadyWith is the testable core of the startup reseed retry loop.
// It calls reseed repeatedly until the NetDB reaches the emergency floor, the
// context is cancelled, or maxAttempts is exhausted. baseBackoff doubles on
// each retry (baseBackoff, 2*baseBackoff, 4*baseBackoff, ...).
func (r *Router) reseedUntilReadyWith(ctx context.Context, reseed func(context.Context) error, maxAttempts int, baseBackoff time.Duration) error {
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := reseed(ctx); err != nil {
			lastErr = err
		}

		// Success: the reseed populated the NetDB past the floor (or the NetDB
		// was already sufficient). Proceed with startup.
		if r.netdb.Size() >= r.emergencyReseedThreshold() {
			return nil
		}

		if attempt == maxAttempts {
			break
		}

		backoff := baseBackoff << (attempt - 1)
		log.WithFields(logger.Fields{
			"at":           "reseedUntilReady",
			"phase":        "bootstrap",
			"reason":       "initial reseed did not reach the peer floor, retrying",
			"attempt":      attempt,
			"max_attempts": maxAttempts,
			"current_size": r.netdb.Size(),
			"threshold":    r.emergencyReseedThreshold(),
			"backoff":      backoff.String(),
		}).Warn("initial reseed incomplete, retrying after backoff")

		select {
		case <-ctx.Done():
			return oops.Errorf("router stopped during startup reseed: %w", ctx.Err())
		case <-time.After(backoff):
		}
	}

	return oops.Errorf("initial reseed failed after %d attempts: %w", maxAttempts, lastErr)
}

// performReseedWithContext executes network database reseeding process.
// It selects the appropriate bootstrapper based on configuration and executes
// the reseed operation with cancellation support.
func (r *Router) performReseedWithContext(ctx context.Context) error {
	r.markReseedAttempt()
	r.setReseedingFlag(true)
	defer r.setReseedingFlag(false)

	r.logReseedStart()

	bootstrapper, err := r.createBootstrapper()
	if err != nil {
		return err
	}

	return r.executeReseedWithContext(ctx, bootstrapper)
}

func (r *Router) markReseedAttempt() {
	r.reseedMutex.Lock()
	r.lastReseedAttempt = time.Now()
	r.reseedMutex.Unlock()
}

func (r *Router) reseedCooldownInterval() time.Duration {
	if r.cfg != nil && r.cfg.Bootstrap.ReseedRetryInterval > 0 {
		return r.cfg.Bootstrap.ReseedRetryInterval
	}
	return defaultReseedCooldown
}

func (r *Router) canAttemptReseedNow() bool {
	r.reseedMutex.RLock()
	defer r.reseedMutex.RUnlock()

	if r.isReseeding {
		return false
	}
	if r.lastReseedAttempt.IsZero() {
		return true
	}
	return time.Since(r.lastReseedAttempt) >= r.reseedCooldownInterval()
}

// emergencyReseedThreshold is the RouterInfo count below which the router
// treats its NetDB as too small to work with: startup refuses to continue until
// it is reached, and the watchdog escalates from in-network discovery to an
// emergency reseed when it is not.
//
// In testnet mode the router expresses no floor at all (returns
// [noPeerFloor]). A test network is small by construction, so a production
// bootstrap floor can never be satisfied there: the router would block in
// startup until its reseed budget ran out and then exit before I2PControl
// started, which reads as a hard failure on perfectly healthy testnets.
// Reseeding from the public network to fill the gap would also pull production
// RouterInfos into the test network.
//
// Outside testnet mode the floor is bootstrap.emergency_reseed_floor when set
// (> 0), which lets a small private network lower it below the production
// default. An explicitly configured floor wins outright: bootstrap.low_peer_threshold
// (default 10) must not silently raise it back, or lowering the floor to 1 on a
// three-router network would still gate startup at 10. When the floor is unset,
// the historical behaviour holds and low_peer_threshold may raise the default.
func (r *Router) emergencyReseedThreshold() int {
	if r.isTestnet() {
		return noPeerFloor
	}
	if r.cfg == nil || r.cfg.Bootstrap == nil {
		return emergencyReseedFloor
	}
	if floor := r.cfg.Bootstrap.EmergencyReseedFloor; floor > 0 {
		return floor
	}
	threshold := emergencyReseedFloor
	if r.cfg.Bootstrap.LowPeerThreshold > threshold {
		threshold = r.cfg.Bootstrap.LowPeerThreshold
	}
	return threshold
}

// isTestnet reports whether the router is running in testnet mode, in which it
// must not express a bootstrap peer floor.
func (r *Router) isTestnet() bool {
	return r.cfg != nil && r.cfg.Testnet
}

// maintainNetDBPeerFloor prefers in-network recovery for low peer counts and
// uses reseed only as an emergency fallback when peer counts are critically low.
func (r *Router) maintainNetDBPeerFloor() {
	if r.netdb == nil {
		return
	}

	current := r.netdb.Size()
	reseedThreshold := r.emergencyReseedThreshold()

	// With no floor expressed there is nothing to maintain: an emergency reseed
	// would pull RouterInfos from the public network into a test network. Peer
	// discovery is left entirely to in-network exploration and floodfill.
	if reseedThreshold == noPeerFloor {
		log.WithFields(logger.Fields{
			"at":      "maintainNetDBPeerFloor",
			"current": current,
			"mode":    "in-network-exploration",
		}).Debug("No bootstrap peer floor (testnet mode); peer recovery stays in-network")
		return
	}

	// Stay in-network for peer recovery under normal low-count conditions.
	if current >= reseedThreshold {
		if current < inNetworkPeerTarget {
			log.WithFields(logger.Fields{
				"at":      "maintainNetDBPeerFloor",
				"current": current,
				"target":  inNetworkPeerTarget,
				"mode":    "in-network-exploration",
			}).Debug("NetDB below integration target; continuing in-network discovery")
		}
		return
	}

	if !r.canAttemptReseedNow() {
		return
	}

	log.WithFields(logger.Fields{
		"at":               "maintainNetDBPeerFloor",
		"current":          current,
		"reseed_threshold": reseedThreshold,
		"target":           inNetworkPeerTarget,
		"mode":             "emergency-reseed",
	}).Warn("NetDB critically low, triggering emergency reseed")

	ctx := context.Background()
	if r.cfg != nil && r.cfg.Bootstrap.ReseedTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.cfg.Bootstrap.ReseedTimeout)
		defer cancel()
	}

	if err := r.performReseedWithContext(ctx); err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at":               "maintainNetDBPeerFloor",
			"current":          current,
			"reseed_threshold": reseedThreshold,
			"mode":             "emergency-reseed",
		}).Warn("Emergency reseed attempt failed")
	}
}

// setReseedingFlag safely sets the isReseeding flag with proper mutex protection.
func (r *Router) setReseedingFlag(value bool) {
	r.reseedMutex.Lock()
	r.isReseeding = value
	r.reseedMutex.Unlock()
}

// logReseedStart logs the beginning of the reseed operation with relevant metrics.
func (r *Router) logReseedStart() {
	reseedThreshold := r.emergencyReseedThreshold()
	// With no floor expressed (testnet mode) the NetDB is never "critically
	// low", so the same event is informational rather than a warning.
	if reseedThreshold == noPeerFloor {
		log.WithFields(logger.Fields{
			"at":             "(Router) performReseed",
			"phase":          "bootstrap",
			"reason":         "no bootstrap peer floor configured, best-effort bootstrap",
			"current_size":   r.netdb.Size(),
			"bootstrap_type": r.cfg.Bootstrap.BootstrapType,
		}).Info("bootstrap peer floor disabled (testnet mode), reseeding best-effort")
		return
	}
	log.WithFields(logger.Fields{
		"at":             "(Router) performReseed",
		"phase":          "bootstrap",
		"reason":         "netdb critically low, initiating emergency bootstrap",
		"current_size":   r.netdb.Size(),
		"threshold":      reseedThreshold,
		"shortfall":      reseedThreshold - r.netdb.Size(),
		"bootstrap_type": r.cfg.Bootstrap.BootstrapType,
	}).Warn("netDb critically low, initiating emergency bootstrap")
}

// createBootstrapper creates the appropriate bootstrapper based on user configuration.
// Returns the bootstrapper instance and any configuration error encountered.
func (r *Router) createBootstrapper() (bootstrap.Bootstrap, error) {
	switch r.cfg.Bootstrap.BootstrapType {
	case "file":
		return r.createFileBootstrapper()
	case "reseed":
		return r.createReseedBootstrapper(), nil
	case "local":
		return r.createLocalBootstrapper(), nil
	case "auto", "":
		return r.createCompositeBootstrapper(), nil
	default:
		return r.createFallbackBootstrapper(), nil
	}
}

// createFileBootstrapper creates a file-based bootstrapper from a local reseed file.
// Returns an error if the reseed file path is not configured.
func (r *Router) createFileBootstrapper() (bootstrap.Bootstrap, error) {
	if r.cfg.Bootstrap.ReseedFilePath == "" {
		log.WithFields(logger.Fields{
			"at":             "(Router) createFileBootstrapper",
			"phase":          "bootstrap",
			"reason":         "bootstrap_type is file but path not configured",
			"bootstrap_type": "file",
		}).Error("bootstrap configuration error")
		return nil, oops.Errorf("bootstrap_type is 'file' but no reseed_file_path is configured")
	}
	log.WithFields(logger.Fields{
		"at":        "(Router) createFileBootstrapper",
		"phase":     "bootstrap",
		"reason":    "using file bootstrap as configured",
		"file_path": r.cfg.Bootstrap.ReseedFilePath,
		"strategy":  "file_only",
	}).Info("using file bootstrap only (as specified by bootstrap_type)")
	return bootstrap.NewFileBootstrap(r.cfg.Bootstrap.ReseedFilePath), nil
}

// createReseedBootstrapper creates a bootstrapper that fetches peers from reseed servers.
func (r *Router) createReseedBootstrapper() bootstrap.Bootstrap {
	log.WithFields(logger.Fields{"at": "createReseedBootstrapper"}).Info("Using reseed bootstrap only (as specified by bootstrap_type)")
	return bootstrap.NewReseedBootstrap(r.cfg.Bootstrap)
}

// createLocalBootstrapper creates a bootstrapper that reads from local netDb directories.
func (r *Router) createLocalBootstrapper() bootstrap.Bootstrap {
	log.WithFields(logger.Fields{"at": "createLocalBootstrapper"}).Info("Using local netDb bootstrap only (as specified by bootstrap_type)")
	return bootstrap.NewLocalNetDBBootstrap(r.cfg.Bootstrap)
}

// createCompositeBootstrapper creates a bootstrapper that tries all methods sequentially.
func (r *Router) createCompositeBootstrapper() bootstrap.Bootstrap {
	log.WithFields(logger.Fields{
		"at":             "(Router) createCompositeBootstrapper",
		"phase":          "bootstrap",
		"reason":         "using composite bootstrap strategy",
		"bootstrap_type": r.cfg.Bootstrap.BootstrapType,
		"strategy":       "file -> reseed -> local_netdb",
		"reseed_servers": len(r.cfg.Bootstrap.ReseedServers),
	}).Info("using composite bootstrap (tries all methods)")
	return bootstrap.NewCompositeBootstrap(r.compositeConfig())
}

// compositeConfig returns the bootstrap configuration with the peer floor this
// router really uses, so the peer cache is measured against the same number as
// the NetDB.
func (r *Router) compositeConfig() *config.BootstrapConfig {
	cfg := *r.cfg.Bootstrap
	cfg.EmergencyReseedFloor = r.emergencyReseedThreshold()
	return &cfg
}

// createFallbackBootstrapper creates a composite bootstrapper as fallback for unknown types.
func (r *Router) createFallbackBootstrapper() bootstrap.Bootstrap {
	log.WithFields(logger.Fields{
		"at":             "(Router) createFallbackBootstrapper",
		"phase":          "bootstrap",
		"reason":         "unknown bootstrap_type, using fallback",
		"bootstrap_type": r.cfg.Bootstrap.BootstrapType,
		"fallback":       "composite",
		"valid_types":    "file, reseed, local, auto",
	}).Warn("unknown bootstrap_type, falling back to composite bootstrap")
	return bootstrap.NewCompositeBootstrap(r.compositeConfig())
}

// executeReseedWithContext performs the actual reseed operation using the provided bootstrapper.
// It logs success or failure and returns any error encountered.
func (r *Router) executeReseedWithContext(ctx context.Context, bootstrapper bootstrap.Bootstrap) error {
	targetFloor := r.emergencyReseedThreshold()
	// The NetDB skips a fetch once its size exceeds the requested minimum. With
	// no floor expressed, passing 0 would make every reseed after the first a
	// silent no-op — including an operator-requested one from I2PControl — so
	// nothing is allowed to short-circuit the fetch.
	fetchMinimum := targetFloor
	if targetFloor == noPeerFloor {
		fetchMinimum = math.MaxInt
	}
	if err := r.netdb.ReseedWithContext(ctx, bootstrapper, fetchMinimum); err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at":           "(Router) executeReseed",
			"phase":        "bootstrap",
			"reason":       "bootstrap failed but continuing",
			"current_size": r.netdb.Size(),
			"target":       targetFloor,
			"impact":       "router will operate with limited peer connectivity",
		}).Warn("bootstrap failed, continuing with limited NetDB")
		return err
	}
	fields := logger.Fields{
		"at":         "(Router) executeReseed",
		"phase":      "bootstrap",
		"reason":     "bootstrap completed successfully",
		"netdb_size": r.netdb.Size(),
	}
	// Without a floor there is no shortfall to have closed, so the floor-relative
	// fields would only report meaningless numbers.
	if targetFloor != noPeerFloor {
		fields["threshold"] = targetFloor
		fields["peers_gained"] = r.netdb.Size() - (targetFloor - 1)
	}
	log.WithFields(fields).Info("bootstrap completed successfully")
	return nil
}
