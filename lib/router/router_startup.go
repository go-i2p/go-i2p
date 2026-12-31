package router

import (
	"context"
	"time"

	"github.com/samber/oops"

	"github.com/go-i2p/logger"
)

// logSubsystemStop logs a subsystem shutdown event with standard fields.
// This reduces duplication across the various stopXxx methods.

// Start starts the router's main loop and returns an error if startup-critical
// subsystems (NetDB, I2CP, I2PControl) fail to initialize.
// The router must be created via CreateRouter (not bare FromConfig) so that
// the keystore and transport are properly initialized before Start is called.
// It acquires runMux for the duration of pre-launch setup, then releases it
// before blocking on the mainloop's startup-error channel.
// See also [Router], [CreateRouter].
func (r *Router) Start() error {
	return r.StartWithContext(context.Background())
}

// StartWithContext is Start, but gives up when ctx is cancelled before the
// router is up. It then stops what was already started and returns
// ErrStartInterrupted. Once it has returned nil, ctx has no effect.
func (r *Router) StartWithContext(ctx context.Context) error {
	if ctx.Err() != nil {
		return ErrStartInterrupted
	}
	r.runMux.Lock()

	if err := r.validateSubsystems(); err != nil {
		r.runMux.Unlock()
		return err
	}

	if r.running {
		r.runMux.Unlock()
		log.WithFields(logger.Fields{
			"at":     "(Router) Start",
			"phase":  "startup",
			"reason": "router is already running",
			"state":  "running",
		}).Warn("attempted to start already running router")
		return nil
	}

	r.markRunning()
	r.armStoppedChannel()
	log.WithField("at", "Start").Debug("step 2/6: initializing lifecycle context")
	r.initializeLifecycleContext()
	log.WithField("at", "Start").Debug("step 3/6: initializing bandwidth tracker")
	r.initializeBandwidthTracker()
	log.WithField("at", "Start").Debug("step 4/6: initializing router info provider")
	r.initializeRouterInfoProvider()
	log.WithField("at", "Start").Debug("step 5/6: launching mainloop")
	r.launchMainloop()

	// Release runMux BEFORE blocking on startupErr to prevent deadlocking
	// Stop() which also needs runMux. The running flag is already set, so
	// Stop() can proceed if called while we wait.
	r.runMux.Unlock()

	return r.awaitStartupResult(ctx)
}

// validateSubsystems checks that CreateRouter has fully initialized the router.
// Must be called while runMux is held.
func (r *Router) validateSubsystems() error {
	if r.keystore == nil {
		return oops.Errorf("router not fully initialized: keystore is nil (use CreateRouter, not FromConfig directly)")
	}
	if r.transports.Load() == nil {
		return oops.Errorf("router not fully initialized: transport muxer is nil (use CreateRouter, not FromConfig directly)")
	}
	return nil
}

// markRunning sets the running flag and logs the startup initiation.
// Must be called while runMux is held.
func (r *Router) markRunning() {
	log.WithFields(logger.Fields{
		"at":           "(Router) Start",
		"phase":        "startup",
		"step":         1,
		"reason":       "initiating router startup sequence",
		"i2cp_enabled": r.cfg.I2CP != nil && r.cfg.I2CP.Enabled,
	}).Info("starting router")
	r.running = true
}

// initializeLifecycleContext creates the router-level context for coordinated shutdown.
func (r *Router) initializeLifecycleContext() {
	r.ctx, r.cancel = context.WithCancel(context.Background())
	log.WithFields(logger.Fields{
		"at":     "(Router) Start",
		"phase":  "startup",
		"step":   2,
		"reason": "lifecycle context initialized",
	}).Debug("router context initialized")
}

// initializeBandwidthTracker creates and starts the bandwidth sampling tracker.
func (r *Router) initializeBandwidthTracker() {
	r.bandwidthTracker = NewBandwidthTracker()
	r.bandwidthTracker.Start(r.getTotalBandwidth)
	log.WithFields(logger.Fields{
		"at":     "(Router) Start",
		"phase":  "startup",
		"step":   3,
		"reason": "bandwidth tracker initialized",
	}).Debug("bandwidth tracker started")
}

// initializeCongestionMonitoring starts congestion monitoring per PROP_162.
func (r *Router) initializeCongestionMonitoring() {
	r.startCongestionMonitor()
	log.WithFields(logger.Fields{
		"at":     "(Router) Start",
		"phase":  "startup",
		"step":   4,
		"reason": "congestion monitor initialized",
	}).Debug("congestion monitor started")
}

// initializeRouterInfoProvider wires the routerInfoProvider so the NetDB publisher
// can access the local RouterInfo, optionally attaching the congestion monitor.
func (r *Router) initializeRouterInfoProvider() {
	r.routerInfoProv = newRouterInfoProvider(r)
	if r.congestionMonitor != nil {
		r.routerInfoProv.SetCongestionMonitor(r.congestionMonitor)
	}
	log.WithFields(logger.Fields{
		"at":     "(Router) Start",
		"phase":  "startup",
		"step":   5,
		"reason": "routerInfoProvider wired",
	}).Debug("router info provider initialized")
}

// launchMainloop starts the main event loop in a tracked goroutine.
func (r *Router) launchMainloop() {
	r.startupErr = make(chan error, 1)
	startupDone := make(chan struct{})
	r.startupDone = startupDone
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.mainloop(startupDone)
	}()
}

// startAbortJoinTimeout bounds the wait for goroutines after a start that did
// not succeed. Readers of open transport sessions only end with Close.
const startAbortJoinTimeout = time.Second

// awaitStartupResult blocks until the mainloop reports startup success or
// failure, or until ctx or the router context is cancelled (e.g. by Stop()).
// Unless the start succeeded, all subsystems are down when it returns.
func (r *Router) awaitStartupResult(ctx context.Context) error {
	var err error
	select {
	case err = <-r.startupErr:
	case <-ctx.Done():
		err = ErrStartInterrupted
	case <-r.ctx.Done():
		err = ErrStartInterrupted
	}
	if err == nil {
		r.logStarted()
		return nil
	}

	fields := logger.Fields{"at": "(Router) Start", "phase": "startup"}
	if ctx.Err() != nil || r.ctx.Err() != nil {
		err = ErrStartInterrupted
		log.WithFields(fields).Warn("router startup interrupted by shutdown")
	} else {
		log.WithError(err).WithFields(fields).Error("router startup failed")
	}
	r.abortStart()
	return err
}

// abortStart stops what a failed or interrupted start has started. If another
// Stop is already doing that, it waits for it.
func (r *Router) abortStart() {
	stopped := r.Stopped()
	ctx, cancel := context.WithTimeout(context.Background(), startAbortJoinTimeout)
	defer cancel()
	if err := r.StopWithContext(ctx); err != nil {
		log.WithError(err).WithField("at", "(Router) Start").Debug("goroutines still running after the aborted start")
	}
	<-stopped
}

// logStarted logs the successful start and the modes that limit the router.
func (r *Router) logStarted() {
	log.WithFields(logger.Fields{
		"at":     "(Router) Start",
		"phase":  "running",
		"reason": "all startup-critical subsystems initialized",
	}).Info("router started successfully")
	if r.cfg != nil && r.cfg.Testnet {
		log.WithFields(logger.Fields{
			"at":     "(Router) Start",
			"phase":  "running",
			"reason": "testnet mode active",
			"floor":  noPeerFloor,
		}).Info("router is in testnet mode: no bootstrap peer floor, startup is not gated on NetDB size")
	}
	if r.cfg != nil && r.cfg.Hidden {
		log.WithFields(logger.Fields{
			"at":     "(Router) Start",
			"phase":  "running",
			"reason": "hidden mode active",
			"caps":   "NUH (no transit, no inbound from network)",
		}).Info("router is in hidden mode: refusing transit, publishing no transport addresses")
	}
}
