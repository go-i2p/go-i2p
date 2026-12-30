package tunnel

import (
	"fmt"
	"sync"
	"time"

	"github.com/go-i2p/logger"
)

// StartMaintenance begins the pool maintenance goroutine.
// This monitors tunnel health and builds new tunnels as needed.
func (p *Pool) StartMaintenance() error {
	if p.tunnelBuilder == nil {
		log.WithFields(logger.Fields{
			"at":     "(Pool) StartMaintenance",
			"phase":  "tunnel_build",
			"reason": "tunnel builder not configured",
		}).Error("tunnel builder not set")
		return fmt.Errorf("tunnel builder not set")
	}

	p.maintWg.Add(1)
	go p.maintenanceLoop()
	log.WithFields(logger.Fields{
		"at":          "(Pool) StartMaintenance",
		"phase":       "tunnel_build",
		"step":        1,
		"reason":      "pool maintenance goroutine started",
		"min_tunnels": p.config.MinTunnels,
		"max_tunnels": p.config.MaxTunnels,
		"hop_count":   p.config.HopCount,
		"is_inbound":  p.config.IsInbound,
	}).Info("started tunnel pool maintenance")
	return nil
}

// maintenanceLoop is the background goroutine that maintains the tunnel pool
func (p *Pool) maintenanceLoop() {
	defer p.maintWg.Done()

	if !p.waitForStartupGate() {
		return // context cancelled before startup
	}

	p.runMaintenanceTicker()
}

// waitForStartupGate waits for the startup gate signal or context cancellation.
// Returns true if gate passed, false if context cancelled.
func (p *Pool) waitForStartupGate() bool {
	p.mutex.RLock()
	gate := p.startupGate
	p.mutex.RUnlock()

	if gate == nil {
		return true // no gate, proceed immediately
	}

	select {
	case <-gate:
		return true // gate signalled, proceed
	case <-p.ctx.Done():
		return false // context cancelled
	}
}

// runMaintenanceTicker runs the maintenance loop with periodic checks.
func (p *Pool) runMaintenanceTicker() {
	interval := p.config.MaintenanceInterval
	if interval <= 0 {
		interval = poolMaintenanceInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// Perform initial check immediately
	p.maintainPool()

	var retry <-chan time.Time
	for {
		select {
		case <-p.ctx.Done():
			p.logMaintenanceShutdown()
			return
		case <-ticker.C:
			p.maintainPool()
		case <-p.rebuild:
			retry = p.rebuildMissingTunnels()
		case <-retry:
			retry = p.rebuildMissingTunnels()
		}
	}
}

// requestRebuild wakes the maintenance loop.
func (p *Pool) requestRebuild() {
	select {
	case p.rebuild <- struct{}{}:
	default:
	}
}

// rebuildMissingTunnels starts builds for the tunnels that are missing and not
// already being built. It returns when to look again, or nil if there is no need.
func (p *Pool) rebuildMissingTunnels() <-chan time.Time {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if p.activeBatches.Load() > 0 {
		return nil // The batch asks for a rebuild when it is done.
	}

	active, nearExpiry := p.countTunnelsLocked()
	needed := p.calculateNeededTunnels(active, nearExpiry)
	if needed <= 0 {
		return nil
	}
	missing, building, wait := needed, 0, buildReplyWait
	for _, t := range p.tunnels {
		if t.GetState() != TunnelBuilding {
			continue
		}
		building++
		if age := time.Since(t.CreatedAt); age < buildReplyWait {
			needed--
			wait = min(wait, buildReplyWait-age)
		}
	}
	if active == 0 && building <= p.config.MinTunnels {
		if rest := firstBuildReplyWait - time.Since(p.lastBuildTime); rest > 0 {
			wait = min(wait, rest)
		} else {
			needed = missing
		}
	}
	if needed <= 0 {
		return time.After(wait)
	}
	if wait := p.buildBackoffLocked() - time.Since(p.lastBuildTime); wait > 0 {
		return time.After(wait)
	}
	p.lastBuildTime = time.Now()
	p.launchAsyncBuild(needed)
	return nil
}

// logMaintenanceShutdown logs when the maintenance loop stops.
func (p *Pool) logMaintenanceShutdown() {
	log.WithFields(logger.Fields{
		"at":     "(Pool) maintenanceLoop",
		"phase":  "tunnel_build",
		"reason": "received shutdown signal",
	}).Debug("pool maintenance loop stopped")
}

// maintainPool checks pool health and builds tunnels if needed
func (p *Pool) maintainPool() {
	var needed int
	var expiredCount int

	// Hold mutex only for inspection and calculation
	p.mutex.Lock()
	p.cleanupExpiredTunnelsLocked()
	expiredCount = p.inFlightExpiredCount
	activeCount, nearExpiry := p.countTunnelsLocked()
	p.updateFallbackLocked(activeCount - nearExpiry)
	needed = p.calculateNeededTunnels(activeCount, nearExpiry)
	p.mutex.Unlock()

	// Auto-fallback: switch exploratory inbound pool to 0-hop after repeated
	// build timeouts when no public address is available. Client pools are
	// excluded — their hop count is set by the application.
	if p.config.IsInbound && !p.config.IsClientPool && expiredCount >= autoFallbackThreshold {
		p.checkAutoFallback()
	}

	if needed > 0 {
		p.rebuildTunnels(needed)
	}
}

// rebuildTunnels handles failed-peer cleanup, backoff, and async tunnel building.
func (p *Pool) rebuildTunnels(needed int) {
	p.CleanupFailedPeers()

	log.WithFields(logger.Fields{
		"at":          "Pool.maintainPool",
		"phase":       "tunnel_build",
		"needed":      needed,
		"min_tunnels": p.config.MinTunnels,
		"max_tunnels": p.config.MaxTunnels,
		"is_inbound":  p.config.IsInbound,
	}).Warn("tunnel pool below minimum, building replacement tunnels")

	// Re-acquire mutex for backoff bookkeeping
	p.mutex.Lock()
	activeCount, nearExpiry := p.countTunnelsLocked()
	needed = p.calculateNeededTunnels(activeCount, nearExpiry)
	if needed > 0 && p.checkAndUpdateBackoff() {
		p.launchAsyncBuild(needed)
	}
	p.mutex.Unlock()

	log.WithFields(logger.Fields{
		"at":         "Pool.maintainPool",
		"phase":      "tunnel_build",
		"operation":  "build_complete",
		"requested":  needed,
		"is_inbound": p.config.IsInbound,
	}).Debug("tunnel build attempt completed")
}

// cleanupExpiredTunnelsLocked removes expired tunnels (must hold mutex).
// It also tracks in-flight build timeouts to support the auto-fallback
// heuristic: three consecutive timeouts on an inbound pool with no public
// address will cause the pool to switch to zero-hop inbound tunnels.
func (p *Pool) cleanupExpiredTunnelsLocked() {
	now := time.Now()
	var expired []TunnelID
	var hasActiveTunnel bool
	var buildTimeouts int

	for id, tunnel := range p.tunnels {
		age := now.Sub(tunnel.CreatedAt)

		if shouldExpireTunnel := p.checkTunnelExpiration(tunnel, age, id); shouldExpireTunnel {
			expired = append(expired, id)
			if p.isBuildTimeout(tunnel, age) {
				buildTimeouts++
			}
		} else if tunnel.GetState() == TunnelReady {
			hasActiveTunnel = true
		}
	}

	p.removeTunnels(expired)
	p.updateFallbackCounter(hasActiveTunnel, buildTimeouts)
	p.logCleanup(expired)
}

// checkTunnelExpiration determines if a tunnel should be expired and logs the reason.
func (p *Pool) checkTunnelExpiration(tunnel *TunnelState, age time.Duration, id TunnelID) bool {
	// Remove tunnels that exceeded lifetime
	if tunnel.GetState() == TunnelReady && age > p.config.TunnelLifetime {
		log.WithFields(logger.Fields{
			"at":           "(Pool) cleanupExpiredTunnelsLocked",
			"phase":        "tunnel_build",
			"reason":       "tunnel exceeded lifetime",
			"tunnel_id":    id,
			"age":          age,
			"max_lifetime": p.config.TunnelLifetime,
		}).Debug("tunnel expired")
		return true
	}

	// Remove failed tunnels
	if tunnel.GetState() == TunnelFailed {
		return true
	}

	// Remove in-flight builds that exceeded the 90-second VTBRM deadline
	if tunnel.GetState() == TunnelBuilding && age > tunnelBuildTimeout {
		return true
	}

	return false
}

// isBuildTimeout checks if this is an inbound build timeout for the auto-fallback heuristic.
func (p *Pool) isBuildTimeout(tunnel *TunnelState, age time.Duration) bool {
	if !p.config.IsInbound {
		return false
	}
	if tunnel.GetState() == TunnelFailed && age >= tunnelBuildTimeout {
		return true
	}
	if tunnel.GetState() == TunnelBuilding && age > tunnelBuildTimeout {
		return true
	}
	return false
}

// removeTunnels deletes the specified tunnel IDs from the pool.
func (p *Pool) removeTunnels(expired []TunnelID) {
	if len(expired) == 0 {
		return
	}
	for _, id := range expired {
		delete(p.tunnels, id)
	}
	p.cachedDirty.Store(true)
}

// updateFallbackCounter updates the in-flight expired counter for the auto-fallback heuristic.
func (p *Pool) updateFallbackCounter(hasActiveTunnel bool, buildTimeouts int) {
	if hasActiveTunnel {
		p.inFlightExpiredCount = 0
	} else if buildTimeouts > 0 {
		p.inFlightExpiredCount += buildTimeouts
	}
}

// logCleanup logs the cleanup operation if any tunnels were removed.
func (p *Pool) logCleanup(expired []TunnelID) {
	if len(expired) > 0 {
		log.WithFields(logger.Fields{
			"at":        "(Pool) cleanupExpiredAndFailedTunnels",
			"phase":     "tunnel_build",
			"reason":    "removed expired and failed tunnels",
			"count":     len(expired),
			"pool_size": len(p.tunnels),
		}).Debug("cleaned up expired/failed tunnels")
	}
}

// countTunnelsLocked counts active tunnels and those near expiry (must hold mutex)
func (p *Pool) countTunnelsLocked() (active, nearExpiry int) {
	now := time.Now()
	expiryThreshold := p.config.TunnelLifetime - p.config.RebuildThreshold

	for _, tunnel := range p.tunnels {
		if tunnel.GetState() == TunnelReady {
			active++
			age := now.Sub(tunnel.CreatedAt)
			if age > expiryThreshold {
				nearExpiry++
			}
		}
	}
	return active, nearExpiry
}

// calculateNeededTunnels determines how many tunnels to build
func (p *Pool) calculateNeededTunnels(activeCount, nearExpiry int) int {
	// Account for tunnels that will soon expire
	usableCount := activeCount - nearExpiry

	// Build to reach minimum, but don't exceed maximum
	needed := p.config.MinTunnels - usableCount
	if needed < 0 {
		needed = 0
	}

	// Don't build more than would exceed maximum including currently building
	// Note: activeCount includes only ready tunnels, not building ones
	totalAfterBuild := activeCount + needed
	if totalAfterBuild > p.config.MaxTunnels {
		needed = p.config.MaxTunnels - activeCount
		if needed < 0 {
			needed = 0
		}
	}

	return needed
}

// buildBackoffLocked returns the delay between builds, based on consecutive
// failures (must hold mutex).
func (p *Pool) buildBackoffLocked() time.Duration {
	return min(p.config.BuildRetryDelay*time.Duration(1<<uint(p.buildFailures)), maxBuildBackoff)
}

// checkAndUpdateBackoff checks if a build should proceed based on exponential backoff,
// and updates the lastBuildTime if so. Must be called with p.mutex held (write lock).
// Returns true if building should proceed, false if still in backoff.
func (p *Pool) checkAndUpdateBackoff() bool {
	now := time.Now()

	backoffDelay := p.buildBackoffLocked()

	// Check if we need to wait due to backoff
	if !p.lastBuildTime.IsZero() && now.Sub(p.lastBuildTime) < backoffDelay {
		remaining := backoffDelay - now.Sub(p.lastBuildTime)
		log.WithFields(logger.Fields{
			"at":              "(Pool) checkAndUpdateBackoff",
			"phase":           "tunnel_build",
			"reason":          "skipping build due to backoff delay",
			"backoff_delay":   backoffDelay,
			"backoff_delay_s": backoffDelay.Seconds(),
			"failures":        p.buildFailures,
			"time_remaining":  remaining,
			"next_attempt_in": remaining.Round(time.Second),
		}).Warn("delaying tunnel build due to previous failures (exponential backoff)")
		return false
	}

	p.lastBuildTime = now
	return true
}

// launchAsyncBuild starts a goroutine to build tunnels.
func (p *Pool) launchAsyncBuild(count int) {
	p.activeBatches.Add(1)
	p.maintWg.Add(1)
	go func() {
		defer p.maintWg.Done()
		p.attemptBuildTunnelsAsync(count)
	}()
}

// attemptBuildTunnelsAsync builds tunnels asynchronously and updates failure count
func (p *Pool) attemptBuildTunnelsAsync(count int) {
	// Check if context is cancelled before starting
	select {
	case <-p.ctx.Done():
		return
	default:
	}

	wait := p.startBuilds(count)
	defer p.requestRebuild()

	// A build that is still dialing its first hop doesn't hold up the pool.
	var once sync.Once
	started := func() { once.Do(func() { p.activeBatches.Add(-1) }) }
	slow := time.AfterFunc(slowBuildDelay, func() {
		started()
		p.requestRebuild()
	})
	success := wait()
	slow.Stop()

	// Update failure count with lock
	p.mutex.Lock()
	defer p.mutex.Unlock()
	started()

	if success {
		p.buildFailures = 0 // Reset on success
	} else {
		p.buildFailures++
		if p.buildFailures > p.config.MaxBuildRetries {
			log.WithFields(logger.Fields{
				"at":          "(Pool) attemptBuildTunnelsAsync",
				"phase":       "tunnel_build",
				"reason":      "consecutive build failures exceeded threshold",
				"failures":    p.buildFailures,
				"max_retries": p.config.MaxBuildRetries,
			}).Warn("max build retries exceeded")
			p.buildFailures = p.config.MaxBuildRetries // Cap failures
		}
	}
}
