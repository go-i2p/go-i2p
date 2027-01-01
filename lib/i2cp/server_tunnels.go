package i2cp

import (
	"cmp"
	"encoding/binary"
	"net"
	"slices"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// backupQuantityOrDefault returns the backup quantity, defaulting to
// defaultBackupTunnelQuantity if not explicitly set.
func backupQuantityOrDefault(backup int) int {
	if backup > 0 {
		return backup
	}
	return defaultBackupTunnelQuantity
}

// applyLengthVariance adjusts hop count by the configured length variance.
// Positive variance adds hops; negative variance subtracts (minimum 0 hops).
func applyLengthVariance(baseLength, variance int) int {
	adjusted := baseLength + variance
	if adjusted < 0 {
		return 0
	}
	return adjusted
}

// initializeSessionTunnelPools creates and configures tunnel pools for a session.
// This requires both tunnelBuilder and peerSelector to be set via SetTunnelBuilder
// and SetPeerSelector. If either is missing, pools are not initialized and an error
// is returned (but session creation can still proceed).
func (s *Server) initializeSessionTunnelPools(session *Session, config *SessionConfig) error {
	builder, selector, err := s.getTunnelInfrastructure()
	if err != nil {
		return err
	}

	return s.initializeSessionTunnelPoolsWithInfrastructure(session, config, builder, selector)
}

func (s *Server) initializeSessionTunnelPoolsWithInfrastructure(session *Session, config *SessionConfig, builder tunnel.BuilderInterface, selector tunnel.PeerSelector) error {
	inboundPool, err := s.createInboundPool(session, config, builder, selector)
	if err != nil {
		return err
	}

	if err := s.createOutboundPool(session, config, builder, selector, inboundPool); err != nil {
		return err
	}

	s.logPoolsInitialized(session, config)
	return nil
}

// getTunnelInfrastructure retrieves the tunnel builder and peer selector.
func (s *Server) getTunnelInfrastructure() (tunnel.BuilderInterface, tunnel.PeerSelector, error) {
	s.mu.RLock()
	builder := s.tunnelBuilder
	selector := s.peerSelector
	s.mu.RUnlock()

	if builder == nil || selector == nil {
		return nil, nil, oops.Errorf("tunnel infrastructure not configured (builder=%v, selector=%v)",
			builder != nil, selector != nil)
	}
	return builder, selector, nil
}

// createInboundPool creates and starts the inbound tunnel pool.
func (s *Server) createInboundPool(session *Session, config *SessionConfig, builder tunnel.BuilderInterface, selector tunnel.PeerSelector) (*tunnel.Pool, error) {
	return s.createInboundPoolWithConfig(session, config, builder, selector)
}

// createOutboundPool creates and starts the outbound tunnel pool.
func (s *Server) createOutboundPool(session *Session, config *SessionConfig, builder tunnel.BuilderInterface, selector tunnel.PeerSelector, inboundPool *tunnel.Pool) error {
	_, err := s.createOutboundPoolWithConfig(session, config, builder, selector, inboundPool)
	return err
}

// createInboundPoolWithConfig creates, configures, and starts an inbound pool.
func (s *Server) createInboundPoolWithConfig(session *Session, config *SessionConfig, builder tunnel.BuilderInterface, selector tunnel.PeerSelector) (*tunnel.Pool, error) {
	backup := backupQuantityOrDefault(config.InboundBackupQuantity)
	pool := s.newSessionPool(
		session,
		selector,
		builder,
		buildPoolConfig(
			config.InboundTunnelCount,
			backup,
			config.InboundTunnelLength,
			config.InboundLengthVariance,
			true,
		),
	)
	session.SetInboundPool(pool)

	if err := pool.StartMaintenance(); err != nil {
		return pool, oops.Errorf("failed to start inbound tunnel pool maintenance: %w", err)
	}

	return pool, nil
}

// createOutboundPoolWithConfig creates, configures, and starts an outbound pool.
func (s *Server) createOutboundPoolWithConfig(session *Session, config *SessionConfig, builder tunnel.BuilderInterface, selector tunnel.PeerSelector, inboundPool *tunnel.Pool) (*tunnel.Pool, error) {
	backup := backupQuantityOrDefault(config.OutboundBackupQuantity)
	pool := s.newSessionPool(
		session,
		selector,
		builder,
		buildPoolConfig(
			config.OutboundTunnelCount,
			backup,
			config.OutboundTunnelLength,
			config.OutboundLengthVariance,
			false,
		),
	)
	// No reply tunnel provider: a session's inbound endpoint discards build replies.
	session.SetOutboundPool(pool)

	if err := pool.StartMaintenance(); err != nil {
		if inboundPool != nil {
			inboundPool.Stop()
		}
		return pool, oops.Errorf("failed to start outbound tunnel pool maintenance: %w", err)
	}

	return pool, nil
}

// newSessionPool applies common session-pool setup independent of direction.
func (s *Server) newSessionPool(session *Session, selector tunnel.PeerSelector, builder tunnel.BuilderInterface, config tunnel.PoolConfig) *tunnel.Pool {
	pool := tunnel.NewTunnelPoolWithConfig(selector, config)
	pool.SetTunnelBuilder(builder)
	// Set the client session ID so that tunnel endpoint registration can identify the owning session.
	pool.SetClientSessionID(session.ID())
	s.applySessionPoolRoutingConfig(pool)
	return pool
}

// buildPoolConfig constructs a tunnel pool configuration with standard timeouts.
// All pools created here belong to I2CP client sessions and are marked IsClientPool=true
// so that successful builds are counted separately from the router's exploratory tunnels.
func buildPoolConfig(tunnelCount, backupQty, tunnelLength, lengthVariance int, isInbound bool) tunnel.PoolConfig {
	return tunnel.PoolConfig{
		MinTunnels:       tunnelCount,
		MaxTunnels:       tunnelCount + backupQty,
		TunnelLifetime:   poolTunnelLifetime,
		RebuildThreshold: poolRebuildThreshold,
		BuildRetryDelay:  poolBuildRetryDelay,
		MaxBuildRetries:  poolMaxBuildRetries,
		HopCount:         applyLengthVariance(tunnelLength, lengthVariance),
		IsInbound:        isInbound,
		IsClientPool:     true,
	}
}

// applySessionPoolRoutingConfig applies server-level routing identity settings
// to a newly-created session tunnel pool.
func (s *Server) applySessionPoolRoutingConfig(pool *tunnel.Pool) {
	s.mu.RLock()
	hash := s.routerHash
	hasHash := s.hasRouterHash
	s.mu.RUnlock()

	if hasHash {
		pool.SetRouterHash(hash)
		return
	}

	var zeroHash common.Hash
	pool.SetRouterHash(zeroHash)
	log.WithFields(logger.Fields{
		"at":     "i2cp.Server.applySessionPoolRoutingConfig",
		"reason": "router hash not yet configured for session pool",
	}).Warn("session pool router hash not configured")
}

// logPoolsInitialized logs tunnel pool initialization details.
func (s *Server) logPoolsInitialized(session *Session, config *SessionConfig) {
	inboundBackup := backupQuantityOrDefault(config.InboundBackupQuantity)
	outboundBackup := backupQuantityOrDefault(config.OutboundBackupQuantity)
	log.WithFields(logger.Fields{
		"at":                       "i2cp.Server.initializeSessionTunnelPools",
		"sessionID":                session.ID(),
		"inbound_hop_count":        applyLengthVariance(config.InboundTunnelLength, config.InboundLengthVariance),
		"outbound_hop_count":       applyLengthVariance(config.OutboundTunnelLength, config.OutboundLengthVariance),
		"inbound_tunnel_count":     config.InboundTunnelCount,
		"outbound_tunnel_count":    config.OutboundTunnelCount,
		"inbound_backup_quantity":  inboundBackup,
		"outbound_backup_quantity": outboundBackup,
		"inbound_length_variance":  config.InboundLengthVariance,
		"outbound_length_variance": config.OutboundLengthVariance,
	}).Info("tunnel_pools_initialized")
}

// rebuildSessionTunnelPools stops existing tunnel pools and creates new ones
// using the session's current (reconfigured) settings.
// This is called after Reconfigure to apply tunnel parameter changes.
func (s *Server) rebuildSessionTunnelPools(session *Session) error {
	// Stop existing pools gracefully
	session.StopTunnelPools()

	// Rebuild with current config
	config := session.Config()
	return s.initializeSessionTunnelPools(session, config)
}

// monitorTunnelsAndRequestLeaseSet monitors a session's tunnel pools and sends
// RequestVariableLeaseSet (type 37) when tunnels are ready. This is required by
// I2CP protocol - the router must tell the client when to publish its LeaseSet.
//
// Per I2CP spec: After session creation, router waits for inbound+outbound tunnels,
// then sends type 37 with lease data. Client responds with CreateLeaseSet (type 5).
//
// Tunnel pools are initialized with TunnelBuilder and PeerSelector during session
// creation (initializeSessionTunnelPools), and their maintenance loops are started
// automatically. This monitor waits for the pools to report tunnel readiness.
func (s *Server) monitorTunnelsAndRequestLeaseSet(session *Session, conn net.Conn) {
	sessionID := session.ID()
	logMonitoringStart(sessionID)

	// Messages wait for the first LeaseSet.
	ticker := time.NewTicker(tunnelWaitInterval)
	defer ticker.Stop()

	timeout := time.After(2 * time.Minute)
	s.waitForTunnelReadiness(session, conn, sessionID, ticker, timeout)
	ticker.Reset(1 * time.Second)
	s.renewLeaseSetOnTunnelChange(session, conn, sessionID, ticker)
}

// leaseSetRenewalDelay is the minimum time between LeaseSet requests, so that
// tunnels built together end up in one LeaseSet.
const leaseSetRenewalDelay = 3 * time.Second

// renewLeaseSetOnTunnelChange asks the client for a new LeaseSet whenever its
// inbound tunnels change, until the session or server stops. Tunnels last 10
// minutes, and a destination is only reachable through the ones it publishes.
func (s *Server) renewLeaseSetOnTunnelChange(session *Session, conn net.Conn, sessionID uint16, ticker *time.Ticker) {
	requestedAt := time.Now()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-session.stopCh:
			return
		case <-ticker.C:
		}

		tunnels, ready := checkTunnelReadiness(session)
		if !ready || time.Since(requestedAt) < leaseSetRenewalDelay || !session.leasesChanged(tunnels.inboundTunnels) {
			continue
		}
		s.handleTunnelsReady(session, conn, sessionID, tunnels)
		requestedAt = time.Now()
	}
}

// leasesChanged reports whether the usable inbound tunnels differ from those in
// the last LeaseSet request.
func (s *Session) leasesChanged(inbound []*tunnel.TunnelState) bool {
	current, err := filterValidTunnels(inbound)
	if err != nil {
		return false
	}
	if len(current) != len(s.requestedLeases) {
		return true
	}
	for _, tun := range current {
		if _, ok := s.requestedLeases[tun.ID]; !ok {
			return true
		}
	}
	return false
}

// waitForTunnelReadiness polls tunnel pools until tunnels are ready, context is cancelled, or timeout occurs.
func (s *Server) waitForTunnelReadiness(session *Session, conn net.Conn, sessionID uint16, ticker *time.Ticker, timeout <-chan time.Time) {
	for {
		if s.checkMonitoringEvent(session, conn, sessionID, ticker, timeout) {
			return
		}
	}
}

// checkMonitoringEvent processes a single monitoring event and returns true if monitoring should stop.
func (s *Server) checkMonitoringEvent(session *Session, conn net.Conn, sessionID uint16, ticker *time.Ticker, timeout <-chan time.Time) bool {
	select {
	case <-s.ctx.Done():
		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.monitorTunnelsAndRequestLeaseSet",
			"sessionID": sessionID,
		}).Debug("context_cancelled_stopping_tunnel_monitoring")
		return true

	case <-session.stopCh:
		return true

	case <-timeout:
		s.recordTunnelWaitTimeout(session, sessionID)
		return true

	case <-ticker.C:
		if tunnels, ready := checkTunnelReadiness(session); ready {
			s.handleTunnelsReady(session, conn, sessionID, tunnels)
			return true
		}
		return false
	}
}

// logMonitoringStart logs the start of tunnel monitoring.
func logMonitoringStart(sessionID uint16) {
	log.WithFields(logger.Fields{
		"at":        "i2cp.Server.monitorTunnelsAndRequestLeaseSet",
		"sessionID": sessionID,
	}).Debug("starting_tunnel_monitoring")
}

// recordTunnelWaitTimeout increments the session tunnel-wait counter and logs
// the timeout with the reason it happened, rather than the bare
// "timeout_waiting_for_tunnels" that left issue #55 diagnosable only from a
// 290 MB debug log.
//
// The reason is which direction was short (inbound, outbound, or both), how
// many builds the pools attempted, how many of those never reached a gateway,
// how many were refused, and how many peers are currently in cooldown. Those
// four numbers separate "we could not dial anything" from "peers refused us"
// from "the pools were never given a builder", which is the distinction the
// reporter had to reconstruct by hand.
func (s *Server) recordTunnelWaitTimeout(session *Session, sessionID uint16) {
	s.sessionTunnelWaitTimeouts.Add(1)

	fields := logger.Fields{
		"at":                    "i2cp.Server.monitorTunnelsAndRequestLeaseSet",
		"sessionID":             sessionID,
		"session_wait_timeouts": s.sessionTunnelWaitTimeouts.Load(),
	}

	inboundPool := session.InboundPool()
	outboundPool := session.OutboundPool()

	if inboundPool == nil || outboundPool == nil {
		fields["reason"] = "tunnel_pools_never_initialized"
		log.WithFields(fields).Warn("timeout_waiting_for_tunnels")
		return
	}

	inbound := inboundPool.GetActiveTunnels()
	outbound := outboundPool.GetActiveTunnels()
	fields["inbound_tunnels"] = len(inbound)
	fields["outbound_tunnels"] = len(outbound)
	fields["short_direction"] = shortTunnelDirection(len(inbound), len(outbound))

	inStats := inboundPool.GetBuildStats()
	outStats := outboundPool.GetBuildStats()
	fields["builds_attempted"] = inStats.BuildsAttempted + outStats.BuildsAttempted
	fields["builds_no_dialable_gateway"] = inStats.BuildsNoDialableCandidate + outStats.BuildsNoDialableCandidate
	fields["builds_refused"] = inStats.BuildsRefused + outStats.BuildsRefused
	fields["peers_penalized_unreachable"] = inStats.PeersPenalizedGatewayUnreachable + outStats.PeersPenalizedGatewayUnreachable
	fields["peers_penalized_refused"] = inStats.PeersPenalizedRefused + outStats.PeersPenalizedRefused
	fields["peers_in_cooldown"] = len(inboundPool.GetFailedPeers()) + len(outboundPool.GetFailedPeers())

	fields["reason"] = tunnelWaitReason(
		inStats.BuildsAttempted+outStats.BuildsAttempted,
		inStats.BuildsNoDialableCandidate+outStats.BuildsNoDialableCandidate,
		inStats.BuildsRefused+outStats.BuildsRefused,
	)

	log.WithFields(fields).Warn("timeout_waiting_for_tunnels")
}

// shortTunnelDirection names which pool came up short, so the log says where to
// look rather than only that something failed.
func shortTunnelDirection(inboundCount, outboundCount int) string {
	switch {
	case inboundCount == 0 && outboundCount == 0:
		return "both"
	case inboundCount == 0:
		return "inbound"
	case outboundCount == 0:
		return "outbound"
	default:
		return "none"
	}
}

// tunnelWaitReason picks the diagnosis the counters support. A pool that
// attempted nothing was never driven; one that attempted only undialable
// gateways has a reachability problem; one with refusals has a peer-selection
// problem. Each points at a different fix.
func tunnelWaitReason(attempted, noDialable, refused uint64) string {
	switch {
	case attempted == 0:
		return "no_builds_attempted_pools_idle"
	case noDialable > 0 && refused == 0:
		return "every_build_failed_to_reach_a_gateway_reachability"
	case refused > 0 && noDialable == 0:
		return "builds_reached_gateways_and_were_refused_peer_selection"
	case attempted > 0:
		return "mixed_gateway_unreachable_and_refused"
	default:
		return "unknown"
	}
}

// GetSessionTunnelWaitTimeouts returns how many sessions have timed out waiting
// for tunnels on this server. Surfaced so the failure is visible without debug
// logging.
func (s *Server) GetSessionTunnelWaitTimeouts() uint64 {
	return s.sessionTunnelWaitTimeouts.Load()
}

// tunnelReadinessResult holds tunnel readiness check results.
type tunnelReadinessResult struct {
	inboundTunnels  []*tunnel.TunnelState
	outboundTunnels []*tunnel.TunnelState
}

// checkTunnelReadiness verifies if both inbound and outbound tunnels are available and active.
func checkTunnelReadiness(session *Session) (tunnelReadinessResult, bool) {
	result := tunnelReadinessResult{}

	inboundPool := session.InboundPool()
	outboundPool := session.OutboundPool()

	if inboundPool == nil || outboundPool == nil {
		return result, false
	}

	result.inboundTunnels = inboundPool.GetActiveTunnels()
	result.outboundTunnels = outboundPool.GetActiveTunnels()

	if len(result.inboundTunnels) == 0 || len(result.outboundTunnels) == 0 {
		return result, false
	}

	return result, true
}

// handleTunnelsReady processes tunnel readiness by sending LeaseSet request and starting maintenance.
func (s *Server) handleTunnelsReady(session *Session, conn net.Conn, sessionID uint16, tunnels tunnelReadinessResult) {
	logTunnelsReady(sessionID, len(tunnels.inboundTunnels), len(tunnels.outboundTunnels))

	if err := s.sendLeaseSetRequest(session, conn, sessionID, tunnels.inboundTunnels); err != nil {
		return
	}

	renewal := session.requestedLeases != nil
	session.requestedLeases = make(map[tunnel.TunnelID]struct{})
	requested, _ := filterValidTunnels(tunnels.inboundTunnels)
	for _, tun := range requested {
		session.requestedLeases[tun.ID] = struct{}{}
	}

	if !renewal {
		startLeaseSetMaintenance(session, sessionID)
	}
}

// logTunnelsReady logs when tunnels become ready.
func logTunnelsReady(sessionID uint16, inboundCount, outboundCount int) {
	log.WithFields(logger.Fields{
		"at":              "i2cp.Server.monitorTunnelsAndRequestLeaseSet",
		"sessionID":       sessionID,
		"inboundTunnels":  inboundCount,
		"outboundTunnels": outboundCount,
	}).Info("tunnels_ready_sending_leaseset_request")
}

// sendLeaseSetRequest builds and sends the RequestVariableLeaseSet message to the client.
func (s *Server) sendLeaseSetRequest(session *Session, conn net.Conn, sessionID uint16, inTunnels []*tunnel.TunnelState) error {
	payload, err := s.buildRequestVariableLeaseSetPayload(sessionID, inTunnels)
	if err != nil {
		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.monitorTunnelsAndRequestLeaseSet",
			"sessionID": sessionID,
			"error":     err.Error(),
		}).Error("failed_to_build_leaseset_request")
		return err
	}

	msg := &Message{
		Type:      MessageTypeRequestVariableLeaseSet,
		SessionID: sessionID,
		Payload:   payload,
	}

	// Re-arm the write deadline before writing (like sendResponse and the
	// delivery path) so this write never inherits a stale absolute deadline
	// left by an earlier response/status write. Regression for GI-I2CP-001.
	s.applyWriteDeadline(conn)

	s.mu.RLock()
	writeMu := s.connWriteMu[sessionID]
	s.mu.RUnlock()

	if writeMu != nil {
		writeMu.Lock()
	}
	err = WriteMessage(conn, msg)
	if writeMu != nil {
		writeMu.Unlock()
	}

	if err != nil {
		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.monitorTunnelsAndRequestLeaseSet",
			"sessionID": sessionID,
			"error":     err.Error(),
		}).Error("failed_to_send_leaseset_request")
		return err
	}

	log.WithFields(logger.Fields{
		"at":          "i2cp.Server.monitorTunnelsAndRequestLeaseSet",
		"sessionID":   sessionID,
		"payloadSize": len(payload),
	}).Info("sent_request_variable_leaseset")

	return nil
}

// startLeaseSetMaintenance initiates automatic LeaseSet maintenance for the session.
func startLeaseSetMaintenance(session *Session, sessionID uint16) {
	if err := session.StartLeaseSetMaintenance(); err != nil {
		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.monitorTunnelsAndRequestLeaseSet",
			"sessionID": sessionID,
			"error":     err.Error(),
		}).Error("failed_to_start_leaseset_maintenance")
	} else {
		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.monitorTunnelsAndRequestLeaseSet",
			"sessionID": sessionID,
		}).Info("leaseset_maintenance_started")
	}
}

// buildRequestVariableLeaseSetPayload constructs the payload for RequestVariableLeaseSet (type 37).
// Payload format per I2CP spec:
//
//	SessionID: 2 bytes (big endian uint16) - session identifier
//	NumLeases: 1 byte - number of leases (N)
//	For each lease (N times):
//	  32 bytes: tunnel gateway router hash
//	  4 bytes:  tunnel ID (big endian uint32)
//	  8 bytes:  end date (milliseconds since epoch, big endian uint64)
func (s *Server) buildRequestVariableLeaseSetPayload(sessionID uint16, tunnels []*tunnel.TunnelState) ([]byte, error) {
	validTunnels, err := filterValidTunnels(tunnels)
	if err != nil {
		return nil, err
	}

	return encodeLeaseSetPayload(sessionID, validTunnels), nil
}

// filterValidTunnels removes nil and zero-hop tunnels and enforces a maximum
// of 16 leases to keep LeaseSet size reasonable. Returns an error if no valid
// tunnels remain after filtering.
func filterValidTunnels(tunnels []*tunnel.TunnelState) ([]*tunnel.TunnelState, error) {
	validTunnels := make([]*tunnel.TunnelState, 0, len(tunnels))
	for _, tun := range tunnels {
		if tun != nil && len(tun.Hops) > 0 {
			validTunnels = append(validTunnels, tun)
		}
	}
	if len(validTunnels) == 0 {
		return nil, oops.Errorf("no valid tunnels provided")
	}
	return longestLived(validTunnels), nil
}

// longestLived returns the tunnels that fit in a LeaseSet, newest first if
// there are too many.
func longestLived(tunnels []*tunnel.TunnelState) []*tunnel.TunnelState {
	if len(tunnels) <= maxTunnelsPerLeaseSet {
		return tunnels
	}
	slices.SortFunc(tunnels, func(a, b *tunnel.TunnelState) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return tunnels[:maxTunnelsPerLeaseSet]
}

// encodeLeaseSetPayload serializes session ID and validated tunnels into the I2CP
// RequestVariableLeaseSet payload format: 2-byte session ID, 1-byte count, followed by
// N lease entries of 44 bytes each (32-byte hash + 4-byte ID + 8-byte end date).
func encodeLeaseSetPayload(sessionID uint16, tunnels []*tunnel.TunnelState) []byte {
	// Payload: SessionID + NumLeases + leaseEntrySize per tunnel
	payload := make([]byte, sessionIDFieldSize+leaseSetCountFieldSize+len(tunnels)*leaseEntrySize)

	// Write session ID (2 bytes, big endian)
	binary.BigEndian.PutUint16(payload[0:2], sessionID)

	// Write number of leases (1 byte) at offset 2
	payload[2] = byte(len(tunnels))

	// Write lease entries starting at offset 3
	offset := 3
	now := time.Now()
	for _, tun := range tunnels {
		offset = encodeLeaseEntry(payload, offset, tun, now)
	}
	return payload
}

// encodeLeaseEntry writes a single lease entry (gateway hash, tunnel ID, end date)
// into the payload at the given offset and returns the new offset.
func encodeLeaseEntry(payload []byte, offset int, tun *tunnel.TunnelState, now time.Time) int {
	copy(payload[offset:offset+hashSize], tun.Hops[0][:])
	offset += hashSize

	binary.BigEndian.PutUint32(payload[offset:offset+leaseEntryTunnelIDSize], uint32(tun.ID))
	offset += leaseEntryTunnelIDSize

	endDate := calculateLeaseEndDate(tun.CreatedAt, now)
	binary.BigEndian.PutUint64(payload[offset:offset+leaseEntryEndDateSize], uint64(endDate.UnixMilli()))
	offset += leaseEntryEndDateSize
	return offset
}

// calculateLeaseEndDate computes the lease expiration time. Standard leases
// expire 10 minutes after tunnel creation; stale tunnels receive a 5-minute
// extension from the current time.
func calculateLeaseEndDate(createdAt, now time.Time) time.Time {
	endDate := createdAt.Add(10 * time.Minute)
	if endDate.Before(now) {
		return now.Add(5 * time.Minute)
	}
	return endDate
}
