package i2np

import (
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/common/session_key"
	"github.com/go-i2p/crypto/rand"
	i2ptunnel "github.com/go-i2p/crypto/tunnel"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// BuildTunnel implements tunnel.BuilderInterface for automatic pool maintenance.
// This adapter method wraps BuildTunnelFromRequest to match the interface signature.
// It returns peer hashes extracted from the build request so that failed builds
// can report which peers were involved for progressive exclusion on retry.
func (tm *TunnelManager) BuildTunnel(req tunnel.BuildTunnelRequest) (*tunnel.BuildTunnelResult, error) {
	tunnelID, peerHashes, err := tm.BuildTunnelFromRequest(req)
	if err != nil {
		// Return partial result with peer hashes even on failure,
		// so the caller can exclude these peers on retry
		return &tunnel.BuildTunnelResult{
			TunnelID:   0,
			PeerHashes: peerHashes,
		}, err
	}
	return &tunnel.BuildTunnelResult{
		TunnelID:   tunnelID,
		PeerHashes: peerHashes,
	}, nil
}

// BuildTunnelFromRequest builds a tunnel from a BuildTunnelRequest using the tunnel.TunnelBuilder.
// This is the recommended method for building tunnels with proper request tracking and retry support.
// The method:
// 1. Uses tunnel.TunnelBuilder to create encrypted build records
// 2. Generates a unique message ID for request/reply correlation
// 3. Tracks the pending build request with reply decryption keys
// 4. Sends the build request via appropriate transport
// 5. Returns the tunnel ID, selected peer hashes, and any error
func (tm *TunnelManager) BuildTunnelFromRequest(req tunnel.BuildTunnelRequest) (tunnel.TunnelID, []common.Hash, error) {
	if err := tm.validateBuildRequest(req); err != nil {
		return 0, nil, err
	}

	// Zero-hop inbound short-circuit: no remote hop, no build message,
	// no pending-build tracking. Register the tunnel directly as Active.
	if req.HopCount == 0 && req.IsInbound {
		return tm.buildZeroHopInbound(req)
	}

	if err := tm.handleOutboundReplyTunnel(&req); err != nil {
		return 0, nil, err
	}

	result, messageID, peerHashes, err := tm.prepareAndSendBuild(req)
	if err != nil {
		return 0, peerHashes, err
	}

	if err := tm.finalizePendingBuild(result, messageID, req); err != nil {
		return 0, peerHashes, err
	}

	tm.logBuildRequestSent(result, messageID, req)
	return result.TunnelID, peerHashes, nil
}

// validateBuildRequest validates the build request parameters.
func (tm *TunnelManager) validateBuildRequest(req tunnel.BuildTunnelRequest) error {
	var zeroHash common.Hash
	if req.OurIdentity == zeroHash {
		return oops.Errorf("invalid build request: router identity is unset")
	}
	if req.IsInbound && req.ReplyGateway == zeroHash {
		return oops.Errorf("invalid build request: reply gateway is unset for inbound tunnel")
	}
	return nil
}

// handleOutboundReplyTunnel injects a reply tunnel ID for outbound builds.
func (tm *TunnelManager) handleOutboundReplyTunnel(req *tunnel.BuildTunnelRequest) error {
	if req.IsInbound || req.ReplyTunnelID != 0 {
		return nil
	}

	inbound := tm.inboundPool.SelectTunnel()
	if inbound == nil {
		tm.awaitReplyTunnel(req.OwnerPool)
		return tunnel.ErrNoReplyTunnel
	}

	req.ReplyTunnelID = inbound.ID
	log.WithFields(logger.Fields{
		"at":              "BuildTunnelFromRequest",
		"reply_tunnel_id": inbound.ID,
	}).Debug("injected inbound tunnel ID into outbound build request for OBEP reply routing")
	return nil
}

// awaitReplyTunnel remembers a pool to wake once a reply tunnel is ready.
func (tm *TunnelManager) awaitReplyTunnel(pool *tunnel.Pool) {
	if pool == nil {
		return
	}
	tm.awaitingMutex.Lock()
	defer tm.awaitingMutex.Unlock()
	if tm.awaitingReplyTunnel == nil {
		tm.awaitingReplyTunnel = make(map[*tunnel.Pool]struct{})
	}
	tm.awaitingReplyTunnel[pool] = struct{}{}
}

// replyTunnelReady wakes the pools that wait for a reply tunnel.
func (tm *TunnelManager) replyTunnelReady() {
	tm.awaitingMutex.Lock()
	pools := tm.awaitingReplyTunnel
	tm.awaitingReplyTunnel = nil
	tm.awaitingMutex.Unlock()
	for pool := range pools {
		pool.RetryNow()
	}
}

// prepareAndSendBuild creates the build request, sends the message, and returns the result.
func (tm *TunnelManager) prepareAndSendBuild(req tunnel.BuildTunnelRequest) (*tunnel.TunnelBuildResult, int, []common.Hash, error) {
	result, messageID, err := tm.createBuildRequestAndID(req)
	if err != nil {
		return nil, 0, nil, err
	}

	peerHashes := tm.extractPeerHashes(result)
	tunnelState := tm.createTunnelStateFromResult(result)
	pool := tm.resolvePool(req.OwnerPool, req.IsInbound)
	pool.AddTunnel(tunnelState)
	tm.trackPendingBuild(result, messageID, req)

	// Send the build message first. For STBM, createShortTunnelBuildMessage
	// overwrites result.ReplyKeys with the HKDF-derived keys that the remote
	// hops will actually use to encrypt their reply slots. Registration must
	// happen after send so it captures the correct keys.
	// IMPORTANT: sendBuildMessage may block for tens of seconds while
	// sessionProvider.GetSessionByHash performs a NetDB RouterInfo lookup
	// (up to 30s) plus the outbound NTCP2/SSU2 dial and Noise handshake.
	err = tm.sendBuildMessage(result, messageID)
	if err != nil {
		tm.cleanupFailedBuild(pool, result, messageID)
		return nil, 0, peerHashes, oops.Wrapf(err, "failed to send build request")
	}

	// sendBuildMessage is where STBM derives the per-hop layer/IV keys and
	// installs them on result.Records. Capture them onto the pool state now,
	// while they still exist, so creator-side sends can layer a tunnel message
	// after the build reply arrives and the pending build entry is deleted.
	tm.retainLayerKeys(tunnelState, result)

	// W-1 fix: Register inbound exploratory tunnel endpoint at build-request time
	// so that the build reply (which arrives immediately after send) can be routed
	// to ProcessTunnelReply rather than dropped. On cold start (no pre-existing
	// reply tunnel), the build reply addresses the new tunnel ID; if that tunnel
	// is not registered, the reply is silently dropped and the build expires.
	// Registration at this point (before finalizePendingBuild) ensures the reply
	// can be received. Client tunnels are registered in finalizePendingBuild with
	// session context to route messages directly to the I2CP session.
	// If registration fails here, finalizePendingBuild will attempt registration
	// again as a fallback (e.g., if the registration service was not yet ready).
	// Duplicate registrations are caught and silently ignored as expected failures.
	if req.IsInbound && !req.IsClientTunnel && tm.inboundHandler != nil {
		if err := tm.inboundHandler.RegisterExploratoryTunnel(result.EndpointTunnelID, recordLayers(result.Records)); err != nil {
			log.WithError(err).WithFields(logger.Fields{
				"at":        "prepareAndSendBuild",
				"tunnel_id": result.TunnelID,
			}).Warn("failed to register inbound exploratory tunnel endpoint")
			// Continue anyway; finalizePendingBuild will attempt registration again
		}
	}

	return result, messageID, peerHashes, nil
}

// finalizePendingBuild updates crypto context, arms the expiration timer, and registers with ReplyProcessor.
func (tm *TunnelManager) finalizePendingBuild(result *tunnel.TunnelBuildResult, messageID int, req tunnel.BuildTunnelRequest) error {
	// STBM message construction updates result.ReplyKeys/NoiseHashes to the
	// final HKDF-derived values used for reply decryption. Persist the final
	// crypto context so late uncorrelated replies can be best-effort decrypted.
	tm.updatePendingBuildReplyCrypto(messageID, result)

	// Anchor the 90-second expiration window to the moment the build message
	// actually left this router, then arm cleanup at that horizon.
	// BUG-5 fix: arm the timer at buildTimeout + buildExpireGrace (200ms) so
	// replies that arrive on the boundary do not race the cleanup goroutine.
	tm.resetPendingBuildCreatedAt(messageID)
	// Mirror the same re-anchoring onto the pool's TunnelState. The pool runs an
	// independent build-expiry clock (tunnelBuildTimeout) keyed off CreatedAt,
	// which was stamped when the tunnel was registered — before the slow
	// sendBuildMessage step above. Without this, the pre-send delay is subtracted
	// from the reply window and the pool can expire the tunnel while its build
	// reply is still legitimately in flight.
	pool := tm.resolvePool(req.OwnerPool, req.IsInbound)
	if pool != nil {
		pool.ReanchorBuildStart(result.TunnelID)
	}
	time.AfterFunc(90*time.Second+buildExpireGrace, func() {
		tm.cleanupExpiredBuildByID(messageID)
	})

	// Register with ReplyProcessor now that result.ReplyKeys holds the
	// HKDF-derived reply keys written by createShortTunnelBuildMessage.
	if regErr := tm.replyProcessor.RegisterPendingBuild(
		result.TunnelID,
		result.ReplyKeys,
		result.ReplyIVs,
		req.IsInbound,
		len(result.Hops),
	); regErr != nil {
		tm.cleanupFailedBuild(pool, result, messageID)
		return oops.Wrapf(regErr, "failed to register pending build")
	}

	if req.OwnerPool != nil {
		if setErr := tm.replyProcessor.SetPendingBuildRetry(result.TunnelID, req.OwnerPool.RetryTunnelBuild); setErr != nil {
			log.WithError(setErr).WithField("tunnel_id", result.TunnelID).Warn("Failed to set build retry target")
		}
	}

	// Store Noise transcript hashes for STBM reply AEAD decryption.
	if len(result.NoiseHashes) > 0 {
		if setErr := tm.replyProcessor.SetPendingBuildNoiseHashes(result.TunnelID, result.NoiseHashes); setErr != nil {
			log.WithError(setErr).WithField("tunnel_id", result.TunnelID).Warn("Failed to set STBM noise hashes")
		}
	}

	// Store the build-record layout chosen when the message was serialized.
	// Reply decryption needs it to find each hop's slot, since the slots are
	// deliberately shuffled on the wire, and to know which trailing slots are
	// fake records it must leave untouched.
	if len(result.RecordSlots) > 0 {
		if setErr := tm.replyProcessor.SetPendingBuildRecordSlots(
			result.TunnelID, result.RecordSlots, result.HasPhonyRecord, result.PhonyChecksum,
		); setErr != nil {
			log.WithError(setErr).WithField("tunnel_id", result.TunnelID).Warn("Failed to set STBM record slots")
		}
	}

	// Register inbound tunnels:
	// - Exploratory: W-1 fix registers early in prepareAndSendBuild to catch
	// replies immediately. finalizePendingBuild re-attempts as fallback if
	// early registration failed (e.g., if registration service was not yet ready).
	// Duplicate registrations are silently ignored (caught as "already registered").
	// - Client: registers here with session context for I2CP delivery,
	// ensuring inbound messages route to the owning session instead of being dropped.
	if req.IsInbound && tm.inboundHandler != nil {
		if req.IsClientTunnel {
			// Client tunnel: register with session context for I2CP message delivery
			if err := tm.inboundHandler.RegisterClientTunnel(result.EndpointTunnelID, req.ClientSessionID, recordLayers(result.Records)); err != nil {
				log.WithError(err).WithFields(logger.Fields{
					"at":         "finalizePendingBuild",
					"tunnel_id":  result.TunnelID,
					"session_id": req.ClientSessionID,
				}).Warn("failed to register inbound client tunnel endpoint for session")
			}
		} else {
			// Exploratory tunnel: fallback registration (primary registration was in prepareAndSendBuild).
			// If already registered, this silently fails with "tunnel already registered" —
			// that's OK and expected if the early registration succeeded.
			if err := tm.inboundHandler.RegisterExploratoryTunnel(result.EndpointTunnelID, recordLayers(result.Records)); err != nil {
				// Log at Debug level for expected "already registered" errors,
				// Warn level for unexpected errors
				errorMsg := err.Error()
				if !strings.Contains(errorMsg, "already registered") {
					log.WithError(err).WithFields(logger.Fields{
						"at":        "finalizePendingBuild",
						"tunnel_id": result.TunnelID,
					}).Warn("failed to register inbound exploratory tunnel endpoint")
				} else {
					log.WithFields(logger.Fields{
						"at":        "finalizePendingBuild",
						"tunnel_id": result.TunnelID,
						"reason":    "already registered (expected if early registration succeeded)",
					}).Debug("exploratory tunnel registration skipped (expected)")
				}
			}
		}
	}

	return nil
}

// buildZeroHopInbound registers a zero-hop inbound tunnel directly into the
// requesting inbound pool as Active. No peer is selected, no STBM is emitted, and no
// pending build is tracked: we are simultaneously the inbound gateway and
// inbound endpoint, so the tunnel is operational the moment its ID is
// allocated. Returns the tunnel ID and a nil peer-hash slice.
func (tm *TunnelManager) buildZeroHopInbound(req tunnel.BuildTunnelRequest) (tunnel.TunnelID, []common.Hash, error) {
	builder, err := tunnel.NewTunnelBuilder(tm.peerSelector)
	if err != nil {
		return 0, nil, oops.Wrapf(err, "failed to create tunnel builder for zero-hop inbound")
	}
	result, err := builder.CreateBuildRequest(req)
	if err != nil {
		return 0, nil, oops.Wrapf(err, "failed to create zero-hop inbound build request")
	}
	state := &tunnel.TunnelState{
		ID:              result.TunnelID,
		GatewayTunnelID: result.GatewayTunnelID,
		Hops:            nil,
		State:           tunnel.TunnelReady,
		CreatedAt:       time.Now(),
		Responses:       nil,
		IsInbound:       true,
	}
	tm.resolvePool(req.OwnerPool, true).AddTunnel(state)
	log.WithFields(logger.Fields{
		"at":               "BuildTunnelFromRequest",
		"tunnel_id":        result.TunnelID,
		"is_inbound":       true,
		"hop_count":        0,
		"is_client_tunnel": req.IsClientTunnel,
		"reason":           "zero-hop inbound tunnel registered as active without build message",
	}).Info("Zero-hop inbound tunnel built")

	if req.IsClientTunnel {
		tm.registerZeroHopClientEndpoint(result.TunnelID, req.ClientSessionID)
		return result.TunnelID, nil, nil
	}

	// After creating a zero-hop inbound tunnel (which can serve as a reply tunnel),
	// immediately trigger outbound tunnel maintenance so that outbound tunnels can be built
	// using this new reply tunnel. This breaks the bootstrap deadlock where outbound builds
	// fail with "no active reply tunnels" while inbound tunnels are being created.
	if tm.outboundPool != nil {
		// Reset exponential backoff BEFORE maintenance so builds proceed immediately
		// instead of being blocked by the backoff delay. When reply tunnels become available,
		// previous failures should not block new attempts.
		tm.outboundPool.ResetBuildFailures()
		tm.outboundPool.RunMaintenanceNow()
	}
	tm.replyTunnelReady()

	// W-1 fix: Also register exploratory zero-hop inbound tunnels as
	// control-plane endpoints so they can receive messages via TunnelData.
	if tm.inboundHandler != nil {
		if err := tm.inboundHandler.RegisterExploratoryTunnel(result.EndpointTunnelID, recordLayers(result.Records)); err != nil {
			log.WithError(err).WithFields(logger.Fields{
				"at":        "buildZeroHopInbound",
				"tunnel_id": result.TunnelID,
			}).Warn("failed to register zero-hop exploratory tunnel endpoint")
		}
	}

	return result.TunnelID, nil, nil
}

func (tm *TunnelManager) registerZeroHopClientEndpoint(tunnelID tunnel.TunnelID, sessionID uint16) {
	if tm.inboundHandler == nil {
		return
	}
	if err := tm.inboundHandler.RegisterClientTunnel(tunnelID, sessionID, nil); err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at":         "registerZeroHopClientEndpoint",
			"tunnel_id":  tunnelID,
			"session_id": sessionID,
		}).Warn("failed to register zero-hop client tunnel endpoint")
	}
}

// createBuildRequestAndID validates prerequisites and creates the build request with message ID
func (tm *TunnelManager) createBuildRequestAndID(req tunnel.BuildTunnelRequest) (*tunnel.TunnelBuildResult, int, error) {
	if tm.peerSelector == nil {
		return nil, 0, oops.Errorf("no peer selector configured")
	}

	builder, err := tunnel.NewTunnelBuilder(tm.peerSelector)
	if err != nil {
		return nil, 0, oops.Wrapf(err, "failed to create tunnel builder")
	}

	result, err := builder.CreateBuildRequest(req)
	if err != nil {
		return nil, 0, oops.Wrapf(err, "failed to create build request")
	}

	messageID, err := tm.generateMessageID()
	if err != nil {
		return nil, 0, oops.Wrapf(err, "failed to generate message ID")
	}
	return result, messageID, nil
}

// extractHashesSkipErrors extracts peer hashes, skipping any that fail.
func extractHashesSkipErrors(peers []router_info.RouterInfo) []common.Hash {
	hashes := make([]common.Hash, 0, len(peers))
	for i, peer := range peers {
		hash, err := peer.IdentHash()
		if err != nil {
			log.WithError(err).WithField("hop_index", i).Warn("Failed to extract peer hash")
			continue
		}
		hashes = append(hashes, hash)
	}
	return hashes
}

// extractHashesWithZero extracts peer hashes, using zero hash for any that fail.
func extractHashesWithZero(peers []router_info.RouterInfo) []common.Hash {
	hashes := make([]common.Hash, len(peers))
	for i, peer := range peers {
		hash, err := peer.IdentHash()
		if err != nil {
			log.WithError(err).WithField("hop_index", i).Warn("Failed to extract peer hash, using zero hash")
			hashes[i] = common.Hash{}
		} else {
			hashes[i] = hash
		}
	}
	return hashes
}

// extractPeerHashes extracts identity hashes from the selected peers in a build result.
// Returns the hashes of all peers that were selected for the tunnel build,
// enabling callers to track which peers participated in failed builds.
func (tm *TunnelManager) extractPeerHashes(result *tunnel.TunnelBuildResult) []common.Hash {
	if result == nil || len(result.Hops) == 0 {
		return nil
	}
	return extractHashesSkipErrors(result.Hops)
}

// createTunnelStateFromResult creates tunnel state tracking from build result
func (tm *TunnelManager) createTunnelStateFromResult(result *tunnel.TunnelBuildResult) *tunnel.TunnelState {
	tunnelState := &tunnel.TunnelState{
		ID:              result.TunnelID,
		GatewayTunnelID: result.GatewayTunnelID,
		Hops:            extractHashesWithZero(result.Hops),
		State:           tunnel.TunnelBuilding,
		CreatedAt:       time.Now(),
		Responses:       make([]tunnel.BuildResponse, 0, len(result.Hops)),
		IsInbound:       result.IsInbound,
	}
	if len(tunnelState.Hops) > 0 {
		tunnelState.GatewayHash = tunnelState.Hops[0]
	}
	return tunnelState
}

// retainLayerKeys copies the per-hop layer/IV keys and routing IDs that message
// creation derived onto the pool's TunnelState, so they outlive the build.
//
// This is the creator-side counterpart of updateLayerKeys. For STBM the layer
// keys are not in the build cleartext — each hop derives them from its Noise
// chaining key, and updateLayerKeys installs the same derived values on our
// records so the two sides agree. Until now those values only existed on
// result.Records, which is dropped once the reply is processed, so no runtime
// component could assemble a correctly layered outbound tunnel message: an
// N-hop tunnel needs all N layers applied by the creator, since every hop removes
// exactly one and forwards the rest.
//
// It must run AFTER sendBuildMessage, which is where the keys are derived, and
// it deliberately does not depend on the pending-build entry, which is deleted
// as soon as the reply arrives.
func (tm *TunnelManager) retainLayerKeys(state *tunnel.TunnelState, result *tunnel.TunnelBuildResult) {
	if state == nil || result == nil {
		return
	}
	if len(result.Records) != len(result.Hops) {
		log.WithFields(logger.Fields{
			"at":         "retainLayerKeys",
			"tunnel_id":  state.ID,
			"record_cnt": len(result.Records),
			"hop_cnt":    len(result.Hops),
			"is_inbound": state.IsInbound,
		}).Warn("build record count does not match hop count, layer keys not retained")
		return
	}

	layers := recordLayers(result.Records)
	state.SetLayers(layers)

	// A zero layer key means the STBM derivation was skipped, which would make
	// every message we send through this tunnel undecryptable by its hops. Say
	// so rather than let it look like a working tunnel.
	for i := range layers {
		if layers[i].LayerKey == ([32]byte{}) || layers[i].IVKey == ([32]byte{}) {
			log.WithFields(logger.Fields{
				"at":        "retainLayerKeys",
				"tunnel_id": state.ID,
				"hop_index": i,
			}).Warn("retained layer key is zero; tunnel cannot carry creator-side traffic")
		}
	}
}

// recordLayers returns the hops' layer keys and tunnel IDs in path order.
func recordLayers(records []BuildRequestRecord) []tunnel.TunnelLayer {
	layers := make([]tunnel.TunnelLayer, len(records))
	for i := range records {
		rec := &records[i]
		layers[i] = tunnel.TunnelLayer{
			LayerKey:      [32]byte(rec.LayerKey),
			IVKey:         [32]byte(rec.IVKey),
			ReceiveTunnel: rec.ReceiveTunnel,
			NextTunnel:    rec.NextTunnel,
		}
	}
	return layers
}

// trackPendingBuild records the pending build request for reply correlation.
// req is the original BuildTunnelRequest that initiated the build.
func (tm *TunnelManager) trackPendingBuild(result *tunnel.TunnelBuildResult, messageID int, req tunnel.BuildTunnelRequest) {
	// Lazily start the cleanup goroutine on the first build request
	tm.ensureCleanupStarted()

	tm.buildMutex.Lock()
	defer tm.buildMutex.Unlock()

	tm.pendingBuilds[messageID] = &buildRequest{
		tunnelID:        result.TunnelID,
		messageID:       messageID,
		replyTunnelID:   req.ReplyTunnelID,
		hopCount:        len(result.Hops),
		replyKeys:       result.ReplyKeys,
		replyIVs:        result.ReplyIVs,
		noiseHashes:     result.NoiseHashes,
		recordSlots:     result.RecordSlots,
		hasPhonyRecord:  result.HasPhonyRecord,
		phonyChecksum:   result.PhonyChecksum,
		createdAt:       time.Now(),
		retryCount:      0,
		useShortBuild:   result.UseShortBuild,
		isInbound:       result.IsInbound,
		endpointID:      result.EndpointTunnelID,
		isClientTunnel:  req.IsClientTunnel,
		clientSessionID: req.ClientSessionID,
		ownerPool:       req.OwnerPool,
	}
}

// updatePendingBuildReplyCrypto refreshes the pending build's reply-decryption
// context after message creation has finalized STBM-derived keys and hashes.
func (tm *TunnelManager) updatePendingBuildReplyCrypto(messageID int, result *tunnel.TunnelBuildResult) {
	tm.buildMutex.Lock()
	defer tm.buildMutex.Unlock()
	req, ok := tm.pendingBuilds[messageID]
	if !ok {
		return
	}
	req.replyKeys = result.ReplyKeys
	req.replyIVs = result.ReplyIVs
	req.noiseHashes = result.NoiseHashes
	req.recordSlots = result.RecordSlots
	req.hasPhonyRecord = result.HasPhonyRecord
	req.phonyChecksum = result.PhonyChecksum
}

// resetPendingBuildCreatedAt re-anchors the createdAt timestamp of a tracked
// pending build to time.Now(). Called immediately after the build message has
// actually been queued onto the gateway session, so that the 90-second I2P
// build expiration window is measured from when the message left the
// originator rather than from in-process struct creation. Without this, slow
// outbound dials (RouterInfo lookup up to 30s + NTCP2/SSU2 handshake) eat
// most of the window before the message is even sent, causing replies to
// arrive after expiration cleanup has already fired.
func (tm *TunnelManager) resetPendingBuildCreatedAt(messageID int) {
	tm.buildMutex.Lock()
	defer tm.buildMutex.Unlock()
	if req, ok := tm.pendingBuilds[messageID]; ok {
		req.createdAt = time.Now()
	}
}

// cleanupFailedBuild removes tunnel and pending build request on send failure
func (tm *TunnelManager) cleanupFailedBuild(pool *tunnel.Pool, result *tunnel.TunnelBuildResult, messageID int) {
	pool.RemoveTunnel(result.TunnelID)
	tm.buildMutex.Lock()
	delete(tm.pendingBuilds, messageID)
	tm.buildMutex.Unlock()

	// W-1 fix: unregister inbound exploratory endpoints on send failure so that
	// a later-reused tunnel ID doesn't receive stale messages for this failed build
	if result.IsInbound && tm.inboundHandler != nil {
		tm.inboundHandler.UnregisterTunnel(result.EndpointTunnelID)
	}
}

// logBuildRequestSent logs successful tunnel build request submission
func (tm *TunnelManager) logBuildRequestSent(result *tunnel.TunnelBuildResult, messageID int, req tunnel.BuildTunnelRequest) {
	log.WithFields(logger.Fields{
		"tunnel_id":        result.TunnelID,
		"message_id":       messageID,
		"hop_count":        len(result.Hops),
		"use_stbm":         result.UseShortBuild,
		"is_inbound_build": req.IsInbound,
		"reply_tunnel_id":  req.ReplyTunnelID,
		"our_identity":     req.OurIdentity.String()[:16],
		"reply_gateway":    req.ReplyGateway.String()[:16],
	}).Debug("Tunnel build request sent")
}

// sendBuildMessage sends a tunnel build message (STBM or VTB) based on the result.
func (tm *TunnelManager) sendBuildMessage(result *tunnel.TunnelBuildResult, messageID int) error {
	if tm.buildSessionProv == nil {
		return oops.Errorf("no session provider available")
	}
	if tm.messageFactory == nil {
		return oops.Errorf("no message factory available")
	}

	firstHop, err := validateTunnelBuild(result)
	if err != nil {
		return err
	}

	peerHash, err := firstHop.IdentHash()
	if err != nil {
		return oops.Wrapf(err, "failed to get first hop identity")
	}

	session, err := tm.buildSessionProv.GetSessionByHash(peerHash)
	if err != nil {
		return oops.Wrapf(err, "failed to get session for gateway %x", peerHash[:8])
	}

	serialized, err := tm.createSerializedBuildMessage(result, messageID)
	if err != nil {
		return oops.Wrapf(err, "failed to create build message")
	}

	if err := session.Send(serialized); err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"message_id":   messageID,
			"gateway_hash": logutil.HashPrefixPlain(peerHash),
			"use_stbm":     result.UseShortBuild,
		}).Warn("Failed to send tunnel build message")
		return oops.Wrapf(err, "failed to send tunnel build message to gateway %x", peerHash[:8])
	}

	log.WithFields(logger.Fields{
		"message_id":   messageID,
		"gateway_hash": logutil.HashPrefixPlain(peerHash),
		"use_stbm":     result.UseShortBuild,
	}).Debug("Sent tunnel build message")
	return nil
}

// validateTunnelBuild validates the tunnel build result has required hops.
func validateTunnelBuild(result *tunnel.TunnelBuildResult) (router_info.RouterInfo, error) {
	if len(result.Hops) == 0 {
		return router_info.RouterInfo{}, oops.Errorf("no hops in tunnel build result")
	}
	return result.Hops[0], nil
}

// createSerializedBuildMessage creates and serializes a Short Tunnel Build
// (STBM, type 25) message. STBM is the only supported send format; the fixed
// TunnelBuild (type 21) and VariableTunnelBuild (type 23) send paths have been
// removed, and the processor has no receive-side handling for them either — it
// recognises types 21/22/23/24 and drops all four — so this router neither sends
// nor accepts the 528-byte build pairs. See the "Tunnel build message coverage
// (known gap)" section of this package's doc.go.
func (tm *TunnelManager) createSerializedBuildMessage(result *tunnel.TunnelBuildResult, messageID int) ([]byte, error) {
	return tm.createSerializedShortTunnelBuildMessage(result, messageID)
}

// createSerializedShortTunnelBuildMessage creates a Short Tunnel Build Message (STBM).
// Each build record is encrypted with the corresponding hop's X25519 public key
// using the STBM-format ECIES-X25519-AEAD encryption (zero nonce, ephemeral key
// as AD) before being placed into the message.
// Per the I2P tunnel-creation-ECIES specification (proposal 152), STBM records
// are 218 bytes each on the wire. Using the long-format 528-byte records here
// causes peers to reject the entire message (silent EOF after the NTCP2
// handshake), since the count byte is interpreted against the wrong stride.
func (tm *TunnelManager) createSerializedShortTunnelBuildMessage(result *tunnel.TunnelBuildResult, messageID int) ([]byte, error) {
	i2npRecords := tm.convertAndOverrideMessageID(result.Records, messageID)

	encryptedRecords, hopKeys, noiseHashes, preReplyCKs, err := tm.encryptRecordsAndDeriveKeys(i2npRecords, result.Hops)
	if err != nil {
		return nil, err
	}

	tm.updateReplyKeys(result, hopKeys, noiseHashes)

	// The STBM cleartext does not carry layer/IV keys, so each hop derives them
	// from the Noise chaining key. The tunnel creator must derive the SAME keys
	// for its own hops (via the shared OBEP-aware KDF) and install them on
	// result.Records so the creator's tunnel-data path (gateway/endpoint
	// encryptors) encrypts with keys the hops can decrypt.
	if err := tm.updateLayerKeys(result, hopKeys); err != nil {
		return nil, err
	}

	// An outbound build's last hop is an OBEP that wraps its reply in garlic
	// addressed to us. An inbound build's last hop also wraps its reply in
	// garlic when its nextIdent is not itself - which is always true for our
	// inbound builds, because the last record names our own hash as the reply
	// gateway. Both therefore need the one-time garlic reply key registered.
	lastIsOBEP := len(i2npRecords) > 0 && i2npRecords[len(i2npRecords)-1].Flag&tunnel.FlagOBEP != 0
	if err := tm.registerGarlicReplyKeys(preReplyCKs, lastIsOBEP, result.IsInbound, messageID, result.TunnelID); err != nil {
		return nil, err
	}

	replyKeys := make([][x25519KeySize]byte, len(hopKeys))
	for i, keys := range hopKeys {
		replyKeys[i] = keys.ReplyKey
	}

	// Grow the path-ordered record set to make room for the phony entry. It is
	// the last path entry that a real hop's layer is applied to, which is what
	// makes its slot come back byte-identical: the creator XORs it once per real
	// hop, every real hop XORs it once on the way back, and the peel never
	// touches it.
	hopCount := len(encryptedRecords)
	phony := shouldInsertPhonyRecord(result.IsInbound, hopCount)
	pathEntries := hopCount
	if phony {
		phonyRecord, phonyErr := makePhonyShortBuildRecord(result.OurIdentity)
		if phonyErr != nil {
			return nil, oops.Wrapf(phonyErr, "failed to create phony build record")
		}
		var slot [ShortBuildRecordSize]byte
		copy(slot[:], phonyRecord)
		encryptedRecords = append(encryptedRecords, slot)
		result.HasPhonyRecord = true
		result.PhonyChecksum = checksumBuildRecord(phonyRecord)
		pathEntries++
	}

	// Randomize build record order so a middle hop cannot infer its position in
	// the tunnel from the slot it was addressed in
	// (tunnel-creation-ecies.rst "Build Records": "Build record order must be
	// randomized"). Everything else stays in tunnel PATH order; only the wire
	// layout is permuted, so the permutation is recorded on the result and the
	// reply peel uses slot indices for its nonces.
	//
	// The ChaCha20 layers are applied in wire-slot space because that is what
	// the hops see: hop i XORs every slot addressed to a later path entry, using
	// that slot as the nonce, and the creator's pre-applied layers must cancel
	// those exactly. After all hops have processed the message, wire slot
	// pathSlots[k] carries only the layers of path entries j > k.
	wireCount := shortBuildRecordCount(pathEntries)
	pathSlots := shuffleRecordSlots(wireCount)
	result.RecordSlots = pathSlots
	if wireCount > pathEntries {
		// Slots past the last path entry are padding: pure random, never
		// addressed to a hop and never read back. Hops still re-XOR them along
		// with everything else, which is harmless - they carry no information.
		padding, padErr := makeRandomShortBuildRecords(pathSlots, pathEntries, wireCount)
		if padErr != nil {
			return nil, padErr
		}
		encryptedRecords = append(encryptedRecords, padding...)
	}

	if err := tm.applyChaCha20LayerObfuscation(encryptedRecords[:pathEntries], replyKeys, pathSlots); err != nil {
		return nil, err
	}

	// Convert [][218]byte to [][]byte for factory, in permuted (wire) order.
	records := make([][]byte, wireCount)
	for pathIndex := 0; pathIndex < wireCount; pathIndex++ {
		records[pathSlots[pathIndex]] = encryptedRecords[pathIndex][:]
	}

	serialized, err := tm.messageFactory.CreateShortTunnelBuildMessage(records, messageID)
	if err != nil {
		return nil, oops.Wrapf(err, "failed to create Short Tunnel Build message")
	}
	return serialized, nil
}

// makeRandomShortBuildRecords fills the wire slots that no path entry claims
// with random bytes, returning them in path-entry order so the caller can
// append them after the real records. Slots `entries` and beyond in `pathSlots`
// are the ones left over.
func makeRandomShortBuildRecords(pathSlots []int, entries, wireCount int) ([][ShortBuildRecordSize]byte, error) {
	padding := make([][ShortBuildRecordSize]byte, wireCount-entries)
	for k := entries; k < wireCount; k++ {
		raw, err := makeRandomShortBuildRecord()
		if err != nil {
			return nil, oops.Wrapf(err, "failed to create padding build record for slot %d", pathSlots[k])
		}
		copy(padding[k-entries][:], raw)
	}
	return padding, nil
}

// shuffleRecordSlots returns a random path-index -> wire-slot-index mapping for
// a build message with the given record count. A permutation of length 0 or 1
// is trivially the identity.
//
// Uses the upstream crypto-backed CSPRNG (github.com/go-i2p/crypto/rand), which
// is safe for concurrent use.
func shuffleRecordSlots(count int) []int {
	if count <= 1 {
		return []int{0}[:count]
	}
	return rand.Perm(count)
}

// convertAndOverrideMessageID converts tunnel records to I2NP format and overrides SendMessageID
// for STBM reply correlation. The remote OBEP reads sendMessageID from its decrypted record
// and uses it as the I2NP message ID of the OutboundTunnelBuildReply it sends back.
func (tm *TunnelManager) convertAndOverrideMessageID(records []tunnel.BuildRequestRecord, messageID int) []BuildRequestRecord {
	i2npRecords := make([]BuildRequestRecord, len(records))
	for i, rec := range records {
		i2npRecords[i] = rec
		i2npRecords[i].SendMessageID = messageID
	}
	return i2npRecords
}

// encryptRecordsAndDeriveKeys encrypts each STBM record and derives each hop's
// reply/layer/IV keys. Each encrypted STBM record is exactly 218 bytes.
//
// The keys come from the shared upstream KDF (deriveSTBMHopKeys ->
// crypto/tunnel.DeriveBuildReplyKeysFromChain) driven by each record's own Flag,
// so the OBEP hop gets the endpoint branch (extra TunnelLayerIVKey step + garlic
// reply key/tag) and every other hop gets the non-OBEP branch (IV key = left half
// of the layer-key output). Deriving both sides with one implementation is what
// keeps the creator's tunnel-data keys identical to the keys the hops install.
func (tm *TunnelManager) encryptRecordsAndDeriveKeys(i2npRecords []BuildRequestRecord, hops []router_info.RouterInfo) (
	encryptedRecords [][ShortBuildRecordSize]byte,
	hopKeys []i2ptunnel.BuildReplyKeys,
	noiseHashes [][x25519KeySize]byte,
	preReplyCKs [][x25519KeySize]byte,
	err error,
) {
	encryptedRecords = make([][ShortBuildRecordSize]byte, len(i2npRecords))
	hopKeys = make([]i2ptunnel.BuildReplyKeys, len(i2npRecords))
	noiseHashes = make([][x25519KeySize]byte, len(i2npRecords))
	preReplyCKs = make([][x25519KeySize]byte, len(i2npRecords))

	for i, record := range i2npRecords {
		if i >= len(hops) {
			return nil, nil, nil, nil, oops.Errorf("record %d has no corresponding hop RouterInfo", i)
		}
		encrypted, preReplyCK, nh, encErr := EncryptShortBuildRequestRecordWithChain(record, hops[i])
		if encErr != nil {
			return nil, nil, nil, nil, oops.Wrapf(encErr, "failed to encrypt short build record %d", i)
		}
		encryptedRecords[i] = encrypted
		noiseHashes[i] = nh
		preReplyCKs[i] = preReplyCK

		isOBEP := record.Flag&tunnel.FlagOBEP != 0
		keys, keyErr := deriveSTBMHopKeys(preReplyCK, isOBEP)
		if keyErr != nil {
			return nil, nil, nil, nil, oops.Wrapf(keyErr, "failed to derive STBM keys for hop %d", i)
		}
		hopKeys[i] = keys
	}

	return encryptedRecords, hopKeys, noiseHashes, preReplyCKs, nil
}

// updateReplyKeys stores each hop's HKDF-derived reply key and Noise transcript
// hash on the build result. Per STBM spec (proposal 152) the ReplyKey field is
// absent from the 154-byte cleartext; each hop derives it via the shared KDF.
func (tm *TunnelManager) updateReplyKeys(result *tunnel.TunnelBuildResult, hopKeys []i2ptunnel.BuildReplyKeys, noiseHashes [][x25519KeySize]byte) {
	result.ReplyKeys = make([]session_key.SessionKey, len(hopKeys))
	for i, keys := range hopKeys {
		result.ReplyKeys[i] = session_key.SessionKey(keys.ReplyKey)
	}
	result.NoiseHashes = noiseHashes
}

// updateLayerKeys installs each hop's derived layer/IV keys on result.Records so
// the creator's own tunnel-data path (gateway/endpoint encryptors) encrypts with
// the exact keys the hops will install on acceptance. The STBM cleartext does not
// carry layer/IV keys, so the random keys placed in the record by the builder are
// never transmitted and must be overwritten here with the derived ones.
func (tm *TunnelManager) updateLayerKeys(result *tunnel.TunnelBuildResult, hopKeys []i2ptunnel.BuildReplyKeys) error {
	if len(hopKeys) != len(result.Records) {
		return oops.Errorf("hop key count %d does not match record count %d", len(hopKeys), len(result.Records))
	}
	for i, keys := range hopKeys {
		copy(result.Records[i].LayerKey[:], keys.LayerKey[:])
		copy(result.Records[i].IVKey[:], keys.IVKey[:])
	}
	return nil
}

// registerGarlicReplyKeys derives and registers the one-time garlic key used to
// receive a build reply wrapped in ECIESX25519 garlic. The OBEP branch of the
// shared KDF produces the garlic reply key/tag (SMTunnelLayerKey ->
// TunnelLayerIVKey -> RGarlicKeyAndTag).
//
// Registration is required in two cases:
//
//   - Outbound builds, whose last hop is an OBEP that wraps its
//     OutboundTunnelBuildReply in garlic addressed to the creator.
//   - Inbound builds, whose reply arrives as a TunnelData message addressed to
//     tunnelID 0 carrying garlic keyed by a one-time tag. The reference creator
//     registers exactly this key for short inbound builds (i2pd Tunnel::Build:
//     "add garlic key/tag for reply" -> SubmitECIESx25519Key(key, tag)).
//
// The earlier I2P-B-2 rationale - that an inbound build's last hop is a plain
// participant that never sends a garlic-wrapped reply - holds only for the
// plain type-25 dialect. The garlic dialect is what the reference implementation
// speaks, and registering nothing for it left every inbound reply undecryptable.
//
// Registration is skipped when no registrar is wired or there are no hops, so a
// build that can never receive a garlic reply does not leave a dead entry.
func (tm *TunnelManager) registerGarlicReplyKeys(preReplyCKs [][x25519KeySize]byte, lastIsOBEP, isInbound bool, messageID int, tunnelID tunnel.TunnelID) error {
	if tm.garlicKeyRegistrar == nil || len(preReplyCKs) == 0 || (!lastIsOBEP && !isInbound) {
		return nil
	}

	// The hop wrapping its reply in garlic derives the one-time key/tag from its
	// pre-reply chaining key with the OBEP branch of the KDF, so the creator must
	// run the same branch to learn the key and tag.
	lastHop := len(preReplyCKs) - 1
	obepKeys, obepErr := deriveSTBMHopKeys(preReplyCKs[lastHop], true)
	if obepErr != nil {
		return oops.Wrapf(obepErr, "failed to derive OBEP garlic reply key")
	}
	var obepKey [x25519KeySize]byte
	var obepTag [8]byte
	copy(obepKey[:], obepKeys.GarlicReplyKey[:])
	copy(obepTag[:], obepKeys.GarlicReplyTag[:])

	tm.garlicKeyRegistrar.RegisterOneTimeGarlicKey(obepTag, obepKey)
	log.WithFields(logger.Fields{
		"at":         "registerGarlicReplyKeys",
		"tag":        fmt.Sprintf("%x", obepTag),
		"last_hop":   lastHop,
		"tag_source": "obep_rgarlickey",
		"is_inbound": isInbound,
		"message_id": messageID,
		"tunnel_id":  tunnelID,
	}).Debug("Registered one-time garlic reply key for STBM build")

	return nil
}

// applyChaCha20LayerObfuscation applies chained ChaCha20 stream-cipher layer obfuscation
// to STBM records. For each hop i (second-to-last down to first), XOR every record at
// index j > i with ChaCha20(key=replyKeys[i], nonce[4]=j). This ensures each hop can
// decrypt its record and peel its layer off subsequent records.
//
// Records are in tunnel PATH order here; the wire permutation is applied by
// the caller afterwards (see shuffleRecordSlots).
func (tm *TunnelManager) applyChaCha20LayerObfuscation(encryptedRecords [][ShortBuildRecordSize]byte, replyKeys [][x25519KeySize]byte, recordSlots []int) error {
	if len(encryptedRecords) < secondToLastOffset {
		return nil
	}

	for i := len(encryptedRecords) - secondToLastOffset; i >= 0; i-- {
		for j := i + 1; j < len(encryptedRecords); j++ {
			// The nonce is the record's WIRE slot, not its path index: hops
			// address slots positionally, so the layer the creator pre-applies
			// must cancel the layer hop i applies to the same wire slot.
			slot := slotIndexOf(recordSlots, j)
			if err := chacha20XORRecord(&encryptedRecords[j], replyKeys[i], slot); err != nil {
				return oops.Wrapf(err, "ChaCha20 layer obfuscation failed at hop %d record %d", i, j)
			}
		}
	}

	return nil
}

// slotIndexOf returns the wire slot for path index i, falling back to the
// identity when no permutation was recorded.
func slotIndexOf(recordSlots []int, i int) int {
	if i < 0 || i >= len(recordSlots) {
		return i
	}
	return recordSlots[i]
}

// generateMessageID generates a unique message ID for tracking build requests.
// Uses cryptographically secure random to avoid collisions and predictability.
func (tm *TunnelManager) generateMessageID() (int, error) {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, oops.Wrapf(err, "failed to generate random message ID")
	}
	// Use the full 32-bit ID space (removed 0x7FFFFFFF mask)
	return int(binary.BigEndian.Uint32(buf[:])), nil
}
