package router

import (
	"fmt"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/samber/oops"

	"github.com/go-i2p/logger"
)

// logSubsystemStop logs a subsystem shutdown event with standard fields.
// This reduces duplication across the various stopXxx methods.

// initializeMessageRouter sets up message routing with NetDB integration
func (r *Router) initializeMessageRouter() error {
	messageConfig := i2np.I2NPMessageDispatcherConfig{
		MaxRetries:     tunnelReplyMaxRetries,
		DefaultTimeout: tunnelReplyDefaultTimeout,
		EnableLogging:  true,
	}
	r.messageRouter = i2np.NewI2NPMessageDispatcher(messageConfig)
	r.messageRouter.SetNetDB(r.netdb)
	r.messageRouter.SetPeerSelector(r.netdb)
	r.messageRouter.SetSessionProvider(r)

	if err := r.initializeTunnelManager(); err != nil {
		return oops.Wrapf(err, "failed to initialize tunnel manager")
	}
	r.wireDispatcherTunnelManager()
	r.wireParticipantManager()
	r.initializeGarlicRouter()
	r.wireGarlicSessionManager()
	r.wireTunnelDataHandler()
	r.wireTunnelGatewayHandler()
	if err := r.wireBuildRecordIdentity(); err != nil {
		return oops.Wrapf(err, "failed to wire build-record identity")
	}
	r.wireI2CPTunnelBuilder()

	log.WithFields(logger.Fields{"at": "initializeMessageRouter"}).Debug("Message router initialized with NetDB, peer selection, session provider, tunnel data handler, garlic sessions, and garlic forwarding")
	return nil
}

// wireDispatcherTunnelManager unifies the dispatcher's tunnel manager with the router's.
func (r *Router) wireDispatcherTunnelManager() {
	r.messageRouter.SetTunnelManager(r.tunnelManager)
	r.messageRouter.GetProcessor().SetBuildReplyProcessor(r.tunnelManager)
	// wire the inbound handler into the tunnel manager so that newly-active
	// inbound tunnels are registered as control-plane endpoints immediately on success.
	if r.inboundHandler != nil {
		r.tunnelManager.SetInboundHandler(r.inboundHandler)
	}
	log.WithFields(logger.Fields{"at": "initializeMessageRouter"}).Debug("Dispatcher tunnel manager unified with router tunnel manager")
}

// wireParticipantManager initializes and wires the participant manager for transit tunnels.
func (r *Router) wireParticipantManager() {
	// Build the manager from the operator's tunnel config so the documented
	// participation limits (tunnel.max_participating_tunnels,
	// participating_limits_enabled, per_source_rate_limit_enabled,
	// max_build_requests_per_minute, ...) actually reach the manager that
	// enforces them. tunnel.NewManager() would use the hardcoded defaults and
	// silently ignore every tunnel.* limit. Fall back to defaults only when the
	// router has no tunnel config.
	tunnelCfg := config.Defaults().Tunnel
	if r.cfg != nil && r.cfg.Tunnel != nil {
		tunnelCfg = *r.cfg.Tunnel
	}
	r.participantManager = tunnel.NewManagerWithConfig(tunnelCfg)
	r.messageRouter.GetProcessor().SetParticipantManager(r.participantManager)
	r.messageRouter.GetProcessor().SetBuildReplyForwarder(&transportBuildReplyForwarder{sessionProvider: r})
	// Apply the no-transit policy: hidden mode or AcceptTunnels=false both
	// require unconditional rejection of incoming tunnel build requests.
	if r.cfg != nil && (r.cfg.Hidden || !r.cfg.AcceptTunnels) {
		r.participantManager.SetRefuseAllTransit(true)
	}
	// Wire the bandwidth limit (config is bytes/s; transit build options are
	// KB/s) so transit build requests can be evaluated against our capacity,
	// matching i2pd's TransitTunnel bandwidth handling.
	if r.cfg != nil && r.cfg.MaxBandwidth > 0 {
		r.participantManager.SetBandwidthLimitKBps(uint32(r.cfg.MaxBandwidth / 1024))
	}
	// Feed live transit forwarding rate (bytes/s) into build admission so
	// requested/minimum bandwidth checks account for current relay load.
	r.participantManager.SetTransitBandwidthProvider(r.participantManager.GetTransitBandwidthBytesPerSecond)
	log.WithFields(logger.Fields{"at": "initializeMessageRouter"}).Debug("Participant manager and build reply forwarder wired into message processor")
}

// wireTunnelDataHandler wires the inbound message handler as the TunnelData handler
// and wires the participant manager and session provider for transit tunnel forwarding.
func (r *Router) wireTunnelDataHandler() {
	if r.inboundHandler != nil {
		r.messageRouter.GetProcessor().SetTunnelDataHandler(r.inboundHandler)
		// Wire the participant manager for transit tunnel handling
		if r.participantManager != nil {
			r.inboundHandler.SetParticipantManager(r.participantManager)
		}
		// Wire the session provider for forwarding transit tunnel messages
		r.inboundHandler.SetSessionProvider(r)
		// give inboundHandler access to the MessageProcessor so that
		// decrypted messages from exploratory tunnels are dispatched as I2NP.
		r.inboundHandler.SetProcessor(r.messageRouter.GetProcessor())
		log.WithFields(logger.Fields{"at": "initializeMessageRouter"}).Debug("InboundMessageHandler wired as TunnelData handler with participant manager and session provider for transit forwarding")
	}
}

// wireTunnelGatewayHandler wires the inbound-gateway (IBGW) handler for
// TunnelGateway (type 19) messages. A type-19 carries an opaque payload that a
// real gateway injects into the tunnel named by its TunnelID field: it builds
// delivery instructions, fragments to the tunnel block size, encrypts one AES
// layer per hop, and emits type-18 TunnelData at hop 0 (i2np.rst TunnelGateway;
// tunnel-message.rst gateway preprocessing; i2pd Tunnel.cpp HandleTunnelGatewayMsg
// treats the payload as opaque and calls tunnel->SendTunnelDataMsg).
//
// The payload is injected verbatim regardless of its inner I2NP type, including
// build replies: i2pd wraps a build reply in a TunnelGateway when the reply
// gateway is remote (TransitTunnel.cpp CreateTunnelGatewayMsg) and injects it
// into the reply tunnel even when the gateway is local (SendTunnelDataMsg). The
// reply is processed at the tunnel's ENDPOINT after decryption, not at the
// gateway, so the gateway must never consume it.
func (r *Router) wireTunnelGatewayHandler() {
	var pool *tunnel.Pool
	if r.tunnelManager != nil {
		pool = r.tunnelManager.GetInboundPool()
	}
	processor := r.messageRouter.GetProcessor()
	r.messageRouter.GetProcessor().SetTunnelGatewayHandler(&tunnelGatewayDispatcher{
		inboundPool: pool,
		sessions:    r,
		localDeliver: func(_ tunnel.TunnelID, payload []byte) error {
			// Zero-hop inbound: we are the endpoint, so parse the inner I2NP and
			// dispatch it through the processor (DTLocal), mirroring the
			// control-plane endpoint's handler.
			inner := &i2np.BaseI2NPMessage{}
			if err := inner.UnmarshalBinary(payload); err != nil {
				if err2 := inner.UnmarshalShortI2NP(payload); err2 != nil {
					return oops.Errorf("parse inner I2NP for zero-hop tunnel: %v", err2)
				}
			}
			inner.SetReceivedViaTunnel(true)
			return processor.ProcessMessage(inner)
		},
	})
	log.WithFields(logger.Fields{"at": "initializeMessageRouter"}).Debug("TunnelGateway IBGW dispatcher wired into message processor")
}

// tunnelGatewayDispatcher implements i2np.TunnelGatewayHandler as the inbound
// gateway (IBGW) role: it injects a received type-19 payload into the inbound
// tunnel named by the gateway's TunnelID field, rather than consuming it as our
// own traffic.
type tunnelGatewayDispatcher struct {
	// inboundPool resolves the destination's inbound tunnel by ID. Only tunnels
	// WE built retain the full per-hop layer set, so injection is limited to our
	// own inbound tunnels; a payload for an unknown tunnel fails closed.
	inboundPool *tunnel.Pool
	// sessions obtains the transport session to hop 0 so the layered records can
	// be handed off as type-18 TunnelData.
	sessions i2np.SessionProvider
	// localDeliver processes an opaque payload in our own router context. It is
	// used for zero-hop inbound tunnels, where we are simultaneously the gateway
	// and the endpoint: there is no remote hop 0 to forward layered records to,
	// so the inner I2NP is dispatched straight to the message processor (DTLocal
	// semantics), exactly as the tunnel's registered control-plane endpoint would.
	localDeliver func(tunnelID tunnel.TunnelID, payload []byte) error
}

// HandleGateway injects a TunnelGateway payload into its inbound tunnel.
//
// The payload is treated as opaque and injected verbatim, regardless of its
// inner I2NP type. A gateway never consumes the payload it forwards; even a
// build reply wrapped in a type-19 is injected into the reply tunnel and
// processed at the tunnel's endpoint after decryption (i2pd TransitTunnel.cpp
// injects the reply via SendTunnelDataMsg/CreateTunnelGatewayMsg rather than
// handling it at the gateway).
func (d *tunnelGatewayDispatcher) HandleGateway(tunnelID tunnel.TunnelID, payload []byte) error {
	// BUG-4 fix: use the short-format minimum (9 bytes) as the floor so that
	// valid 9–15 byte short I2NP messages are not rejected before the fallback
	// path is attempted. The previous guard of < 16 was too strict.
	if len(payload) < i2np.ShortI2NPHeaderSize {
		return oops.Errorf("TunnelGateway payload too short: %d bytes", len(payload))
	}

	// Inject the opaque payload into the inbound tunnel named by the gateway
	// field. The reference (i2pd HandleTunnelGatewayMsg) forwards the payload
	// verbatim without inspecting its inner type.
	return d.injectIntoInboundTunnel(tunnelID, payload)
}

// injectIntoInboundTunnel performs the IBGW role for an opaque payload: resolve
// the inbound tunnel by ID, build DTLocal delivery instructions, fragment, apply
// every hop's encryption layer, and hand the resulting type-18 records to hop 0.
func (d *tunnelGatewayDispatcher) injectIntoInboundTunnel(tunnelID tunnel.TunnelID, payload []byte) error {
	if d.inboundPool == nil {
		return oops.Errorf("TunnelGateway: no inbound pool to inject tunnel %d into", tunnelID)
	}
	state, ok := d.inboundPool.GetTunnel(tunnelID)
	if !ok {
		// Fail closed: we are not the gateway of this tunnel (or it is gone), so
		// there is nothing to inject into. The reference logs "Tunnel not found"
		// and drops the message.
		return oops.Errorf("TunnelGateway: inbound tunnel %d not found; cannot inject", tunnelID)
	}
	if state.GetState() != tunnel.TunnelReady {
		return oops.Errorf("TunnelGateway: inbound tunnel %d is not ready; cannot inject", tunnelID)
	}

	// Zero-hop inbound tunnel: we are simultaneously the gateway (IBGW) and the
	// endpoint (IBEP), so there is no remote hop 0 to forward layered records to
	// and no per-hop layer set to apply (the build short-circuited before
	// retaining any). The payload is destined for our own router context, so
	// dispatch it locally (DTLocal) rather than trying to build a creator-side
	// gateway — which would fail with ErrNoLayerKeys. This is the path a NAT'd
	// router hits constantly after auto-falling-back to zero-hop inbound tunnels.
	if len(state.Hops) == 0 {
		return d.deliverLocal(tunnelID, payload)
	}

	// The creator-side gateway applies every hop's layer and fragments to the
	// tunnel block size. DTLocal delivery: the tunnel's endpoint consumes the
	// payload in its own router context, which is how a gateway forwards traffic
	// injected for a destination reached through that inbound tunnel.
	gw, err := state.CreatorGateway()
	if err != nil {
		return oops.Wrapf(err, "TunnelGateway: inbound tunnel %d cannot encapsulate traffic", tunnelID)
	}
	records, err := gw.SendWithDelivery(payload, tunnel.LocalDelivery())
	if err != nil {
		return oops.Wrapf(err, "TunnelGateway: failed to encapsulate payload for tunnel %d", tunnelID)
	}

	// Hand each layered record to hop 0 as type-18 TunnelData addressed with
	// hop 0's own receive tunnel ID.
	hopReceiveID := gw.HopReceiveTunnelID()
	gatewayHash := state.GatewayHash
	if d.sessions == nil {
		return oops.Errorf("TunnelGateway: no session provider to send tunnel %d records", tunnelID)
	}
	session, err := d.sessions.GetSessionByHash(gatewayHash)
	if err != nil {
		return oops.Wrapf(err, "TunnelGateway: no session to hop 0 of tunnel %d", tunnelID)
	}
	for i, record := range records {
		msg, err := tunnelRecordToTunnelData(hopReceiveID, record)
		if err != nil {
			return oops.Wrapf(err, "TunnelGateway: malformed record %d/%d for tunnel %d", i+1, len(records), tunnelID)
		}
		if err := session.QueueSendI2NP(msg); err != nil {
			return oops.Wrapf(err, "TunnelGateway: failed to send record %d/%d to hop 0 of tunnel %d", i+1, len(records), tunnelID)
		}
	}

	log.WithFields(logger.Fields{
		"outer_tunnel_id": tunnelID,
		"hop_receive_id":  hopReceiveID,
		"records":         len(records),
		"payload_size":    len(payload),
	}).Debug("TunnelGateway: injected payload into inbound tunnel as type-18 records")
	return nil
}

// deliverLocal dispatches an opaque payload to our own router context, the
// DTLocal semantics a zero-hop inbound tunnel's endpoint would apply. It parses
// the inner I2NP (full header, then short-header fallback) and feeds it to the
// message processor, marking it tunnel-delivered for the DatabaseStore
// reply-token security rule — mirroring InboundMessageHandler's control-plane
// handler. A zero-hop tunnel has no remote hop 0, so this replaces the
// layer-and-forward path that multi-hop inbound tunnels use.
func (d *tunnelGatewayDispatcher) deliverLocal(tunnelID tunnel.TunnelID, payload []byte) error {
	if d.localDeliver == nil {
		return oops.Errorf("TunnelGateway: zero-hop inbound tunnel %d has no local delivery path", tunnelID)
	}
	if err := d.localDeliver(tunnelID, payload); err != nil {
		return oops.Wrapf(err, "TunnelGateway: failed to deliver payload locally for zero-hop tunnel %d", tunnelID)
	}
	log.WithFields(logger.Fields{
		"outer_tunnel_id": tunnelID,
		"payload_size":    len(payload),
		"hop_count":       0,
	}).Debug("TunnelGateway: delivered payload locally for zero-hop inbound tunnel")
	return nil
}

// tunnelRecordToTunnelData wraps a 1028-byte layered record in a type-18
// TunnelData addressed to hopReceiveID. The first 4 bytes of the record are the
// in-clear next-hop ID, which the TunnelData envelope carries separately, so the
// envelope payload is the remaining 1024 bytes.
func tunnelRecordToTunnelData(hopReceiveID tunnel.TunnelID, record []byte) (*i2np.TunnelDataMessage, error) {
	if len(record) != tunnel.TunnelMessageSize {
		return nil, oops.Errorf("tunnel record must be %d bytes, got %d", tunnel.TunnelMessageSize, len(record))
	}
	var payload [i2np.TunnelDataPayloadSize]byte
	copy(payload[:], record[tunnel.TunnelIDSize:])
	return i2np.NewTunnelDataMessage(hopReceiveID, payload), nil
}

// wireBuildRecordIdentity wires router identity and crypto keys for build record decryption.
func (r *Router) wireBuildRecordIdentity() error {
	routerHash, err := r.getOurRouterHash()
	if err != nil {
		return oops.Wrapf(err, "failed to derive router hash for build-record identity")
	}
	privKeyBytes := r.keystore.GetEncryptionPrivateKey().Bytes()
	r.messageRouter.GetProcessor().SetOurRouterHash(routerHash)
	r.messageRouter.GetProcessor().SetOurPrivateKey(privKeyBytes)
	// Propagate our router hash to the tunnel manager so pools can set
	// ReplyGateway correctly. Without this, the last hop in every build
	// sends the reply to an all-zeros peer and builds always expire.
	if r.tunnelManager != nil {
		r.tunnelManager.SetOurRouterHash(routerHash)
	}
	if r.i2cpServer != nil {
		r.i2cpServer.SetRouterHash(routerHash)
	}
	log.WithFields(logger.Fields{"at": "initializeMessageRouter"}).Debug("MessageProcessor identity, decryptor, and private key wired for build record decryption")
	return nil
}

// wireI2CPTunnelBuilder wires the tunnel manager into the I2CP server.
func (r *Router) wireI2CPTunnelBuilder() {
	if r.i2cpServer != nil && r.tunnelManager != nil {
		r.i2cpServer.SetTunnelBuilder(r.tunnelManager)
		log.WithFields(logger.Fields{"at": "initializeMessageRouter"}).Debug("I2CP server: tunnel builder wired after tunnel manager initialization")
	}
}

// configureRouterHashOnPools sets the router's hash on both tunnel pools.
// This must be done before starting maintenance to ensure build requests
// have valid identity information.
func (r *Router) configureRouterHashOnPools(inboundPool, outboundPool *tunnel.Pool) error {
	routerHash, err := r.getOurRouterHash()
	if err != nil {
		return err
	}

	// CRITICAL: Verify hash is valid before setting
	if len(routerHash) == 0 {
		return oops.Errorf("router hash is empty after computation")
	}

	// Log the hash being set (a hex prefix for debugging)
	hashHex := routerHash.String()
	if len(hashHex) > maxLoggedHashChars {
		hashHex = hashHex[:maxLoggedHashChars]
	}

	if outboundPool != nil {
		outboundPool.SetRouterHash(routerHash)
		log.WithFields(logger.Fields{
			"at":          "configureRouterHashOnPools",
			"pool":        "outbound",
			"router_hash": hashHex,
		}).Debug("Router hash set on outbound pool")
	}
	if inboundPool != nil {
		inboundPool.SetRouterHash(routerHash)
		log.WithFields(logger.Fields{
			"at":          "configureRouterHashOnPools",
			"pool":        "inbound",
			"router_hash": hashHex,
		}).Debug("Router hash set on inbound pool")
	}
	return nil
}

// configureInboundPoolPolicy configures hop count and auto-fallback for the inbound pool.
// Returns true if zero-hop mode is enabled.
func (r *Router) configureInboundPoolPolicy(inboundPool *tunnel.Pool) bool {
	if inboundPool == nil {
		return false
	}

	zeroHopInbound := r.cfg != nil && (r.cfg.Hidden || r.cfg.AlwaysZeroHopInbound)
	if zeroHopInbound {
		if err := inboundPool.SetHopCount(0); err != nil {
			log.WithError(err).Error("Failed to enable zero-hop inbound tunnels")
		} else {
			log.WithFields(logger.Fields{
				"at":                      "configureInboundPoolPolicy",
				"hidden":                  r.cfg.Hidden,
				"always_zero_hop_inbound": r.cfg.AlwaysZeroHopInbound,
			}).Info("Inbound exploratory pool configured for zero-hop tunnels")
		}
	} else {
		// Wire auto-fallback: after autoFallbackThreshold consecutive build
		// timeouts, automatically switch to 0-hop inbound when no public
		// address is confirmed.
		inboundPool.SetAutoFallbackCheck(func() bool {
			return r.collectBestExternalAddr() == ""
		})
	}
	return zeroHopInbound
}

// configureOutboundPoolPolicy configures hop count and auto-fallback for the outbound pool.
// Returns true if one-hop mode is enabled.
func (r *Router) configureOutboundPoolPolicy(outboundPool *tunnel.Pool) bool {
	if outboundPool == nil {
		return false
	}

	oneHopOutbound := r.cfg != nil && (r.cfg.Hidden || r.cfg.AlwaysOneHopOutbound)
	if oneHopOutbound {
		if err := outboundPool.SetHopCount(1); err != nil {
			log.WithError(err).Error("Failed to enable one-hop outbound tunnels")
		} else {
			log.WithFields(logger.Fields{
				"at":                      "configureOutboundPoolPolicy",
				"hidden":                  r.cfg.Hidden,
				"always_one_hop_outbound": r.cfg.AlwaysOneHopOutbound,
			}).Info("Outbound exploratory pool configured for one-hop tunnels")
		}
	} else {
		// Wire auto-fallback: after autoFallbackThreshold consecutive outbound
		// build timeouts with no public address, switch to 1-hop outbound.
		outboundPool.SetAutoFallbackCheck(func() bool {
			return r.collectBestExternalAddr() == ""
		})
	}
	return oneHopOutbound
}

// wireReplyTunnelProviders configures reply tunnel providers for both pools.
// This enables TUNNEL delivery mode instead of ROUTER delivery mode,
// which works better behind NAT.
func (r *Router) wireReplyTunnelProviders(inboundPool, outboundPool *tunnel.Pool) {
	if inboundPool == nil {
		return
	}

	makeProvider := func(pool *tunnel.Pool) func() (tunnel.TunnelID, common.Hash, bool) {
		return func() (tunnel.TunnelID, common.Hash, bool) {
			active := pool.GetActiveTunnels()
			if len(active) == 0 {
				return 0, common.Hash{}, false
			}
			// Prefer the oldest active tunnel for stability.
			if len(active[0].Hops) > 0 {
				return active[0].ID, active[0].Hops[0], true
			}
			return active[0].ID, common.Hash{}, true
		}
	}

	inboundPool.SetReplyTunnelProvider(makeProvider(inboundPool))
	if outboundPool != nil {
		outboundPool.SetReplyTunnelProvider(makeProvider(inboundPool))
	}
}

// startPoolMaintenance starts maintenance goroutines for both tunnel pools.
func (r *Router) startPoolMaintenance(tm *i2np.TunnelManager, inboundPool, outboundPool *tunnel.Pool) {
	for _, pool := range []*tunnel.Pool{inboundPool, outboundPool} {
		if pool == nil {
			continue
		}
		pool.SetTunnelBuilder(tm)
		pool.SetPeerTracker(r.netdb.PeerTracker)
		if err := pool.StartMaintenance(); err != nil {
			log.WithError(err).Error("Failed to start tunnel pool maintenance")
		}
	}
}

// launchInboundReadinessWatcher launches a goroutine that monitors inbound pool
// readiness and closes the gate channel when ready or on timeout.
func (r *Router) launchInboundReadinessWatcher(inboundPool, outboundPool *tunnel.Pool, inboundReady chan struct{}) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		deadline := time.NewTimer(2 * tunnel.BuildTimeout)
		defer deadline.Stop()
		poll := time.NewTicker(500 * time.Millisecond)
		defer poll.Stop()

		r.runInboundReadinessLoop(inboundPool, outboundPool, inboundReady, deadline, poll)
	}()
}

// runInboundReadinessLoop polls for inbound pool readiness with timeout handling.
func (r *Router) runInboundReadinessLoop(inboundPool, outboundPool *tunnel.Pool, inboundReady chan struct{}, deadline *time.Timer, poll *time.Ticker) {
	var buildingOnlySince time.Time

	for {
		select {
		case <-r.ctx.Done():
			close(inboundReady)
			return
		case <-deadline.C:
			r.handleInboundReadinessTimeout(inboundPool, outboundPool, inboundReady)
			return
		case <-poll.C:
			if r.shouldTriggerEarlyInboundFallback(inboundPool, &buildingOnlySince) {
				r.handleInboundReadinessTimeout(inboundPool, outboundPool, inboundReady)
				return
			}
			if r.checkInboundPoolReady(inboundPool, inboundReady) {
				return
			}
		}
	}
}

// shouldTriggerEarlyInboundFallback detects an inbound startup stall where
// builds are in flight but no tunnel ever becomes ready for an extended period.
func (r *Router) shouldTriggerEarlyInboundFallback(inboundPool *tunnel.Pool, buildingOnlySince *time.Time) bool {
	if inboundPool == nil {
		if buildingOnlySince != nil {
			*buildingOnlySince = time.Time{}
		}
		return false
	}

	stats := inboundPool.GetPoolStats()
	if stats.Active > 0 {
		*buildingOnlySince = time.Time{}
		return false
	}

	if stats.Building == 0 {
		*buildingOnlySince = time.Time{}
		return false
	}

	now := time.Now()
	if buildingOnlySince.IsZero() {
		*buildingOnlySince = now
		return false
	}

	const earlyFallbackAfter = 30 * time.Second
	if now.Sub(*buildingOnlySince) < earlyFallbackAfter {
		return false
	}

	log.WithFields(logger.Fields{
		"at":                       "runInboundReadinessLoop",
		"active_tunnels":           stats.Active,
		"building_tunnels":         stats.Building,
		"building_only_duration":   now.Sub(*buildingOnlySince),
		"early_fallback_threshold": earlyFallbackAfter,
	}).Warn("inbound startup stalled in building-only state; triggering early fallback")
	return true
}

// checkInboundPoolReady checks if the inbound pool has active tunnels.
func (r *Router) checkInboundPoolReady(inboundPool *tunnel.Pool, inboundReady chan struct{}) bool {
	if inboundPool != nil && len(inboundPool.GetActiveTunnels()) > 0 {
		log.WithFields(logger.Fields{
			"at": "launchInboundReadinessWatcher",
		}).Debug("inbound pool ready; releasing outbound pool startup gate")
		close(inboundReady)
		return true
	}
	return false
}

// handleInboundReadinessTimeout handles the case when inbound pool doesn't
// become ready within the timeout period.
func (r *Router) handleInboundReadinessTimeout(inboundPool, outboundPool *tunnel.Pool, inboundReady chan struct{}) {
	log.WithFields(logger.Fields{
		"at":      "handleInboundReadinessTimeout",
		"timeout": replyTimeoutMultiplier * tunnel.BuildTimeout,
	}).Warn("inbound pool readiness timeout; enforcing fallback before releasing outbound gate")

	// Force outbound to 1-hop first
	if outboundPool != nil {
		if err := outboundPool.SetHopCount(1); err != nil {
			log.WithFields(logger.Fields{
				"at":    "handleInboundReadinessTimeout",
				"error": err.Error(),
			}).Warn("failed to force outbound exploratory pool to one-hop")
		}
	}

	// Force inbound to 0-hop
	if inboundPool != nil {
		if err := inboundPool.SetHopCount(0); err != nil {
			log.WithFields(logger.Fields{
				"at":    "handleInboundReadinessTimeout",
				"error": err.Error(),
			}).Warn("failed to force inbound exploratory pool to zero-hop")
		}
		inboundPool.RunMaintenanceNow()
	}

	// Wait for 0-hop inbound to appear
	r.waitForFallbackInbound(inboundPool, inboundReady)
}

// waitForFallbackInbound waits up to 5s for 0-hop inbound tunnel after fallback.
func (r *Router) waitForFallbackInbound(inboundPool *tunnel.Pool, inboundReady chan struct{}) {
	fallbackPoll := time.NewTicker(300 * time.Millisecond)
	fallbackDeadline := time.NewTimer(5 * time.Second)
	defer fallbackPoll.Stop()
	defer fallbackDeadline.Stop()

	r.runFallbackInboundLoop(inboundPool, inboundReady, fallbackDeadline, fallbackPoll)
}

// runFallbackInboundLoop polls for fallback inbound pool readiness with timeout.
func (r *Router) runFallbackInboundLoop(inboundPool *tunnel.Pool, inboundReady chan struct{}, deadline *time.Timer, poll *time.Ticker) {
	for {
		select {
		case <-r.ctx.Done():
			close(inboundReady)
			return
		case <-deadline.C:
			r.handleFallbackTimeout(inboundReady)
			return
		case <-poll.C:
			if r.checkFallbackInboundReady(inboundPool, inboundReady) {
				return
			}
		}
	}
}

// handleFallbackTimeout handles the secondary fallback readiness timeout.
func (r *Router) handleFallbackTimeout(inboundReady chan struct{}) {
	log.WithFields(logger.Fields{
		"at": "waitForFallbackInbound",
	}).Warn("secondary fallback readiness timeout; releasing outbound gate")
	close(inboundReady)
}

// checkFallbackInboundReady checks if the fallback inbound pool has active tunnels.
func (r *Router) checkFallbackInboundReady(inboundPool *tunnel.Pool, inboundReady chan struct{}) bool {
	if inboundPool != nil && len(inboundPool.GetActiveTunnels()) > 0 {
		log.WithFields(logger.Fields{
			"at": "waitForFallbackInbound",
		}).Debug("0-hop inbound ready after fallback; releasing outbound gate")
		close(inboundReady)
		return true
	}
	return false
}

// launchProactiveFallbackChecks starts goroutines that trigger auto-fallback
// after one build timeout if no tunnels are established.
func (r *Router) launchProactiveFallbackChecks(inboundPool, outboundPool *tunnel.Pool, zeroHopInbound, oneHopOutbound bool) {
	if !zeroHopInbound && inboundPool != nil {
		r.launchInboundFallbackCheck(inboundPool)
	}

	if !oneHopOutbound && outboundPool != nil {
		r.launchOutboundFallbackCheck(outboundPool)
	}
}

// launchInboundFallbackCheck starts a goroutine to trigger inbound fallback after timeout.
// After a full build-timeout window (plus a small grace) has elapsed with zero
// active tunnels, the current hop configuration has demonstrably failed to build
// any tunnel. That is stronger, direct evidence of unreachability than the
// address-form heuristic used by TriggerAutoFallbackCheck, so we force the
// fallback unconditionally and immediately run a maintenance cycle to build the
// reduced-hop (zero-hop inbound) tunnel without waiting for the next ticker.
func (r *Router) launchInboundFallbackCheck(pool *tunnel.Pool) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		select {
		case <-r.ctx.Done():
			return
		case <-time.After(tunnel.BuildTimeout + 5*time.Second):
			if len(pool.GetActiveTunnels()) == 0 {
				pool.ForceAutoFallback()
				pool.RunMaintenanceNow()
			}
		}
	}()
}

// launchOutboundFallbackCheck starts a goroutine to trigger outbound fallback after timeout.
// See launchInboundFallbackCheck: zero active tunnels after the build-timeout
// window is direct evidence the current outbound hop configuration cannot
// complete, so the fallback to one-hop is forced regardless of the address-form
// reachability heuristic.
func (r *Router) launchOutboundFallbackCheck(pool *tunnel.Pool) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		select {
		case <-r.ctx.Done():
			return
		case <-time.After(tunnel.BuildTimeout + 5*time.Second):
			if len(pool.GetActiveTunnels()) == 0 {
				pool.ForceAutoFallback()
				pool.RunMaintenanceNow()
			}
		}
	}()
}

// initializeTunnelManager creates and configures the tunnel manager for building and maintaining tunnels.
// The tunnel manager coordinates tunnel building, maintains tunnel pools, and handles tunnel lifecycle.
func (r *Router) initializeTunnelManager() error {
	// Build the manager from the operator's tunnel config so the documented
	// pool knobs (tunnel.min_pool_size, max_pool_size, length, lifetime,
	// build_retries, replace_before_expiration, maintenance_interval) actually
	// reach the inbound/outbound pools. NewTunnelManager() would use the
	// hardcoded DefaultPoolConfig() and silently ignore every one of them.
	// Fall back to defaults only when the router has no tunnel config.
	tunnelCfg := config.Defaults().Tunnel
	if r.cfg != nil && r.cfg.Tunnel != nil {
		tunnelCfg = *r.cfg.Tunnel
	}
	// Create tunnel manager with NetDB as peer selector
	tm := i2np.NewTunnelManagerWithConfig(r.netdb, tunnelCfg)

	// Set router as session provider for sending tunnel build messages
	tm.SetSessionProvider(r)

	// Assign to router field with lock protection
	r.runMux.Lock()
	r.tunnelManager = tm
	r.runMux.Unlock()

	// Get tunnel pools
	outboundPool := tm.GetOutboundPool()
	inboundPool := tm.GetInboundPool()

	// Set router hash on pools before starting maintenance
	if err := r.configureRouterHashOnPools(inboundPool, outboundPool); err != nil {
		return oops.Wrapf(err, "failed to configure router hash on tunnel pools")
	}

	// Configure pool policies (hop count, auto-fallback) before starting maintenance
	zeroHopInbound := r.configureInboundPoolPolicy(inboundPool)
	oneHopOutbound := r.configureOutboundPoolPolicy(outboundPool)

	// Gate outbound pool's first build on inbound readiness
	inboundReady := make(chan struct{})
	if outboundPool != nil {
		outboundPool.SetStartupGate(inboundReady)
	}

	// Wire reply tunnel providers for both pools
	r.wireReplyTunnelProviders(inboundPool, outboundPool)

	// Start maintenance on both pools
	r.startPoolMaintenance(tm, inboundPool, outboundPool)

	// Launch watcher for inbound pool readiness
	r.launchInboundReadinessWatcher(inboundPool, outboundPool, inboundReady)

	// Launch proactive fallback checks after one build timeout
	r.launchProactiveFallbackChecks(inboundPool, outboundPool, zeroHopInbound, oneHopOutbound)

	log.WithFields(logger.Fields{
		"at":            "initializeTunnelManager",
		"inbound_pool":  inboundPool != nil,
		"outbound_pool": outboundPool != nil,
		"peer_tracker":  r.netdb.PeerTracker != nil,
	}).Debug("Tunnel pools configured and maintenance started")

	log.WithFields(logger.Fields{
		"peer_selector": "netdb",
		"pools_created": true,
	}).Debug("Tunnel manager initialized with peer selection")
	return nil
}

// initializeGarlicRouter sets up garlic message forwarding for non-LOCAL delivery types.
// This enables DESTINATION (0x01), ROUTER (0x02), and TUNNEL (0x03) garlic clove deliveries.
func (r *Router) initializeGarlicRouter() {
	// Get our router identity hash for reflexive delivery detection
	routerHash, err := r.getOurRouterHash()
	if err != nil {
		log.WithError(err).Error("Failed to get our router hash - garlic routing may not properly detect self-addressed messages")
		// Continue with zero hash; the router can still function but reflexive routing won't work
	}

	// Wrap StdNetDB with adapter to match GarlicNetDB interface
	garlicNetDB := newNetDBAdapter(r.netdb)

	// Get tunnel pool from tunnel manager if available, otherwise nil
	var tunnelPool *tunnel.Pool
	if r.tunnelManager != nil {
		tunnelPool = r.tunnelManager.GetOutboundPool()
	}

	// Create garlic message router with router infrastructure. The drain worker
	// pool size and queue depth are fed from performance.worker_pool_size and
	// performance.message_queue_size (C1: these knobs previously never reached
	// behavior). Zero/unset selects the built-in defaults.
	var workerPoolSize, queueBuffer int
	if r.cfg != nil && r.cfg.Performance != nil {
		workerPoolSize = r.cfg.Performance.WorkerPoolSize
		queueBuffer = r.cfg.Performance.MessageQueueSize
	}
	gr := NewGarlicMessageRouterWithLimits(
		garlicNetDB,         // NetDB for LeaseSet/RouterInfo lookups
		r.transports.Load(), // Transport for sending to peer routers
		tunnelPool,          // Tunnel pool for DESTINATION and TUNNEL delivery
		routerHash,          // Our identity for reflexive routing
		workerPoolSize,      // performance.worker_pool_size
		queueBuffer,         // performance.message_queue_size
	)

	// Set bidirectional references for LOCAL delivery recursion
	gr.SetMessageProcessor(r.messageRouter.GetProcessor())
	r.messageRouter.GetProcessor().SetCloveForwarder(gr)

	// Protect write to garlicRouter field
	r.runMux.Lock()
	r.garlicRouter = gr
	r.runMux.Unlock()

	log.WithFields(logger.Fields{
		"our_hash":        logutil.HashPrefix(routerHash),
		"tunnel_support":  tunnelPool != nil,
		"transport_ready": r.transports.Load() != nil,
		"netdb_ready":     r.netdb != nil,
	}).Debug("Garlic message router initialized for non-LOCAL clove forwarding")
}

// wireGarlicSessionManager creates a GarlicSessionManager from the router's X25519
// encryption private key and injects it into the MessageProcessor for decrypting
// inbound garlic messages.
func (r *Router) wireGarlicSessionManager() {
	privKeyBytes := r.keystore.GetEncryptionPrivateKey().Bytes()
	var privKey [32]byte
	copy(privKey[:], privKeyBytes)

	// DIAGNOSTIC: Log what private key is being used for garlic decryption
	privKeyHex := fmt.Sprintf("%x", privKey[:8])
	log.WithFields(logger.Fields{
		"at":                     "wireGarlicSessionManager",
		"encryption_privkey_hex": privKeyHex,
	}).Debug("Creating garlic session manager with encryption private key")

	garlicMgr, err := i2np.NewGarlicSessionManager(privKey)
	if err != nil {
		log.WithError(err).Error("Failed to create garlic session manager — inbound garlic decryption will fail")
		return
	}

	// DIAGNOSTIC: Verify the public key that will be used for decryption
	pubKey := garlicMgr.GetPublicKey()
	pubKeyHex := fmt.Sprintf("%x", pubKey[:8])
	log.WithFields(logger.Fields{
		"at":                "wireGarlicSessionManager",
		"garlic_pubkey_hex": pubKeyHex,
		"full_pubkey_hex":   fmt.Sprintf("%x", pubKey[:]),
	}).Debug("Garlic session manager created - this is the key peers must use to encrypt to us")

	r.messageRouter.GetProcessor().SetGarlicSessionManager(garlicMgr)
	if r.tunnelManager != nil {
		r.tunnelManager.SetGarlicKeyRegistrar(garlicMgr)
	}
	// Give the inbound handler the same manager so it can decrypt TunnelData
	// frames addressed to tunnelID 0 - the dialect peers use to answer an inbound
	// short-tunnel build (garlic keyed by the one-time tag the tunnel manager
	// registered). Without this, those frames hit the unregistered-tunnel error
	// and every inbound build reply is dropped before decryption (L-01).
	if r.inboundHandler != nil {
		r.inboundHandler.SetRouterGarlicSessionManager(garlicMgr)
	}
	// Start the ratchet cleanup loop, bounded by the router's lifecycle context.
	// It periodically evicts expired sessions AND one-time garlic reply keys
	// whose build reply never arrived (GN-009); without it those keys grow
	// unbounded at the inbound-build rate. The loop exits on r.ctx cancellation,
	// so it adds no goroutine past Stop().
	garlicMgr.StartCleanupLoop(r.ctx)

	// Track it so Close() can release the ratchet NS-replay-cache goroutine it
	// owns; otherwise one goroutine leaks per router lifecycle (I2P-A-1).
	r.garlicSessionManagers = append(r.garlicSessionManagers, garlicMgr)
	log.WithFields(logger.Fields{"at": "wireGarlicSessionManager"}).Debug("Garlic session manager wired into message processor")
}

// getOurRouterHash returns our router's identity hash.
// The identity hash depends only on the identity keypair, so the keystore
// caches it; this returns the cached value without reconstructing a RouterInfo.
// Returns an error if the hash cannot be computed.
func (r *Router) getOurRouterHash() (common.Hash, error) {
	r.keystoreMux.RLock()
	ks := r.keystore
	r.keystoreMux.RUnlock()
	if ks == nil {
		return common.Hash{}, oops.Errorf("router keystore not available (router may be shutting down)")
	}

	// The keystore caches the identity hash keyed by the identity fingerprint,
	// so this is cheap on the periodic cadence and never builds a default-caps
	// / netId-2 throwaway RouterInfo.
	hash, err := ks.IdentHash()
	if err != nil {
		return common.Hash{}, oops.Wrapf(err, "failed to compute router identity hash")
	}

	log.WithFields(logger.Fields{
		"at":               "getOurRouterHash",
		"router_info_hash": logutil.HashPrefix(hash),
	}).Debug("Router identity hash (cached) - peers will look us up with this hash")

	return hash, nil
}
