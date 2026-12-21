package router

import (
	"context"
	"encoding/binary"
	"time"

	"github.com/samber/oops"

	"github.com/go-i2p/logger"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"

	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/netdb"
	"github.com/go-i2p/go-i2p/lib/transport"
	ntcp "github.com/go-i2p/go-i2p/lib/transport/ntcp2"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
)

// logSubsystemStop logs a subsystem shutdown event with standard fields.
// This reduces duplication across the various stopXxx methods.

// stopPublisher shuts down the NetDB publisher if it is running.
// The publisher periodically republishes our RouterInfo and LeaseSets to floodfill routers.
func (r *Router) stopPublisher() {
	if r.publisher != nil {
		r.publisher.Stop()
		r.publisher = nil
		logSubsystemStop("(Router) stopPublisher", "NetDB publisher")
	}
}

// stopExplorer shuts down the NetDB explorer if it is running.
func (r *Router) stopExplorer() {
	if r.explorer != nil {
		r.explorer.Stop()
		r.explorer = nil
		log.WithFields(logger.Fields{"at": "stopExplorer"}).Debug("NetDB explorer stopped")
	}
}

// stopFloodfillServer shuts down the floodfill server if it is running.
func (r *Router) stopFloodfillServer() {
	if r.floodfillServer != nil {
		r.floodfillServer.Stop()
		r.floodfillServer = nil
		log.WithFields(logger.Fields{"at": "stopFloodfillServer"}).Debug("Floodfill server stopped")
	}
}

// startFloodfillServer instantiates a FloodfillServer backed by the current NetDB
// and transport muxer. Floodfill serving is disabled by default; set
// netdb.floodfill_enabled in the config to enable it.
func (r *Router) startFloodfillServer() {
	muxer := r.transports.Load()
	if r.netdb == nil || muxer == nil {
		log.WithFields(logger.Fields{"at": "startFloodfillServer"}).Debug("Floodfill server deferred: NetDB or transport muxer not ready")
		return
	}
	adapter := &floodfillTransportAdapter{muxer: muxer, db: r.netdb}
	cfg := netdb.DefaultFloodfillConfig()
	if r.cfg != nil && r.cfg.NetDB != nil {
		cfg.Enabled = r.cfg.NetDB.FloodfillEnabled
	}
	ourHash, err := r.getOurRouterHash()
	if err == nil {
		cfg.OurHash = ourHash
	}
	r.floodfillServer = netdb.NewFloodfillServer(r.netdb, adapter, cfg)
	if r.messageRouter != nil {
		r.messageRouter.GetProcessor().SetFloodfillReplicator(r.floodfillServer)
	}
	// ntcp2.rst §"RouterInfo Block": a data-phase RouterInfo block whose flag bit
	// 0 requests flooding must be flooded to the nearest floodfills. Transports
	// are built before the mainloop reaches this step, so the flooder is wired
	// here rather than at transport construction.
	r.attachRouterInfoFlooder(muxer)
	log.WithField("enabled", cfg.Enabled).Info("Floodfill server started")
}

// attachRouterInfoFlooder gives each transport that can receive data-phase
// RouterInfo blocks access to the floodfill server's flood dispatch.
func (r *Router) attachRouterInfoFlooder(muxer *transport.TransportMuxer) {
	if muxer == nil || r.floodfillServer == nil {
		return
	}
	for _, t := range muxer.GetTransports() {
		if ntcp2T, ok := t.(*ntcp.NTCP2Transport); ok {
			ntcp2T.SetRouterInfoFlooder(r.floodfillServer)
		}
	}
}

// startExplorer instantiates and starts the NetDB explorer. The explorer
// actively discovers new peers by performing iterative lookups for random keys,
// improving peer diversity over time. It requires a running tunnel pool.
func (r *Router) startExplorer() error {
	if r.netdb == nil {
		return oops.Errorf("NetDB explorer deferred: NetDB not ready")
	}
	var tunnelPool *tunnel.Pool
	if r.tunnelManager != nil {
		tunnelPool = r.tunnelManager.GetOutboundPool()
	}

	cfg := netdb.DefaultExplorerConfig()
	// Honor netdb.exploration_interval as the explorer's base cadence. With the
	// adaptive strategy on (the default) it is the non-urgent reference the
	// strategy brackets; with adaptive off it is the fixed period. Before this
	// the explorer always used the built-in 5-minute default and the operator's
	// setting was a dead knob.
	if r.cfg != nil && r.cfg.NetDB != nil && r.cfg.NetDB.ExplorationInterval > 0 {
		cfg.Interval = r.cfg.NetDB.ExplorationInterval
	}

	ourHash, err := r.getOurRouterHash()
	if err == nil {
		cfg.OurHash = ourHash
	}

	// Build the production lookup transport so the explorer can issue real
	// network DatabaseLookups. The client sends direct (non-tunnelled) lookups
	// over transport sessions and correlates replies by target key. The SAME
	// instance is registered as the processor's reply deliverer so inbound
	// DatabaseStore / DatabaseSearchReply messages wake the blocked lookups.
	muxer := r.transports.Load()
	if muxer != nil && r.messageRouter != nil {
		if r.lookupClient == nil {
			r.lookupClient = netdb.NewDatabaseLookupClient(&publisherTransportAdapter{muxer: muxer})
		}
		cfg.Transport = r.lookupClient
		r.messageRouter.GetProcessor().SetLookupReplyDeliverer(r.lookupClient)
		if r.searchReplyPrefetcher == nil {
			r.searchReplyPrefetcher = netdb.NewSearchReplyPrefetcher(r.netdb, tunnelPool, r.lookupClient, ourHash, 5*time.Second, 4)
		}
		r.messageRouter.GetProcessor().SetSearchReplyHandler(r.searchReplyPrefetcher)
		// If we successfully got ourHash after initialization, update the prefetcher
		// in case it was initially created with a zero hash. This repairs the prefetcher
		// so it can perform peer suggestion lookups instead of silently rejecting them.
		if err == nil && ourHash != (common.Hash{}) {
			r.searchReplyPrefetcher.SetOurHash(ourHash)
		}
	} else {
		return oops.Errorf("NetDB explorer deferred: transport or message router not ready")
	}

	r.explorer = netdb.NewExplorer(r.netdb, tunnelPool, cfg)

	if r.messageRouter != nil {
		r.explorer.SetOurHash(ourHash)
	}

	// Set the inbound pool for tunnel-reply support in discovery lookups.
	// This enables firewalled routers to receive responses via reply tunnels
	// instead of only direct-reply lookups, allowing the NetDB to grow.
	if r.tunnelManager != nil {
		r.explorer.SetInboundPool(r.tunnelManager.GetInboundPool())
	}

	if err := r.explorer.Start(); err != nil {
		r.explorer = nil
		return oops.Wrapf(err, "failed to start NetDB explorer")
	}

	// Now that the lookup client and tunnel pools are ready, wire an on-demand
	// network LeaseSet lookup into the NetDB. This makes .b32.i2p hash lookups
	// for destinations we have never contacted actually query the network
	// (closest floodfills) instead of returning KEY_NOT_FOUND immediately.
	if r.netdb != nil && r.lookupClient != nil {
		r.netdb.SetLeaseSetNetworkLookup(r.lookupLeaseSetFromNetwork)
	}

	log.WithFields(logger.Fields{"at": "startExplorer"}).Debug("NetDB explorer started")
	return nil
}

// leaseSetNetworkLookupTimeout bounds a single on-demand network LeaseSet
// lookup (across all queried floodfills).
const leaseSetNetworkLookupTimeout = 10 * time.Second

// leaseSetNetworkLookupFloodfillCount is the number of closest floodfills
// queried (in order) for an on-demand LeaseSet lookup before giving up.
const leaseSetNetworkLookupFloodfillCount = 3

// lookupLeaseSetFromNetwork performs an on-demand network DatabaseLookup for a
// LeaseSet that is missing locally. It queries the closest floodfill routers
// with a LeaseSet-type lookup; inbound DatabaseStore replies are stored in the
// NetDB by the message processor, so on success the LeaseSet becomes available
// via the local cache. Returns true if the LeaseSet was stored locally.
//
// Installed as the NetDB's LeaseSetNetworkLookup provider. Safe to call from
// NetDB read paths (I2CP HostLookup, naming resolver).
func (r *Router) lookupLeaseSetFromNetwork(hash common.Hash) bool {
	r.runMux.RLock()
	running := r.running
	r.runMux.RUnlock()
	if !running || r.netdb == nil || r.lookupClient == nil {
		return false
	}

	floodfills, err := r.netdb.SelectFloodfillRouters(netdb.RoutingKey(hash, time.Now()), leaseSetNetworkLookupFloodfillCount)
	if err != nil || len(floodfills) == 0 {
		log.WithError(err).WithFields(logger.Fields{
			"at":   "lookupLeaseSetFromNetwork",
			"hash": logutil.HashPrefix(hash),
		}).Debug("no floodfills available for on-demand LeaseSet lookup")
		return false
	}

	ourHash, err := r.getOurRouterHash()
	if err != nil {
		return false
	}

	ctx, cancel := context.WithTimeout(context.Background(), leaseSetNetworkLookupTimeout)
	defer cancel()

	replyTunnelID, replyGateway, hasReplyRoute := r.selectLeaseSetReplyRoute()

	for i := range floodfills {
		if r.queryFloodfillForLeaseSet(ctx, floodfills[i], hash, ourHash, replyTunnelID, replyGateway, hasReplyRoute) {
			return true
		}
	}
	return false
}

// selectLeaseSetReplyRoute returns an inbound reply tunnel for LeaseSet
// lookups when one is available, so firewalled routers can receive the reply.
func (r *Router) selectLeaseSetReplyRoute() (tunnelID [4]byte, gateway common.Hash, ok bool) {
	if r.tunnelManager == nil {
		return tunnelID, gateway, false
	}
	inbound := r.tunnelManager.GetInboundPool()
	if inbound == nil {
		return tunnelID, gateway, false
	}
	active := inbound.GetActiveTunnels()
	if len(active) == 0 || len(active[0].Hops) == 0 {
		return tunnelID, gateway, false
	}
	var idBytes [4]byte
	binary.BigEndian.PutUint32(idBytes[:], uint32(active[0].ID))
	return idBytes, active[0].Hops[0], true
}

// queryFloodfillForLeaseSet sends a single LeaseSet DatabaseLookup to one
// floodfill and reports whether the LeaseSet is now available locally.
func (r *Router) queryFloodfillForLeaseSet(ctx context.Context, ff router_info.RouterInfo, hash, ourHash common.Hash, replyTunnelID [4]byte, replyGateway common.Hash, hasReplyRoute bool) bool {
	var lookup *i2np.DatabaseLookup
	if hasReplyRoute {
		lookup = i2np.NewDatabaseLookupWithTunnel(hash, replyGateway, replyTunnelID, i2np.DatabaseLookupFlagTypeLS, nil)
	} else {
		lookup = i2np.NewDatabaseLookup(hash, ourHash, i2np.DatabaseLookupFlagTypeLS, nil)
	}

	_, _, err := r.lookupClient.SendDatabaseLookup(ctx, ff, lookup)
	if err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at":   "lookupLeaseSetFromNetwork",
			"hash": logutil.HashPrefix(hash),
		}).Debug("LeaseSet lookup to floodfill failed")
		return false
	}

	// The processor stores an inbound LeaseSet DatabaseStore into the NetDB.
	// Confirm the LeaseSet is now locally resolvable. Use HasLeaseSetLocal
	// (cache-only, no network hook) rather than GetLeaseSetBytes here: the
	// latter would re-trigger this very network lookup on a still-missing
	// hash and recurse indefinitely.
	if r.netdb.HasLeaseSetLocal(hash) {
		log.WithFields(logger.Fields{
			"at":   "lookupLeaseSetFromNetwork",
			"hash": logutil.HashPrefix(hash),
		}).Debug("on-demand network LeaseSet lookup succeeded")
		return true
	}
	return false
}

// startPublisher creates and starts the NetDB publisher for periodic RouterInfo and LeaseSet
// publishing to floodfill routers. The publisher requires NetDB, transport, and a tunnel pool.
// If prerequisites are not met, a warning is logged and publishing is skipped.
func (r *Router) startPublisher() error {
	tunnelPool, err := r.resolvePublisherDependencies()
	if err != nil {
		return err
	}

	return r.launchPublisher(tunnelPool)
}

// resolvePublisherDependencies verifies that NetDB, TransportMuxer, and a
// tunnel pool are available. Returns the tunnel pool or an error describing
// the missing prerequisite.
func (r *Router) resolvePublisherDependencies() (*tunnel.Pool, error) {
	if r.netdb == nil {
		return nil, oops.Errorf("Cannot start publisher: NetDB not initialized")
	}
	if r.transports.Load() == nil {
		return nil, oops.Errorf("Cannot start publisher: TransportMuxer not initialized")
	}
	var tunnelPool *tunnel.Pool
	if r.tunnelManager != nil {
		tunnelPool = r.tunnelManager.GetOutboundPool()
	}
	if tunnelPool == nil {
		return nil, oops.Errorf("Cannot start publisher: tunnel pool not available")
	}
	return tunnelPool, nil
}

// launchPublisher constructs the publisher from adapters and starts it.
// On failure the publisher field is left nil and a warning is logged.
func (r *Router) launchPublisher(tunnelPool *tunnel.Pool) error {
	dbAdapter := &publisherNetDBAdapter{db: r.netdb}
	transportAdapter := &publisherTransportAdapter{muxer: r.transports.Load()}

	var riProvider netdb.RouterInfoProvider
	if r.routerInfoProv != nil {
		riProvider = r.routerInfoProv
	}

	publisherConfig := netdb.DefaultPublisherConfig()
	// Honor router.info_refresh_interval: the publisher republishes our
	// RouterInfo on this cadence. Before this, it always used the built-in
	// 30-minute default and the operator's setting was a dead knob.
	if r.cfg != nil && r.cfg.RouterInfoRefreshInterval > 0 {
		publisherConfig.RouterInfoInterval = r.cfg.RouterInfoRefreshInterval
	}
	r.publisher = netdb.NewPublisher(dbAdapter, tunnelPool, transportAdapter, riProvider, publisherConfig)
	// Publish our own RouterInfo to disk (base64) so local tooling — the
	// monitoring dashboard, a topology collector — can derive our ident hash
	// without reaching into the NetDB. Mirrors i2pd's router.info.
	if r.cfg != nil && r.cfg.RouterInfoFile != "" {
		r.publisher.SetRouterInfoFilePath(r.cfg.RouterInfoFile)
	}
	if r.lookupClient != nil {
		r.publisher.SetLookupTransport(r.lookupClient)
	}
	if r.messageRouter != nil {
		r.messageRouter.GetProcessor().SetDeliveryStatusHandler(r.publisher)
		if r.floodfillServer != nil {
			r.messageRouter.GetProcessor().SetFloodfillReplicator(r.floodfillServer)
		}
	}
	if r.tunnelManager != nil {
		r.publisher.SetInboundPool(r.tunnelManager.GetInboundPool())
	}

	if err := r.publisher.Start(); err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at":     "(Router) startPublisher",
			"phase":  "startup",
			"reason": "publisher start failed",
		}).Warn("Failed to start NetDB publisher, RouterInfo will not be republished")
		r.publisher = nil
		return oops.Wrapf(err, "failed to start NetDB publisher")
	}

	log.WithFields(logger.Fields{
		"at":                   "(Router) startPublisher",
		"phase":                "startup",
		"reason":               "publisher started successfully",
		"router_info_interval": publisherConfig.RouterInfoInterval,
		"lease_set_interval":   publisherConfig.LeaseSetInterval,
		"floodfill_count":      publisherConfig.FloodfillCount,
		"has_ri_provider":      riProvider != nil,
	}).Info("NetDB publisher started for periodic RouterInfo and LeaseSet publishing")

	// C1 FIX: Wire the publisher to the I2CP server if it's running.
	// This allows I2CP sessions to publish their LeaseSets after router startup.
	if r.i2cpServer != nil {
		r.i2cpServer.SetLeaseSetPublisher(r.publisher)
	}

	return nil
}

// startNetDBServiceWatchdog keeps critical NetDB services alive after startup.
// It retries startup for publisher/explorer when they are not running and retries
// deferred I2CP router-hash wiring if the first attempt failed during early startup.
func (r *Router) startNetDBServiceWatchdog() {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-r.ctx.Done():
				return
			case <-ticker.C:
				r.retryI2CPRouterHashWiring()
				r.ensurePublisherRunning()
				r.ensureExplorerRunning()
				r.maintainNetDBPeerFloor()
				r.logNetDBStoreStats()
			}
		}
	}()
}

// logNetDBStoreStats emits a periodic operator-facing telemetry line that makes
// the RouterInfo intake pipeline observable without a debug build. It reports
// the in-memory NetDB size alongside cumulative intake counters and the number
// of RouterInfos accepted since the previous tick ("accepted_delta").
//
// This is the primary signal for distinguishing an *insertion* failure from a
// *counting/reporting* failure when the peer count plateaus at the reseed floor:
//   - accepted rising while size is flat  -> counting/cache bug (investigate cache)
//   - accepted flat AND rejected_* flat   -> no new RouterInfos arriving at all
//     (upstream: transport reachability / exploration produces no replies)
//   - duplicate_or_stale rising alone     -> only already-known RIs are returned
//     (exploration is not discovering net-new peers)
func (r *Router) logNetDBStoreStats() {
	if r.netdb == nil {
		return
	}
	stats := r.netdb.GetRouterInfoStoreStats()
	delta := stats.AcceptedCount - r.lastNetDBAccepted
	r.lastNetDBAccepted = stats.AcceptedCount

	log.WithFields(logger.Fields{
		"at":                "logNetDBStoreStats",
		"size":              r.netdb.Size(),
		"accepted":          stats.AcceptedCount,
		"accepted_delta":    delta,
		"duplicate_orstale": stats.DuplicateOrStaleCount,
		"rejected_parse":    stats.RejectedParseCount,
		"rejected_validate": stats.RejectedValidationCount,
		"rejected_hash":     stats.RejectedHashCount,
		"rejected_sig":      stats.RejectedSignatureCount,
		"rejected_network":  stats.RejectedNetworkCount,
		"rejected_admit":    stats.RejectedAdmissionCount,
		"rejected_datatype": stats.RejectedDataTypeCount,
		"persist_pending":   stats.PersistPendingCount,
	}).Debug("NetDB RouterInfo intake stats")
}

func (r *Router) ensurePublisherRunning() {
	if r.publisher != nil {
		return
	}
	if err := r.startPublisher(); err != nil {
		log.WithError(err).WithField("at", "startNetDBServiceWatchdog").Warn("publisher recovery attempt failed")
		return
	}
	log.WithField("at", "startNetDBServiceWatchdog").Info("publisher recovered")
}

func (r *Router) ensureExplorerRunning() {
	if r.explorer != nil {
		return
	}
	if err := r.startExplorer(); err != nil {
		log.WithError(err).WithField("at", "startNetDBServiceWatchdog").Warn("explorer recovery attempt failed")
		return
	}
	log.WithField("at", "startNetDBServiceWatchdog").Info("explorer recovered")
}

// initializeNetDB creates and configures the network database.
// Idempotent: if r.netdb has already been initialized (for example from
// CreateRouter, where it is created early so that transports can wire their
// PeerConnNotifier into r.netdb.PeerTracker), this call is a no-op. This
// matters because r.netdb MUST exist before initializeTransports runs;
// otherwise NTCP2/SSU2 transports silently skip SetPeerConnNotifier and
// successful connections are never recorded in PeerTracker, causing every
// known-good peer to be marked stale on its first tunnel-build failure.
func (r *Router) initializeNetDB() error {
	if r.netdb != nil {
		log.WithFields(logger.Fields{"at": "initializeNetDB"}).Debug("NetDB already initialized; skipping")
		return nil
	}
	log.WithFields(logger.Fields{"at": "initializeNetDB"}).Debug("Initializing network database")
	// Pass the operator's expiration-check cadence at construction: the cleaner's
	// ticker is created once when the cleaner starts (inside the constructor), so
	// netdb.expiration_check_interval must be supplied here, not via a later
	// setter. Zero falls back to the built-in interval.
	r.netdb = netdb.NewStdNetDBWithExpirationCheck(r.cfg.NetDB.Path, r.cfg.NetDB.ExpirationCheckInterval)
	r.netdb.SetMaxRouterInfos(r.cfg.NetDB.MaxRouterInfos)
	r.netdb.SetStrictRouterInfoNetworkValidation(r.cfg.NetDB.StrictRouterInfoNetworkValidation)
	r.netdb.SetNetID(r.cfg.NetDB.NetID)
	r.netdb.SetRouterInfoAdmissionPressureThreshold(r.cfg.NetDB.RouterInfoAdmissionPressureThresholdPct)
	// Honor netdb.lease_set_refresh_threshold: a cached LeaseSet within this much
	// of expiring is proactively refreshed in the background. Before this the
	// value was validated but never reached behavior (C1 dead knob). Zero
	// disables refresh-ahead.
	r.netdb.SetLeaseSetRefreshThreshold(r.cfg.NetDB.LeaseSetRefreshThreshold)
	log.WithField("netdb_path", r.cfg.NetDB.Path).Debug("Created StdNetDB")
	return nil
}
