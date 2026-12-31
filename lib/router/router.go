package router

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-i2p/common/base32"
	i2pbase64 "github.com/go-i2p/common/base64"
	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/crypto/types"
	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/go-i2p/go-i2p/lib/i2cp"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/keys"
	"github.com/go-i2p/go-i2p/lib/netdb"
	"github.com/go-i2p/go-i2p/lib/transport"
	ntcp "github.com/go-i2p/go-i2p/lib/transport/ntcp2"
	ssu2 "github.com/go-i2p/go-i2p/lib/transport/ssu2"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// Router is the core I2P router implementation that manages transports, the network database,
// tunnel pools, and message routing for participating in the I2P network.
// It owns the router's identity (RouterInfo and keys), the NetDB of peer
// RouterInfos, and the transports used to reach other routers.
// See [I2P Spec: Common Structures RouterInfo](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/common-structures.rst) for the RouterInfo format the router signs and publishes.
// See also [CreateRouter], [GarlicMessageRouter], [InboundMessageHandler], [CongestionMonitor].
// Lock Ordering (CRITICAL: must be respected to prevent deadlocks):
// When acquiring multiple mutexes, always acquire in this order:
// 1. runMux (protects running flag and router lifecycle state)
// 2. sessionMutex (protects activeSessions map for transport message routing)
// 3. reseedMutex (protects isReseeding flag)
// 4. keystoreMux (protects RouterInfoKeystore access)
// Example: If acquiring both runMux and sessionMutex, acquire runMux first.
// Never acquire in reverse order or skip levels, as this creates deadlock risk.
// Currently, sessionMutex and keystoreMux are rarely acquired together in
// practice; document any new cross-mutex code paths with inline comments.
type Router struct {
	// keystore for RouterInfo
	keystore *keys.RouterInfoKeystore
	// multi-transport manager (atomic-safe to avoid TOCTOU race during shutdown)
	transports atomic.Pointer[transport.TransportMuxer]
	// netdb
	netdb *netdb.StdNetDB
	// message router for processing I2NP messages
	messageRouter *i2np.I2NPMessageDispatcher
	// garlic message router for handling non-LOCAL garlic clove forwarding
	garlicRouter *GarlicMessageRouter
	// router configuration
	cfg *config.RouterConfig
	// close channel
	closeChnl chan bool
	// wg tracks goroutine completion for clean shutdown
	wg sync.WaitGroup
	// running flag and mutex for thread-safe access (Lock 1: acquired first in any multi-lock sequence)
	running bool
	runMux  sync.RWMutex

	// ctx is the router's lifecycle context, cancelled when Stop() is called
	ctx context.Context
	// cancel cancels the router's context, triggering graceful shutdown
	cancel context.CancelFunc

	// Session tracking for transport message routing (NTCP2 and SSU2)
	activeSessions map[common.Hash]transport.TransportSession
	// sessionMutex protects concurrent access to activeSessions map (Lock 2: acquired after runMux if needed)
	sessionMutex sync.RWMutex
	// sessionReaders holds the sessions that have a running reader goroutine.
	sessionReaders sync.Map
	// sessionSlots holds the dialed sessions that have a transport pool slot.
	sessionSlots sync.Map

	// connecting tracks peers whose outbound transport dial is in flight, i.e.
	// started but not yet handshaked. activeSessions only receives a peer after
	// its handshake completes, so without this the "already connecting" tier of
	// tunnel gateway selection would be empty by construction (issue #55).
	// Bounded and self-expiring; see connectingTracker.
	connecting *connectingTracker

	// pendingSends holds messages that wait for a connection to their peer.
	pendingSends pendingSends

	// I2CP server for client applications
	i2cpServer *i2cp.Server

	// tunnelManager manages tunnel building and pool maintenance
	tunnelManager i2np.TunnelOrchestrator

	// participantManager tracks tunnels where this router acts as a transit hop
	participantManager *tunnel.ParticipantManager

	// i2pcontrolServer provides RPC monitoring interface
	i2pcontrolServer I2PControlServer

	// bandwidthTracker tracks bandwidth usage and calculates rolling averages
	bandwidthTracker *BandwidthTracker

	// closeOnce ensures finalizeCloseChannel is safe to call concurrently
	closeOnce sync.Once

	// stoppedCh is closed by Stop/StopWithContext once the router's subsystems
	// are down, signalling supervisors (e.g. lib/embedded) that the router
	// stopped even when the stop was initiated from outside them — such as the
	// I2PControl RPC shutdown path, which calls Router.Stop() directly instead
	// of going through the embedded façade. Re-armed by Start(); see
	// Router.Stopped for why it fires before the goroutine join.
	// stoppedOnce guards the close so concurrent or repeated stops cannot
	// double-close. Both are protected by runMux (Lock 1).
	stoppedCh   chan struct{}
	stoppedOnce sync.Once

	// garlicSessionManagers holds every GarlicSessionManager the router creates
	// for itself; I2CP sessions own theirs. Each wraps a go-noise
	// ratchet SessionManager that owns a background NS-replay-cache cleanup
	// goroutine; the router must Close() them on shutdown or that goroutine
	// leaks once per router lifecycle (I2P-A-1).
	garlicSessionManagers []*i2np.GarlicSessionManager

	// congestionMonitor tracks local congestion state and determines D/E/G flags
	// for RouterInfo advertisement per PROP_162
	congestionMonitor *CongestionMonitor

	// inboundHandler processes inbound tunnel messages and delivers to I2CP sessions
	inboundHandler *InboundMessageHandler

	// routerInfoProv provides the local RouterInfo to the NetDB publisher
	routerInfoProv *routerInfoProvider

	// publisher publishes our RouterInfo and LeaseSets to floodfill routers (tunnel-anonymous)
	// Now used for both router and I2CP client LeaseSets via PublishLeaseSetBytes() method
	publisher *netdb.Publisher

	// explorer actively discovers new NetDB peers via random-key XOR lookups
	explorer *netdb.Explorer

	// lookupClient is the shared direct DatabaseLookup transport used by
	// NetDB subsystems (explorer + publisher verification).
	lookupClient *netdb.DatabaseLookupClient

	// leaseSetResolver finds LeaseSets missing from the local NetDB.
	leaseSetResolver *netdb.KademliaResolver

	// routerResolver finds introducers missing from the local NetDB. The SSU2
	// transport may ask before it is set.
	routerResolver atomic.Pointer[netdb.KademliaResolver]

	// searchReplyPrefetcher consumes DatabaseSearchReply suggestions and
	// asynchronously resolves suggested peers into local RouterInfos.
	searchReplyPrefetcher *netdb.SearchReplyPrefetcher

	// relayLookup is the prefetcher once it is ready, for tunnel builds that
	// have to be passed on to a router we don't know.
	relayLookup atomic.Pointer[netdb.SearchReplyPrefetcher]

	// floodfillServer handles incoming DatabaseLookup requests when this router
	// is configured as a floodfill router
	floodfillServer *netdb.FloodfillServer

	// isReseeding tracks whether the router is currently performing a reseed operation
	isReseeding bool
	// lastReseedAttempt tracks when a reseed was last triggered to avoid tight retry loops
	lastReseedAttempt time.Time
	// lastNetDBAccepted holds the previous acceptedCount sample used to log the
	// per-tick delta of newly stored RouterInfos. Accessed only by the single
	// NetDB service watchdog goroutine, so it needs no synchronization.
	lastNetDBAccepted uint64
	// reseedMutex protects concurrent access to isReseeding flag (Lock 3: acquired after sessionMutex if needed)
	reseedMutex sync.RWMutex

	// keystoreMux protects concurrent access to RouterInfoKeystore (Lock 4: acquired last in any multi-lock sequence)
	keystoreMux sync.RWMutex

	// startupErr receives any error from the mainloop goroutine during
	// startup-critical initialization (NetDB, I2CP, I2PControl). Start()
	// blocks on this channel so callers get a synchronous error report.
	startupErr chan error
}

// CreateRouter creates a router with the provided configuration.
// It validates the config, builds the keystore and RouterInfo, initializes
// the NetDB and transports, and wires all subsystems together.
// See also [Router].
func CreateRouter(cfg *config.RouterConfig) (*Router, error) {
	if err := validateCreateRouterConfig(cfg); err != nil {
		logError("invalid router configuration", err)
		return nil, err
	}

	log.WithField("at", "CreateRouter").Debug("startup phase: creating router from config")

	r, err := FromConfig(cfg)
	if err != nil {
		logError("failed to create router from configuration", err)
		return nil, err
	}

	if err := initializeRouterComponents(r, cfg); err != nil {
		return nil, err
	}

	log.WithField("at", "CreateRouter").Info("startup phase: router created successfully")
	return r, nil
}

// initializeRouterComponents initializes keystore, keys, RouterInfo, NetDB, and transports.
func initializeRouterComponents(r *Router, cfg *config.RouterConfig) error {
	log.WithField("at", "CreateRouter").Debug("startup phase: initializing keystore")
	if err := initializeRouterKeystore(r, cfg); err != nil {
		return err
	}

	log.WithField("at", "CreateRouter").Debug("startup phase: validating router keys")
	if err := validateRouterKeys(r); err != nil {
		return err
	}

	log.WithField("at", "CreateRouter").Debug("startup phase: constructing RouterInfo (includes signing)")
	ri, err := constructRouterInfo(r)
	if err != nil {
		return err
	}

	log.WithField("at", "CreateRouter").Debug("startup phase: initializing transports")
	return initializeNetDBAndTransports(r, ri, cfg)
}

// initializeNetDBAndTransports initializes NetDB before transports (required order).
func initializeNetDBAndTransports(r *Router, ri *router_info.RouterInfo, cfg *config.RouterConfig) error {
	// NetDB MUST be initialized before transports so that NTCP2/SSU2 can wire
	// their PeerConnNotifier into r.netdb.PeerTracker. Without this, the
	// peer-tracker only ever sees tunnel-build failures (recorded by Pool),
	// never transport-level dial attempts or successes, and every reachable
	// peer is marked stale after a single tunnel-build failure.
	if err := r.initializeNetDB(); err != nil {
		logError("failed to initialize NetDB before transports", err)
		return err
	}

	transports, err := initializeTransports(r, ri, cfg)
	if err != nil {
		return err
	}

	tmux := transport.MuxWithLimit(maxConnections(transports), transports...)
	// Wire transport-layer connection feedback to NetDB PeerTracker so that
	// dial attempts and handshake outcomes update peer reputation in real time.
	// This prevents reachable peers from being marked stale after a single
	// tunnel-build failure when the transport layer actually succeeded.
	if r.netdb != nil && r.netdb.PeerTracker != nil {
		tmux.SetPeerConnNotifier(r.netdb.PeerTracker)
	}
	// Bias tunnel peer selection toward peers we already have an established
	// transport session with. Without this, selection commits builds to peers
	// it then cannot dial ("no transports available"), the build fails, the
	// peer is marked failed, and selection never converges — so client tunnel
	// pools never reach a ready state and no LeaseSet is ever published.
	if r.netdb != nil {
		r.netdb.SetConnectedPeerProvider(r.connectedPeerHashes)
		// Second reachability tier: peers whose dial is already in flight.
		// activeSessions only receives a peer after its handshake completes, so
		// without this the tier is empty and selection jumps straight from
		// "established" to "dial whoever advertises an address".
		r.netdb.SetConnectingPeerProvider(r.connectingPeerHashes)
		// Per-pool XOR-distance weighting (I2P-017): hop selection favors peers
		// closer to us in the Kademlia keyspace. Our identity hash is fixed for
		// the process lifetime, so derive it once here from the RouterInfo we
		// already constructed and hand selection a constant provider. If the hash
		// can't be derived, leave the provider unset and weighting falls back to
		// reliability score alone.
		if ourHash, herr := ri.IdentHash(); herr == nil {
			r.netdb.SetOurHashProvider(func() (common.Hash, bool) { return ourHash, true })
		} else {
			log.WithError(herr).Warn("I2P-017: could not derive our router hash; hop selection will skip XOR-distance weighting")
		}
	}
	tmux.SetSessionHandler(r.readDialedSession)
	r.transports.Store(tmux)
	return nil
}

// maxConnections returns the connection limit for all transports together. It
// leaves room for the limits set for each of them.
func maxConnections(transports []transport.Transport) int {
	total := 0
	for _, t := range transports {
		if limited, ok := t.(interface{ GetMaxSessions() int }); ok {
			total += limited.GetMaxSessions()
		}
	}
	return max(total, transport.DefaultMaxConnections)
}

func validateCreateRouterConfig(cfg *config.RouterConfig) error {
	if cfg == nil {
		return oops.Errorf("router config cannot be nil")
	}
	if cfg.NetDB == nil {
		return oops.Errorf("router config NetDB cannot be nil")
	}
	if cfg.NetDB.Path == "" {
		return oops.Errorf("router config NetDB.Path cannot be empty")
	}
	return nil
}

// logError logs a startup-phase error.
func logError(reason string, err error) {
	log.WithError(err).WithFields(logger.Fields{
		"at":     "(Router) CreateRouter",
		"phase":  "startup",
		"reason": reason,
	}).Error(reason)
}

// initializeTransports creates and returns all configured transports.
//
// transport.ntcp2_enabled and transport.ssu2_enabled are both honored here:
// a transport is built only when its enable flag is set. A nil Transport
// config keeps the historical default (NTCP2 on, SSU2 off). At least one
// transport must be enabled, otherwise the router has no way to reach the
// network and startup fails fast with a clear message rather than silently
// running a headless router.
func initializeTransports(r *Router, ri *router_info.RouterInfo, cfg *config.RouterConfig) ([]transport.Transport, error) {
	ntcp2Enabled := cfg.Transport == nil || cfg.Transport.NTCP2Enabled
	ssu2Enabled := cfg.Transport != nil && cfg.Transport.SSU2Enabled

	var (
		ntcp2Transport *ntcp.NTCP2Transport
		ssu2Transport  *ssu2.SSU2Transport
		ntcp2Err       error
		ssu2Err        error
		wg             sync.WaitGroup
	)

	// Each transport searches for a gateway to map its port, which takes seconds.
	if ntcp2Enabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ntcp2Transport, ntcp2Err = buildNTCP2Transport(r, ri)
		}()
	} else {
		log.WithField("at", "initializeTransports").Info("NTCP2 transport disabled by config (transport.ntcp2_enabled=false)")
	}
	if ssu2Enabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ssu2Transport, ssu2Err = buildSSU2Transport(r, ri)
		}()
	}
	wg.Wait()

	var transports []transport.Transport

	if ntcp2Enabled {
		if ntcp2Err == nil {
			ntcp2Err = publishNTCP2Address(r, ri, ntcp2Transport)
		}
		if ntcp2Err != nil {
			if ssu2Transport != nil {
				_ = ssu2Transport.Close()
			}
			return nil, ntcp2Err
		}
		transports = append(transports, ntcp2Transport)
		log.WithField("at", "initializeTransports").Debug("NTCP2 transport built successfully")
	}

	if ssu2Enabled {
		if ssu2Err == nil {
			ssu2Err = publishSSU2Address(r, ri, ssu2Transport)
		}
		if ssu2Err != nil {
			log.WithError(ssu2Err).Warn("SSU2 transport setup failed; continuing without SSU2")
		} else {
			transports = append(transports, ssu2Transport)
			// Propagate the final dual-transport RI to both transports so NTCP2
			// msg3 and SSU2 SessionConfirmed send ri_addr_count=2 instead of the
			// stale 1-address RI each transport stored during its own build step.
			updateLocalRouterInfoOnTransports(transports, *ri)
		}
	}

	// A router with no enabled transport cannot dial or accept, so it would
	// never bootstrap, publish, or serve traffic. Fail fast instead of
	// starting a headless router.
	if len(transports) == 0 {
		return nil, oops.Errorf("no transports enabled: enable at least one of transport.ntcp2_enabled or transport.ssu2_enabled")
	}

	// Now that all transport addresses have been added, recompute the
	// 'R' / 'U' capability flag based on whether any of those addresses
	// carries a publishable host. If we end up upgrading caps to 'R',
	// re-publish the corrected RI to the transports so their handshakes
	// reflect it.
	if err := recomputeReachabilityCaps(r, ri, transports); err != nil {
		log.WithError(err).Warn("failed to recompute reachability caps after transport setup")
	}

	logAt("initializeTransports").WithFields(logger.Fields{"count": len(transports)}).Debug("all transports initialized")
	return transports, nil
}

// recomputeReachabilityCaps inspects the addresses on ri after transport
// setup completes and reconstructs the RouterInfo with the correct
// Reachable flag if it changed. This prevents publishing 'R' caps when we
// have only caps-only / private-host transport addresses, which causes
// peers to silently reject our RI and close the NTCP2 session right after
// msg3 (manifests as 100% tunnel build expiry).
func recomputeReachabilityCaps(r *Router, ri *router_info.RouterInfo, transports []transport.Transport) error {
	addrs := ri.RouterAddresses()
	wantReachable := hasReachableAddress(addrs)
	currentCaps := ri.RouterCapabilities()
	hasR := strings.ContainsRune(string(currentCaps), 'R')

	// No change needed.
	if wantReachable == hasR {
		return nil
	}

	opts := routerInfoOptionsFromConfig(r.cfg)
	opts.Reachable = wantReachable
	rebuilt, err := r.keystore.ConstructRouterInfo(addrs, opts)
	if err != nil {
		return oops.Wrapf(err, "rebuilding RouterInfo with Reachable=%v", wantReachable)
	}
	*ri = *rebuilt
	updateLocalRouterInfoOnTransports(transports, *ri)
	logAt("recomputeReachabilityCaps").WithFields(logger.Fields{
		"old_caps":      string(currentCaps),
		"new_caps":      string(ri.RouterCapabilities()),
		"want_reach":    wantReachable,
		"address_count": ri.RouterAddressCount(),
	}).Info("RouterInfo caps updated based on actual transport addresses")
	return nil
}

// initializeRouterKeystore creates and stores the router keystore
func initializeRouterKeystore(r *Router, cfg *config.RouterConfig) error {
	logAt("(Router) initializeRouterKeystore").WithFields(logger.Fields{
		"phase":       "startup",
		"step":        3,
		"reason":      "initializing router keystore",
		"working_dir": cfg.WorkingDir,
	}).Debug("working directory is:", cfg.WorkingDir)

	keystore, err := keys.NewRouterInfoKeystore(cfg.WorkingDir, "localRouter")
	if err != nil {
		logError("failed to create RouterInfoKeystore", err)
		return err
	}
	logAt("(Router) initializeRouterKeystore").WithFields(logger.Fields{
		"phase":  "startup",
		"step":   3,
		"reason": "keystore created successfully",
	}).Debug("routerInfoKeystore created successfully")

	if err = keystore.StoreKeys(); err != nil {
		logError("failed to store RouterInfoKeystore", err)
		return err
	}
	logAt("initializeRouterKeystore").Debug("RouterInfoKeystore stored successfully")

	r.keystore = keystore
	return nil
}

// validateRouterKeys extracts and validates the router's public key
func validateRouterKeys(r *Router) error {
	pub, _, err := r.keystore.GetKeys()
	if err != nil {
		logError("failed to get keys from RouterInfoKeystore", err)
		return err
	}

	// sha256 hash of public key
	pubHash := types.SHA256(pub.Bytes())
	b32PubHash := base32.EncodeToString(pubHash[:])
	logAt("validateRouterKeys").Debug("Router public key hash:", b32PubHash)

	return nil
}

// constructRouterInfo builds the initial RouterInfo from the keystore.
// We start with Reachable:false (caps='U') because at this point no
// transport addresses have been added — the addresses are appended later
// by buildNTCP2Transport / buildSSU2Transport. After all transports have
// been added, recomputeReachabilityCaps reconstructs the RouterInfo with
// Reachable:true *only* if at least one of those transport addresses
// carries a publishable host. This avoids the Java I2P / i2pd silent-drop
// (TCP close after msg3) that occurs when an RI advertises 'R' alongside
// no public endpoint or only private (RFC1918 / loopback) hosts.
func constructRouterInfo(r *Router) (*router_info.RouterInfo, error) {
	log.WithField("at", "constructRouterInfo").Debug("calling ConstructRouterInfo")
	opts := routerInfoOptionsFromConfig(r.cfg)
	opts.Reachable = false
	ri, err := r.keystore.ConstructRouterInfo(nil, opts)
	if err != nil {
		logError("failed to construct RouterInfo", err)
		return nil, err
	}

	logAt("constructRouterInfo").WithFields(logger.Fields{
		"caps": ri.RouterCapabilities(),
	}).Debug("RouterInfo constructed successfully")
	return ri, nil
}

func routerInfoOptionsFromConfig(cfg *config.RouterConfig) keys.RouterInfoOptions {
	opts := keys.RouterInfoOptions{
		BandwidthTier: resolveRouterBandwidthTier(cfg),
	}
	if cfg == nil {
		return opts
	}
	opts.Hidden = cfg.Hidden
	if cfg.NetDB != nil {
		opts.Floodfill = cfg.NetDB.FloodfillEnabled
		// Advertise the configured network ID (default "2" production; "3" for
		// testnet). This is the RouterInfo the transports send in NTCP2 msg3 /
		// SSU2 handshakes, so it must carry the same netId the NetDB expects on
		// inbound RouterInfos (netdb.SetNetID) — otherwise peers on the test
		// network reject our RI right after the handshake.
		opts.NetID = cfg.NetDB.NetID
	}
	return opts
}

// FromConfig creates a minimal Router stub from config. This is a low-level
// internal function used by CreateRouter. It only initializes cfg and closeChnl.
// WARNING: Do not use FromConfig directly unless you intend to manually
// initialize the keystore, transport, and other subsystems afterward.
// Use CreateRouter instead, which fully initializes the router.
// Calling Start() on a router created solely via FromConfig will return
// an error because required subsystems (keystore, transport) are nil.
// See also [CreateRouter].
func FromConfig(c *config.RouterConfig) (r *Router, err error) {
	if c == nil {
		return nil, oops.Errorf("router config cannot be nil")
	}
	logAt("(Router) FromConfig").WithFields(logger.Fields{
		"phase":       "startup",
		"step":        1,
		"reason":      "constructing router from config",
		"base_dir":    c.BaseDir,
		"working_dir": c.WorkingDir,
	}).Debug("creating router from configuration")
	r = new(Router)
	r.cfg = c
	r.closeChnl = make(chan bool)
	r.connecting = newConnectingTracker()
	logAt("(Router) FromConfig").WithFields(logger.Fields{
		"phase":  "startup",
		"reason": "router struct initialized",
	}).Debug("router created successfully from configuration")
	return r, err
}

// Wait blocks until router is fully stopped.
// Callers use this after Stop() to know when all router goroutines have
// finished and resources are released.
func (r *Router) Wait() {
	logAt("(Router) Wait").WithFields(logger.Fields{
		"phase":  "running",
		"reason": "waiting for router shutdown",
	}).Debug("waiting for router to stop")
	r.wg.Wait()
	logAt("(Router) Wait").WithFields(logger.Fields{
		"phase":  "shutdown",
		"reason": "all router goroutines completed",
	}).Debug("router has stopped")
}

// GetTunnelManager returns the tunnel manager in a thread-safe manner.
// The tunnel manager builds and maintains the tunnel pools the router
// uses for anonymous delivery. Returns nil if not initialized yet.
func (r *Router) GetTunnelManager() i2np.TunnelOrchestrator {
	r.runMux.RLock()
	defer r.runMux.RUnlock()
	return r.tunnelManager
}

// GetParticipantManager returns the participant manager for transit tunnel tracking.
// The participant manager tracks tunnels where this router is a transit
// hop, which the congestion monitor reads to compute load.
// Returns nil if not initialized.
func (r *Router) GetParticipantManager() *tunnel.ParticipantManager {
	r.runMux.RLock()
	defer r.runMux.RUnlock()
	return r.participantManager
}

// GetGarlicRouter returns the garlic router in a thread-safe manner.
// The garlic router delivers Garlic messages to their destinations, so
// callers use it to forward anonymous traffic. Returns nil if the garlic
// router has not been initialized yet.
func (r *Router) GetGarlicRouter() *GarlicMessageRouter {
	r.runMux.RLock()
	defer r.runMux.RUnlock()
	return r.garlicRouter
}

// GetCongestionMonitor returns the congestion monitor for PROP_162 congestion cap tracking.
// It exposes the monitor as a CongestionStateProvider so callers can read the
// current D/E/G congestion flag used in RouterInfo.
// Returns nil if the congestion monitor has not been initialized yet.
// See also [CongestionMonitor], [CongestionStateProvider].
func (r *Router) GetCongestionMonitor() CongestionStateProvider {
	r.runMux.RLock()
	defer r.runMux.RUnlock()
	return r.congestionMonitor
}

// GetNetDB returns the router's underlying network database instance.
// The NetDB holds the RouterInfos of other routers and is the source of
// truth for peer selection and floodfill replication.
// Returns nil once the router is closed.
func (r *Router) GetNetDB() *netdb.StdNetDB {
	r.runMux.RLock()
	defer r.runMux.RUnlock()
	return r.netdb
}

// GetConfig returns the router configuration for I2PControl.
// The I2PControl server reads the config to answer client queries about
// the router's settings.
func (r *Router) GetConfig() *config.RouterConfig {
	return r.cfg
}

// IsRunning returns whether the router is currently operational.
// Callers use this to gate operations that require a live router, such as
// publishing or tunnel building. Thread-safe access to running state.
func (r *Router) IsRunning() bool {
	r.runMux.RLock()
	defer r.runMux.RUnlock()
	return r.running
}

// IsReseeding returns whether the router is currently performing a NetDB reseed operation.
// It is exposed to I2PControl status reporting (i2p.router.netdb.isreseeding) so
// clients can see when the router is still populating its NetDB.
// Thread-safe access to reseeding state.
// See also [Router].
func (r *Router) IsReseeding() bool {
	r.reseedMutex.RLock()
	defer r.reseedMutex.RUnlock()
	return r.isReseeding
}

// ReseedWithContext triggers an explicit NetDB reseed operation and propagates
// cancellation to bootstrap retrieval.
// It is exposed to I2PControl so a client can request a manual reseed, for
// example after the router has been offline for a long time.
// See also [Router].
func (r *Router) ReseedWithContext(ctx context.Context) error {
	logAt("(Router) Reseed").WithFields(logger.Fields{
		"reason": "explicit reseed requested",
	}).Info("Manual reseed triggered")
	return r.performReseedWithContext(ctx)
}

// GetLocalRouterIdentityHash returns the identity hash of this router as a base64-encoded string.
// This is used by I2PControl extensions for self-identification (e.g., i2p.router.hash).
// The hash is derived from the router's identity key, which is the same value
// advertised in its RouterInfo.
// See also [Router].
func (r *Router) GetLocalRouterIdentityHash() (string, error) {
	hash, err := r.getOurRouterHash()
	if err != nil {
		return "", err
	}
	return encodeRouterIdentityHash(hash), nil
}

// encodeRouterIdentityHash returns a RouterHash using I2P base64 alphabet.
func encodeRouterIdentityHash(hash common.Hash) string {
	return i2pbase64.EncodeToString(hash[:])
}

// GetPublisher returns the NetDB publisher instance used by this router.
// This is used to access router-specific publishing operations like ForceRouterInfoRepublish().
// Allows embedded router to trigger immediate RouterInfo republish at startup.
func (r *Router) GetPublisher() *netdb.Publisher {
	return r.publisher
}

// startPeriodicTask launches a background goroutine that periodically executes fn
// on a ticker interval. The goroutine exits when r.ctx is cancelled (Router Stop()).
// This helper consolidates the common pattern: wg.Add/wg.Done, select on ctx.Done/ticker.C
func (r *Router) startPeriodicTask(name string, interval time.Duration, fn func()) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-ticker.C:
				fn()
			}
		}
	}()
	log.WithFields(logger.Fields{
		"at":       "startPeriodicTask",
		"task":     name,
		"interval": interval,
	}).Debug("periodic task started")
}
