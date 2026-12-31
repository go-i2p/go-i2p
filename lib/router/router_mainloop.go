package router

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2cp"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/netdb"
	"github.com/go-i2p/go-i2p/lib/transport"
	ntcp "github.com/go-i2p/go-i2p/lib/transport/ntcp2"
	ssu2 "github.com/go-i2p/go-i2p/lib/transport/ssu2"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	ntcp2 "github.com/go-i2p/go-noise/ntcp2"
	ssu2noise "github.com/go-i2p/go-noise/ssu2"
	"github.com/samber/oops"

	"github.com/go-i2p/logger"
)

// ensureNetDBReady validates NetDB state and performs reseed if needed.
// Returns an error if the router's StdNetDB is nil (e.g. during shutdown).

// natRecheckInterval is how often the router re-runs SSU2 NAT detection
// to account for network changes (e.g., IP address change, NAT mapping expiry).
const natRecheckInterval = 15 * time.Minute

// runMainLoop executes the primary router event loop
func (r *Router) runMainLoop() {
	log.WithFields(logger.Fields{
		"at": "(Router) mainloop",
	}).Debug("Router ready with database message processing enabled")

	natTicker := time.NewTicker(natRecheckInterval)
	defer natTicker.Stop()

	for {
		select {
		case <-r.closeChnl:
			log.WithFields(logger.Fields{"at": "runMainLoop"}).Debug("Router received close signal in mainloop")
			return
		case <-r.ctx.Done():
			log.WithFields(logger.Fields{"at": "runMainLoop"}).Debug("Router context cancelled in mainloop")
			return
		case <-natTicker.C:
			r.startSSU2NATDetection()
		}
	}
}

// mainloop starts the subsystems, reports the result to Start and runs the
// event loop. It closes startupDone when it starts nothing more.
func (r *Router) mainloop(startupDone chan<- struct{}) {
	err := r.startSubsystems()
	r.startupErr <- err
	if err != nil {
		close(startupDone)
		return
	}
	r.startBackgroundServices()
	close(startupDone)

	r.runMainLoop()
	log.WithFields(logger.Fields{"at": "mainloop"}).Debug("Exiting router mainloop")
}

// startSubsystems starts everything Start waits for, in order.
func (r *Router) startSubsystems() error {
	// Initialize active sessions map for tracking NTCP2 connections
	r.activeSessions = make(map[common.Hash]transport.TransportSession)
	log.WithField("at", "mainloop").Debug("initialized active sessions map")

	log.WithField("at", "mainloop").Debug("step 1: initializing core components (NetDB, I2CP, I2PControl)")
	if err := r.initializeCoreComponents(); err != nil {
		return err
	}
	log.WithField("at", "mainloop").Debug("step 2: wiring inbound handler")
	r.wireInboundHandler()
	log.WithField("at", "mainloop").Debug("step 3: initializing message router (includes ConstructRouterInfo for identity hash)")
	if err := r.initializeMessageRouter(); err != nil {
		return oops.Wrapf(err, "message router initialization failed")
	}
	// Initialize congestion monitoring AFTER wireParticipantManager (called
	// inside initializeMessageRouter) so participantManager is fully set
	// before the congestion monitor reads it — eliminates the data race
	// between wireParticipantManager (write) and getParticipantCount (read).
	r.initializeCongestionMonitoring()
	muxer := r.transports.Load()
	if r.lookupClient == nil && muxer != nil && r.messageRouter != nil {
		r.lookupClient = netdb.NewDatabaseLookupClient(&publisherTransportAdapter{muxer: muxer})
		r.messageRouter.GetProcessor().SetLookupReplyDeliverer(r.lookupClient)
	}
	log.WithField("at", "mainloop").Debug("step 4: starting publisher")
	if err := r.startPublisher(); err != nil {
		return oops.Wrapf(err, "publisher startup failed")
	}
	if r.messageRouter != nil && r.publisher != nil {
		r.messageRouter.GetProcessor().SetDeliveryStatusHandler(r.publisher)
	}
	log.WithField("at", "mainloop").Debug("step 5: starting explorer")
	if err := r.startExplorer(); err != nil {
		return oops.Wrapf(err, "explorer startup failed")
	}
	log.WithField("at", "mainloop").Debug("step 6: starting floodfill server")
	r.startFloodfillServer()
	log.WithField("at", "mainloop").Debug("step 7: starting SSU2 NAT detection")
	r.startSSU2NATDetection()
	log.WithField("at", "mainloop").Debug("step 7b: starting hidden-mode introducer selector")
	r.startIntroducerSelector()
	log.WithField("at", "mainloop").Debug("step 7c: starting reachability loop")
	r.startReachabilityLoop()

	return nil
}

// startBackgroundServices starts what Start does not wait for.
func (r *Router) startBackgroundServices() {
	// Start health monitor for resource leak detection
	log.WithField("at", "mainloop").Debug("starting health monitor")
	r.startHealthMonitor()

	// Start read warn limiter cleanup for unbounded map prevention
	log.WithField("at", "mainloop").Debug("starting read warn limiter cleanup")
	r.startReadWarnLimiterCleanup()

	// Start session monitors for inbound message processing
	log.WithField("at", "mainloop").Debug("starting session monitors")
	r.startSessionMonitors()

	// Keep critical NetDB services alive and retry I2CP hash wiring after startup.
	log.WithField("at", "mainloop").Debug("starting NetDB service watchdog")
	r.startNetDBServiceWatchdog()
}

// initializeCoreComponents initializes NetDB, I2CP, and I2PControl servers in order.
// Returns an error if any critical component fails to start.
func (r *Router) initializeCoreComponents() error {
	// Honor router.message_expiration_time as the TTL stamped on freshly created
	// outbound I2NP messages. Before this the value was validated but never
	// reached behavior — every message used the hardcoded defaultI2NPMessageTTL
	// constant (C1 dead knob). Zero/unset falls back to the built-in default.
	if r.cfg != nil {
		i2np.SetOutboundMessageTTL(r.cfg.MessageExpirationTime)
	}
	// Honor transport.max_message_size as the inbound I2NP payload cap enforced
	// before allocation. Before this the value was validated but never reached
	// behavior (C1 dead knob). Zero/unset means no cap.
	if r.cfg != nil && r.cfg.Transport != nil {
		i2np.SetMaxInboundMessageSize(r.cfg.Transport.MaxMessageSize)
	}
	// Honor performance.fragment_cache_size as the default concurrent-fragment-
	// assembly cap for newly created tunnel endpoints, and
	// performance.garlic_encryption_cache_size as the active-garlic-session cap
	// for newly created garlic session managers. Before this both values were
	// validated but never reached behavior (C1 dead knobs). Zero/unset selects
	// the built-in defaults.
	if r.cfg != nil && r.cfg.Performance != nil {
		tunnel.SetFragmentCacheSize(r.cfg.Performance.FragmentCacheSize)
		i2np.SetGarlicEncryptionCacheSize(r.cfg.Performance.GarlicEncryptionCacheSize)
	}

	if err := r.initializeNetDB(); err != nil {
		log.WithError(err).Error("Failed to initialize NetDB")
		return oops.Wrapf(err, "NetDB initialization failed")
	}

	if err := r.ensureNetDBReady(); err != nil {
		log.WithFields(logger.Fields{
			"at":     "(Router) mainloop",
			"reason": err.Error(),
		}).Error("NetDB startup failed")
		return oops.Wrapf(err, "NetDB readiness check failed")
	}
	if err := r.lifecycleContext().Err(); err != nil {
		return oops.Wrapf(err, "stopped before the client services started")
	}

	if r.cfg.I2CP != nil && r.cfg.I2CP.Enabled {
		if err := r.startI2CPServer(); err != nil {
			return oops.Wrapf(err, "I2CP server startup failed")
		}
	}

	if err := r.startI2PControlServer(); err != nil {
		return oops.Wrapf(err, "I2PControl server startup failed")
	}

	return nil
}

// wireInboundHandler sets up the InboundMessageHandler for tunnel-data processing.
// The handler is always created so exploratory/transit tunnel data remains functional
// even when I2CP is disabled.
func (r *Router) wireInboundHandler() {
	var sessionManager *i2cp.SessionManager
	if r.i2cpServer != nil {
		sessionManager = r.i2cpServer.GetSessionManager()
	}

	r.inboundHandler = NewInboundMessageHandler(sessionManager)
	log.WithFields(logger.Fields{
		"at":              "(Router) mainloop",
		"has_i2cp":        r.i2cpServer != nil,
		"has_session_mgr": sessionManager != nil,
		"reason":          "InboundMessageHandler initialized for tunnel-data processing",
	}).Debug("inbound message handler initialized")
}

// Session Monitoring and Message Processing

// startSessionMonitors launches goroutines to monitor and process inbound sessions.
// This is the entry point for the session monitoring subsystem.
func (r *Router) startSessionMonitors() {
	log.WithFields(logger.Fields{"at": "startSessionMonitors"}).Debug("Starting session monitors")
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.monitorInboundSessions()
	}()
}

// monitorInboundSessions continuously accepts new inbound NTCP2 connections
// and spawns a message processor goroutine for each new session.
// This loop runs until the router is stopped.
func (r *Router) monitorInboundSessions() {
	log.WithFields(logger.Fields{"at": "monitorInboundSessions"}).Debug("Starting inbound session monitor")

	for r.shouldContinueMonitoring() {
		if conn := r.acceptInboundConnection(); conn != nil {
			r.handleNewConnection(conn)
		}
	}

	log.WithFields(logger.Fields{"at": "monitorInboundSessions"}).Debug("Stopping inbound session monitor")
}

// shouldContinueMonitoring checks if the router is still running.
func (r *Router) shouldContinueMonitoring() bool {
	r.runMux.RLock()
	defer r.runMux.RUnlock()
	return r.running
}

// acceptInboundConnection attempts to accept a new connection with timeout.
// Returns nil if timeout occurs, connection fails, or TransportMuxer is nil (during shutdown).
func (r *Router) acceptInboundConnection() net.Conn {
	muxer := r.transports.Load()
	if muxer == nil {
		return nil
	}
	conn, err := muxer.AcceptWithTimeout(5 * time.Second)
	if err != nil {
		if !errors.Is(err, context.DeadlineExceeded) {
			log.WithError(err).Warn("Failed to accept inbound connection")
		}
		return nil
	}
	return conn
}

// handleNewConnection processes a new inbound connection by creating and starting a session.
// It supports both NTCP2 (remote address is *ntcp2.NTCP2Addr) and SSU2 (remote address is
// *ssu2noise.SSU2Addr) inbound connections via a type switch on the connection's remote address.
func (r *Router) handleNewConnection(conn net.Conn) {
	sessionLogger := logger.WithField("remote_addr", conn.RemoteAddr().String())

	switch addr := conn.RemoteAddr().(type) {
	case *ntcp2.Addr:
		peerHash := common.Hash(addr.RouterHash())
		sessionLog := logger.WithField("peer_hash", logutil.HashPrefix(peerHash))
		session := ntcp.NewNTCP2Session(conn, r.ctx, sessionLog)
		// Register before installing cleanup, matching registerTypedSession: a
		// teardown that fires between the two would otherwise leave the dead
		// session in the registry. Removal is identity-scoped so a late cleanup
		// from this session cannot evict a replacement session for the peer.
		r.addSession(peerHash, session)
		session.AppendCleanupCallback(func() { r.removeSessionIfCurrent(peerHash, session) })
		if t := r.getNTCP2Transport(); t != nil {
			t.AdoptAcceptedSession(peerHash, conn, session)
		}
		r.startSessionReader(peerHash, session)
		sessionLog.Debug("Started monitoring new inbound NTCP2 session")

	case *ssu2noise.SSU2Addr:
		peerHash := common.Hash(addr.RouterHash())
		sessionLog := logger.WithField("peer_hash", logutil.HashPrefix(peerHash))
		// The muxer and the transport each wrap the connection in a
		// transport.TrackedConn for their own session accounting, so what arrives
		// here is wrapped twice. Asserting on the outer wrapper always fails,
		// which is why no inbound SSU2 session ever completed; unwrap first.
		ssu2Conn, ok := transport.UnwrapTrackedConn(conn).(*ssu2noise.SSU2Conn)
		if !ok {
			sessionLog.WithField("conn_type", fmt.Sprintf("%T", conn)).Error("Inbound SSU2 connection is not *ssu2noise.SSU2Conn, dropping")
			r.closeInboundConnectionAsync(conn)
			return
		}
		session := ssu2.NewSSU2Session(ssu2Conn, r.ctx, sessionLog)
		r.attachInboundSSU2TransportCallbacks(session)
		// Register before installing cleanup, matching registerTypedSession, and
		// remove by identity so a late cleanup from this session cannot evict a
		// replacement session for the same peer.
		r.addSession(peerHash, session)
		session.AppendCleanupCallback(func() { r.removeSessionIfCurrent(peerHash, session) })
		// The session was built on the unwrapped connection, so closing the
		// session alone never runs the TrackedConn callbacks that release the
		// transport's and the muxer's session slots. Close the connection as the
		// router received it too, or the pool fills up with dead entries.
		session.AppendCleanupCallback(func() { r.closeInboundConnectionAsync(conn) })
		if t := r.getSSU2Transport(); t != nil {
			t.AdoptAcceptedSession(peerHash, session)
		}
		r.startSessionReader(peerHash, session)
		sessionLog.Debug("Started monitoring new inbound SSU2 session")

	default:
		sessionLogger.WithField("addr_type", fmt.Sprintf("%T", conn.RemoteAddr())).Error("Unrecognised inbound connection address type, dropping")
		r.closeInboundConnectionAsync(conn)
	}
}

// closeInboundConnectionAsync closes a connection the router is discarding, on
// its own goroutine.
//
// A close is not cheap here: go-noise's SSU2 connection waits the spec's
// 11-second Termination period inside Close(). Doing it inline would block
// monitorInboundSessions, which also serves NTCP2 accepts, so one rejected
// connection would stall every inbound transport for that long. The connection
// is already being thrown away; nothing else needs to wait for it.
//
// The goroutine is deliberately not tracked in the router's WaitGroup: this runs
// from session cleanup callbacks too, which can fire while shutdown is already
// waiting, and Add-concurrent-with-Wait panics. It does not need joining: the
// close is bounded at 11 s, and closing the transport cancels the pending
// destroy waits outright.
func (r *Router) closeInboundConnectionAsync(conn net.Conn) {
	if conn == nil {
		return
	}
	// One-shot close goroutine: wrap in safeGo so a panic in conn.Close() cannot
	// take down the router (C3 recover-seam convention, matching the transport
	// package's safeGo("...requestClose", ...) call sites).
	safeGo("Router.closeInboundConnectionAsync", func() { _ = conn.Close() })
}

// attachInboundSSU2TransportCallbacks wires transport-level callbacks into an
// inbound SSU2 session when an SSU2 transport is active in the muxer.
func (r *Router) attachInboundSSU2TransportCallbacks(session *ssu2.SSU2Session) {
	if r == nil || session == nil {
		return
	}
	muxer := r.transports.Load()
	if muxer == nil {
		return
	}
	for _, tr := range muxer.GetTransports() {
		if ssu2Tr, ok := tr.(*ssu2.SSU2Transport); ok {
			ssu2Tr.AttachTransportCallbacks(session)
			return
		}
	}
}

// i2npReader is a transport session that supports reading inbound I2NP messages.
// Both NTCP2Session and SSU2Session implement this interface.
type i2npReader interface {
	ReadNextI2NP() (i2np.Message, error)
}

// AuthenticatedPeer defines the minimum identity guarantees required before
// starting a session message processor.
// Both NTCP2 and SSU2 sessions satisfy this interface once their Noise
// handshake completes, so the main loop can treat them uniformly.
type AuthenticatedPeer interface {
	PeerHash() common.Hash
	HandshakeComplete() bool
}

type staticAuthenticatedPeer struct {
	hash              common.Hash
	handshakeComplete bool
}

// PeerHash returns the authenticated peer hash.
func (p staticAuthenticatedPeer) PeerHash() common.Hash {
	return p.hash
}

// HandshakeComplete reports whether the peer handshake completed.
func (p staticAuthenticatedPeer) HandshakeComplete() bool {
	return p.handshakeComplete
}
