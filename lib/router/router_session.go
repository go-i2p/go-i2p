package router

import (
	"errors"
	"fmt"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/transport"
	ntcp "github.com/go-i2p/go-i2p/lib/transport/ntcp2"
	ssu2 "github.com/go-i2p/go-i2p/lib/transport/ssu2"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/samber/oops"

	"github.com/go-i2p/logger"
)

// ensureNetDBReady validates NetDB state and performs reseed if needed.
// Returns an error if the router's StdNetDB is nil (e.g. during shutdown).

// removeSession removes a session when it closes.
// This method is typically called from a session's cleanup callback
// to ensure the router doesn't attempt to send messages to closed sessions.
// Thread-safe for concurrent access.
func (r *Router) removeSession(peerHash common.Hash) {
	r.sessionMutex.Lock()
	defer r.sessionMutex.Unlock()

	delete(r.activeSessions, peerHash)
	log.WithField("peer_hash", logutil.HashPrefix(peerHash)).Debug("Removed session")
}

// removeSessionIfCurrent deletes the registry entry only when it still holds
// the given session, and reports whether it did.
//
// A dead session's cleanup must not evict the replacement session the router
// already established with the same peer; doing so would drop a live link from
// the registry and re-create the permanent-dead-link failure this cleanup
// exists to fix. Thread-safe for concurrent access.
func (r *Router) removeSessionIfCurrent(peerHash common.Hash, session transport.TransportSession) bool {
	r.sessionMutex.Lock()
	defer r.sessionMutex.Unlock()

	if r.activeSessions == nil {
		return false
	}
	// A nil interface value is never a removable entry: those are placeholders
	// only tests install, and deleting on their behalf would be surprising.
	if session == nil {
		return false
	}
	current, ok := r.activeSessions[peerHash]
	if !ok || current != session {
		return false
	}
	delete(r.activeSessions, peerHash)
	log.WithField("peer_hash", logutil.HashPrefix(peerHash)).Debug("Removed session")
	return true
}

// sessionLiveness reports the liveness view of a session as stored in the
// registry. Sessions that do not answer the question (test doubles and
// wrappers that never carry a real session) are treated as alive, so the
// registry keeps the behaviour its callers expect.
func sessionLiveness(session transport.TransportSession) bool {
	alive, ok := session.(interface{ IsAlive() bool })
	if !ok {
		return true
	}
	return alive.IsAlive()
}

// connectedPeerHashes returns the set of peer hashes that currently have a live
// transport session. It is installed on the NetDB as the connected peer provider
// so tunnel peer selection can prefer peers we can already reach.
//
// Sessions that have lost their transport context are excluded: the peer is not
// reachable through them, and reporting them as connected would steer new
// tunnels onto links that are already dead (finding 006).
// Thread-safe for concurrent read access using RWMutex.
func (r *Router) connectedPeerHashes() map[common.Hash]struct{} {
	r.sessionMutex.RLock()
	defer r.sessionMutex.RUnlock()

	if len(r.activeSessions) == 0 {
		return nil
	}
	hashes := make(map[common.Hash]struct{}, len(r.activeSessions))
	for peerHash, session := range r.activeSessions {
		if sessionLiveness(session) {
			hashes[peerHash] = struct{}{}
		}
	}
	if len(hashes) == 0 {
		return nil
	}
	return hashes
}

// getSessionByHash retrieves a live session for a specific peer.
// Returns an error if no active session exists for the given peer hash.
//
// A session that has lost its context is dead: its transport workers stopped,
// so nothing queued on it will ever reach the wire. Returning it would let the
// router keep routing I2NP to a peer that is gone and, worse, would keep it
// from ever redialling that peer, so the link stays broken until restart
// (finding 006). Such an entry is evicted here and reported as absent, which
// sends callers down their establish-a-new-session path.
//
// The eviction is identity-scoped (removeSessionIfCurrent), so a dead session
// never deletes the replacement another goroutine already registered.
// Thread-safe.
func (r *Router) getSessionByHash(peerHash common.Hash) (transport.TransportSession, error) {
	r.sessionMutex.RLock()
	session, ok := r.activeSessions[peerHash]
	alive := ok && sessionLiveness(session)
	r.sessionMutex.RUnlock()

	if ok && !alive {
		log.WithField("peer_hash", logutil.HashPrefix(peerHash)).
			Info("Evicting dead transport session from router registry")
		r.removeSessionIfCurrent(peerHash, session)
		return nil, oops.Errorf("session for peer %x is closed", peerHash[:8])
	}

	if ok {
		return session, nil
	}
	return nil, oops.Errorf("no session found for peer %x", peerHash[:8])
}

// GetSessionByHash implements SessionProvider interface for DatabaseManager.
// This enables the I2NP message processing layer to send responses back through
// the router's active transport sessions.
// NTCP2Session already implements the i2np.TransportSession interface.
// If no active session exists, it attempts to establish an outbound connection.
func (r *Router) GetSessionByHash(hash common.Hash) (i2np.I2NPTransportSession, error) {
	// Check if router is still running before proceeding
	r.runMux.RLock()
	running := r.running
	r.runMux.RUnlock()

	if !running {
		return nil, oops.Errorf("router is not running")
	}

	// First check for existing session
	session, err := r.getSessionByHash(hash)
	if err == nil {
		// NTCP2Session implements i2np.TransportSession (QueueSendI2NP, SendQueueSize)
		return session, nil
	}

	// No existing session - try to establish outbound connection
	log.WithField("peer_hash", logutil.HashPrefix(hash)).Debug("No active session, attempting outbound connection")

	// Record the dial as in flight so tunnel gateway selection can prefer this
	// peer in its "already connecting" tier instead of starting a competing
	// dial (issue #55 requirement 1). Released on every return path below.
	if r.connecting != nil {
		r.connecting.mark(hash)
		defer r.connecting.release(hash)
	}

	routerInfo, err := r.retrieveRouterInfoWithTimeout(hash)
	if err != nil {
		return nil, err
	}

	transportSession, err := r.establishOutboundSession(hash, routerInfo)
	if err != nil {
		return nil, err
	}

	muxer := r.transports.Load()
	r.registerNewSession(hash, transportSession, muxer)
	return transportSession, nil
}

// retrieveRouterInfoWithTimeout looks up RouterInfo from NetDB with a timeout.
func (r *Router) retrieveRouterInfoWithTimeout(hash common.Hash) (*router_info.RouterInfo, error) {
	routerInfoChan, err := r.getRouterInfoChannel(hash)
	if err != nil {
		return nil, err
	}
	return r.waitForRouterInfo(routerInfoChan, hash)
}

// getRouterInfoChannel initiates a RouterInfo lookup and returns the result channel.
func (r *Router) getRouterInfoChannel(hash common.Hash) (<-chan router_info.RouterInfo, error) {
	db := r.GetNetDB()
	if db == nil {
		return nil, oops.Errorf("router NetDB not available")
	}
	routerInfoChan := db.GetRouterInfo(hash)
	if routerInfoChan == nil {
		return nil, oops.Errorf("no RouterInfo found for peer %x", hash[:8])
	}
	return routerInfoChan, nil
}

// waitForRouterInfo waits for a RouterInfo to arrive on the channel with timeout.
func (r *Router) waitForRouterInfo(ch <-chan router_info.RouterInfo, hash common.Hash) (*router_info.RouterInfo, error) {
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()

	select {
	case routerInfo, ok := <-ch:
		if !ok {
			// The lookup channel closed without delivering a RouterInfo. Treat
			// this as a definitive not-found rather than an ambiguous "receive
			// failure": the peer's RouterInfo is unavailable (absent, withheld
			// during a refresh cooldown, or a search that terminated without a
			// result). Callers (e.g. transit forwarding) rely on this being a
			// clean, terminal error so they can fail once and tear down.
			return nil, oops.Errorf("no RouterInfo available for peer %x", hash[:8])
		}
		return &routerInfo, nil
	case <-timer.C:
		r.logRouterInfoTimeout(hash)
		return nil, oops.Errorf("timeout waiting for RouterInfo for peer %x", hash[:8])
	}
}

// establishOutboundSession creates a new transport session to a peer.
func (r *Router) establishOutboundSession(hash common.Hash, routerInfo *router_info.RouterInfo) (i2np.I2NPTransportSession, error) {
	muxer := r.transports.Load()
	if err := r.validateTransportMuxer(hash); err != nil {
		return nil, err
	}

	transportSession, err := muxer.GetSession(*routerInfo)
	if err != nil {
		r.logSessionEstablishmentFailure(hash, routerInfo, err)
		// Attach the tunnel-level sentinel at this boundary: lib/transport
		// imports lib/tunnel, so the transport layer cannot name a tunnel
		// sentinel, and the pool above cannot name a transport one. The router
		// is the only place that sees both. errors.Is then carries it through
		// the oops.Wrapf chain up to the pool, which classifies the failure as
		// "we could not dial this peer" rather than guessing from prose
		// (issue #55).
		if errors.Is(err, transport.ErrNoTransportAvailable) {
			return nil, oops.Wrapf(fmt.Errorf("%w: %w", tunnel.ErrGatewayUnreachable, err), "failed to establish outbound session")
		}
		return nil, oops.Wrapf(err, "failed to establish outbound session")
	}

	return transportSession, nil
}

// validateTransportMuxer checks if the transport muxer is initialized.
func (r *Router) validateTransportMuxer(hash common.Hash) error {
	if r.transports.Load() == nil {
		log.WithFields(logger.Fields{
			"at":        "Router.GetSessionByHash",
			"phase":     "session_establishment",
			"operation": "outbound_connection",
			"peer_hash": logutil.HashPrefix(hash),
			"reason":    "transport_not_initialized",
		}).Error("TransportMuxer not initialized")
		return oops.Errorf("transport not initialized for peer %x", hash[:8])
	}
	return nil
}

// sessionRegisterer is the interface that session types must implement to be registered.
// It allows registerTypedSession to work with any concrete session type (NTCP2Session, SSU2Session).
type sessionRegisterer interface {
	transport.TransportSession
	i2npReader
	AppendCleanupCallback(func())
}

// registerTypedSession is a generic helper for registering transport sessions (NTCP2, SSU2).
// It consolidates the common 5-step registration pattern across all session types:
// 1. Add session to router's session registry before cleanup callback (closes ordering window)
// 2. Set cleanup callback to remove session on close AND release transport pool slot
// 3. Increment waitgroup to track reader goroutine lifetime
// 4. Start reader goroutine to process inbound I2NP messages
// 5. Log successful registration with transport type name
// This avoids duplication of identical code across NTCP2Session and SSU2Session cases.
// Note: addSession is called before AppendCleanupCallback to prevent a race where
// the cleanup fires before the entry exists in the registry.
func (r *Router) registerTypedSession(hash common.Hash, session sessionRegisterer, transportName string, muxer *transport.TransportMuxer) {
	r.addSession(hash, session)
	// Append both cleanup callbacks in order:
	// 1. Release transport pool slot
	// 2. Remove session from registry, but only if the registry still holds
	//    this session: a dead session closing late must not evict the
	//    replacement the router already established with the same peer.
	if muxer != nil {
		r.keepSessionSlot(session, muxer)
	}
	if !r.startSessionReader(hash, session) {
		return
	}
	session.AppendCleanupCallback(func() { r.removeSessionIfCurrent(hash, session) })
	log.WithField("peer_hash", logutil.HashPrefix(hash)).Debugf("Established and registered new outbound %s session", transportName)
}

// keepSessionSlot holds the transport pool slot of a dial until session closes.
// Dials to the same peer at the same time all get the same session, which needs
// only one slot, so the slots of the others are released.
func (r *Router) keepSessionSlot(session sessionRegisterer, muxer *transport.TransportMuxer) {
	if _, held := r.sessionSlots.LoadOrStore(session, struct{}{}); held {
		muxer.ReleaseSession()
		return
	}
	session.AppendCleanupCallback(func() {
		r.sessionSlots.Delete(session)
		muxer.ReleaseSession()
	})
}

// startSessionReader starts the goroutine that reads messages from session. It
// returns false if the session already has one.
func (r *Router) startSessionReader(hash common.Hash, session i2npReader) bool {
	if _, reading := r.sessionReaders.LoadOrStore(session, struct{}{}); reading {
		return false
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer r.sessionReaders.Delete(session)
		r.processSessionMessages(session, staticAuthenticatedPeer{hash: hash, handshakeComplete: true})
	}()
	return true
}

// readDialedSession registers a session the transport muxer returned or a
// transport opened, so that replies are also read on sessions opened for
// lookups, publishing and NAT traversal. Whoever opened the session releases
// its pool slot.
func (r *Router) readDialedSession(hash common.Hash, session transport.TransportSession) {
	// Stop must not start waiting for the readers while one is being added.
	r.runMux.RLock()
	defer r.runMux.RUnlock()
	if r.running {
		r.registerNewSession(hash, session, nil)
	}
}

// registerNewSession stores a newly established session and starts a reader
// goroutine so that inbound I2NP messages on outbound sessions are processed.
// Without the reader goroutine, messages (e.g. tunnel build replies) pile up in
// the session's recvChan and are never consumed, which was the root cause of
// zero operational tunnels.
// muxer is passed in to fix a connection pool leak: a cleanup callback is
// registered on the concrete session to release the transport pool slot when
// the session closes, even though the trackedSession wrapper is unwrapped here.
func (r *Router) registerNewSession(hash common.Hash, transportSession i2np.I2NPTransportSession, muxer *transport.TransportMuxer) {
	// Unwrap the trackedSession wrapper from TransportMuxer so the type switch
	// can match the concrete session type (NTCP2Session, SSU2Session).
	// Without this, the *trackedSession wrapper causes every case to miss,
	// falling through to the default branch and preventing reader goroutines
	// from starting on outbound sessions.
	type unwrapper interface {
		Unwrap() transport.TransportSession
	}
	if uw, ok := transportSession.(unwrapper); ok {
		if inner, ok := uw.Unwrap().(i2np.I2NPTransportSession); ok {
			transportSession = inner
		}
	}

	switch s := transportSession.(type) {
	case *ntcp.NTCP2Session:
		r.registerTypedSession(hash, s, "NTCP2", muxer)
	case *ssu2.SSU2Session:
		r.registerTypedSession(hash, s, "SSU2", muxer)
	default:
		log.WithField("peer_hash", logutil.HashPrefix(hash)).Warn("Unknown transport session type, cannot start reader goroutine")
	}
}

// logSessionEstablishmentFailure logs detailed context about session establishment failures.
// Downgraded from Error to Warn because the error is already returned to
// the caller; logging it again at Error inflated the apparent error count (E4/E5
// were the same event logged twice).
func (r *Router) logSessionEstablishmentFailure(hash common.Hash, routerInfo *router_info.RouterInfo, err error) {
	log.WithFields(logger.Fields{
		"at":            "Router.GetSessionByHash",
		"phase":         "session_establishment",
		"operation":     "outbound_connection",
		"peer_hash":     logutil.HashPrefix(hash),
		"error":         err.Error(),
		"address_count": len(routerInfo.RouterAddresses()),
		"has_ntcp2":     hasNTCP2Address(*routerInfo),
	}).Warn("failed to get session")
}

// logRouterInfoTimeout logs timeout events when waiting for RouterInfo from NetDB.
func (r *Router) logRouterInfoTimeout(hash common.Hash) {
	log.WithFields(logger.Fields{
		"at":        "Router.GetSessionByHash",
		"phase":     "session_establishment",
		"operation": "netdb_lookup",
		"peer_hash": logutil.HashPrefix(hash),
		"timeout":   "30s",
	}).Error("Timeout waiting for RouterInfo from NetDB")
}
