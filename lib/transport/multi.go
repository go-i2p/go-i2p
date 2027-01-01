package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"

	"github.com/go-i2p/go-i2p/lib/util/logutil"
)

// DefaultMaxConnections is the default maximum number of concurrent connections
// across all muxed transports. This prevents resource exhaustion under heavy load.
const DefaultMaxConnections = 1024

// peerCooldown is how long to suppress connection attempts to a peer after all
// transports failed. This avoids flooding the network with doomed dials. It
// doubles with every further failure, up to maxPeerCooldown.
const (
	peerCooldown    = 60 * time.Second
	maxPeerCooldown = 10 * time.Minute
)

// peerFailure records the failures to reach a peer since the last success.
type peerFailure struct {
	last  time.Time
	count int
}

// cooldown returns how long after the last failure the peer is left alone.
func (f peerFailure) cooldown() time.Duration {
	d := peerCooldown
	for i := 1; i < f.count && d < maxPeerCooldown; i++ {
		d *= 2
	}
	return min(d, maxPeerCooldown)
}

// Compile-time check that TransportMuxer implements Transport interface
var _ Transport = (*TransportMuxer)(nil)

// TransportMuxer muxes multiple transports into one Transport.
// It implements transport.Transport. It lets a router run NTCP2 and SSU2
// side by side and present them as a single transport, trying each underlying
// transport in order when establishing a session with a peer.
type TransportMuxer struct {
	// the underlying transports we are using in order of most prominant to least
	trans []Transport

	// MaxConnections is the maximum number of concurrent sessions allowed
	// across all transports in this muxer. 0 means use DefaultMaxConnections.
	MaxConnections int

	// activeSessionCount tracks the number of currently active sessions
	activeSessionCount int32 // atomic

	// failedPeers records the failures of peers whose transports all failed.
	// GetSession skips peers still inside the cooldown window to avoid
	// repeatedly dialling unreachable routers.
	failedPeers    map[[32]byte]peerFailure
	peerCooldownMu sync.Mutex

	// dialing holds, for every peer being dialed, a channel that is closed when
	// the attempt ends.
	dialing   map[[32]byte]chan struct{}
	dialingMu sync.Mutex

	// peerConnNotifier is told about peers no transport can reach. The outcome
	// of each dial is reported by the transport that made it.
	peerConnNotifier PeerConnNotifier

	// onSession, if set, is given every session GetSession returns.
	onSession func(peerHash common.Hash, session TransportSession)

	// acceptChan is a persistent channel fed by long-lived accept goroutines.
	// Lazily initialised by ensureAcceptLoop. Connections arriving here are
	// not yet counted against the connection limit — the caller of Accept /
	// AcceptWithTimeout must still call checkConnectionLimit.
	acceptChan chan acceptResult

	// acceptOnce guards one-time startup of the persistent accept loop.
	acceptOnce sync.Once

	// acceptDone is closed when Close() is called to signal accept goroutines to exit.
	acceptDone chan struct{}

	// acceptWg tracks the persistent accept goroutines so Close() can wait
	// for them to actually exit rather than hoping they will.
	acceptWg sync.WaitGroup

	// closeOnce ensures Close() is idempotent.
	closeOnce sync.Once
	closeErr  error

	// sessionAttemptsTotal counts all outbound GetSession attempts.
	sessionAttemptsTotal uint64
	// sessionNoCompatibleTotal counts failures where no transport matched peer addresses.
	sessionNoCompatibleTotal uint64
	// sessionAllFailedTotal counts failures where one or more transports matched
	// but every session establishment attempt failed.
	sessionAllFailedTotal uint64
	// sessionCooldownSkippedTotal counts attempts skipped due to peer cooldown.
	sessionCooldownSkippedTotal uint64
	// sessionPoolFullTotal counts failures due to reaching connection pool limit.
	sessionPoolFullTotal uint64
}

// MuxSessionFailureStats is a point-in-time snapshot of session-attempt outcomes
// tracked by TransportMuxer.
type MuxSessionFailureStats struct {
	SessionAttempts       uint64
	NoCompatibleTransport uint64
	AllTransportsFailed   uint64
	PeerCooldownSkipped   uint64
	ConnectionPoolFull    uint64
}

// Mux combines a set of transports together into a single TransportMuxer.
// The transports are tried in the order given (most preferred first) when a
// session is requested. See also [TransportMuxer].
func Mux(t ...Transport) (tmux *TransportMuxer) {
	tmux = &TransportMuxer{
		acceptDone:  make(chan struct{}),
		failedPeers: make(map[[32]byte]peerFailure),
	}
	tmux.trans = append(tmux.trans, t...)
	tmux.acceptWg.Add(1)
	go tmux.failedPeersCleanupLoop()
	return tmux
}

// MuxWithLimit creates a TransportMuxer with a specified maximum connection limit.
// The limit caps the total number of concurrent sessions across all muxed
// transports, protecting the router from resource exhaustion. See also [Mux].
func MuxWithLimit(maxConnections int, t ...Transport) (tmux *TransportMuxer) {
	tmux = Mux(t...)
	tmux.MaxConnections = maxConnections
	return tmux
}

func (tmux *TransportMuxer) logMuxerMethod(methodName string, fields logger.Fields, level, message string) {
	entry := logAt("(TransportMuxer) " + methodName).WithFields(fields)
	switch level {
	case "error":
		entry.Error(message)
	case "warn":
		entry.Warn(message)
	default:
		entry.Debug(message)
	}
}

// SetPeerConnNotifier sets the callback for transport-layer connection feedback.
// This allows higher-level components (e.g. PeerTracker) to receive success/failure
// notifications without importing transport packages.
func (tmux *TransportMuxer) SetPeerConnNotifier(notifier PeerConnNotifier) {
	tmux.peerConnNotifier = notifier
}

// SetSessionHandler sets a function that is given every session GetSession
// returns, and those a transport opens for itself, so that messages the peer
// sends back on it are read whoever opened it. The same session can be given
// more than once. Call it before use.
func (tmux *TransportMuxer) SetSessionHandler(handler func(peerHash common.Hash, session TransportSession)) {
	tmux.onSession = handler
	for _, t := range tmux.trans {
		if t, ok := t.(interface {
			SetSessionHandler(func(peerHash common.Hash, session TransportSession))
		}); ok {
			t.SetSessionHandler(handler)
		}
	}
}

// ReleaseSession decrements the active session counter.
// This should be called when a session is closed to free up capacity.
// If the counter would go below zero (indicating a bookkeeping bug with more
// releases than reservations), it is clamped at zero and logged as a warning.
func (tmux *TransportMuxer) ReleaseSession() {
	newCount := atomic.AddInt32(&tmux.activeSessionCount, -1)
	if newCount < 0 {
		// Underflow: more releases than reservations; indicates a bug in session tracking.
		// Clamp to zero and log a warning.
		atomic.StoreInt32(&tmux.activeSessionCount, 0)
		logAt("(TransportMuxer) ReleaseSession").WithFields(logger.Fields{}).Warn("session counter underflow; releases exceed reservations (clamped to 0)")
	}
}

// SetIdentity sets the identity for every transport. Each underlying transport
// is bound to the same router identity so the muxer presents a single router to
// the network. See also [Transport.SetIdentity].
func (tmux *TransportMuxer) SetIdentity(ident router_info.RouterInfo) (err error) {
	identHash, _ := ident.IdentHash()
	tmux.logMuxerMethod("SetIdentity", logger.Fields{
		"reason":          "configure_all_transports",
		"identity_hash":   logutil.HashPrefix(identHash),
		"transport_count": len(tmux.trans),
	}, "debug", "setting identity for all transports")
	for i, t := range tmux.trans {
		err = t.SetIdentity(ident)
		if err != nil {
			tmux.logMuxerMethod("SetIdentity", logger.Fields{
				"reason":          "transport_rejected_identity",
				"transport_index": i,
				"error":           err.Error(),
			}, "error", "failed to set identity for transport")
			// an error happened let's return and complain
			return err
		}
		tmux.logMuxerMethod("SetIdentity", logger.Fields{
			"reason":          "transport_configured",
			"transport_index": i,
		}, "debug", "identity set for transport")
	}
	tmux.logMuxerMethod("SetIdentity", logger.Fields{
		"reason": "all_transports_configured",
	}, "debug", "identity set for all transports")
	return err
}

// Close closes every transport that this transport muxer has. It stops the
// persistent accept loop and waits for its goroutines to exit, so the muxer is
// safe to discard once it returns.
func (tmux *TransportMuxer) Close() (err error) {
	tmux.closeOnce.Do(func() {
		tmux.logMuxerMethod("Close", logger.Fields{
			"reason":          "shutdown_requested",
			"transport_count": len(tmux.trans),
		}, "debug", "closing all transports")

		tmux.signalAcceptDone()

		errs := tmux.closeAllTransports()

		tmux.waitForAcceptGoroutines()

		tmux.logMuxerMethod("Close", logger.Fields{
			"reason": "all_transports_closed",
		}, "debug", "all transports closed")
		tmux.closeErr = errors.Join(errs...)
	})
	return tmux.closeErr
}

// signalAcceptDone closes the acceptDone channel to stop persistent accept loops.
// Safe to call if the channel is already closed.
func (tmux *TransportMuxer) signalAcceptDone() {
	select {
	case <-tmux.acceptDone:
		// already closed
	default:
		close(tmux.acceptDone)
	}
}

// closeAllTransports iterates through all registered transports and closes each one,
// collecting any errors encountered.
func (tmux *TransportMuxer) closeAllTransports() []error {
	var errs []error
	for i, t := range tmux.trans {
		if closeErr := t.Close(); closeErr != nil {
			errs = append(errs, closeErr)
			tmux.logMuxerMethod("Close", logger.Fields{
				"reason":          "transport_close_failed",
				"transport_index": i,
				"error":           closeErr.Error(),
			}, "warn", "error closing transport")
		} else {
			tmux.logMuxerMethod("Close", logger.Fields{
				"reason":          "transport_closed",
				"transport_index": i,
			}, "debug", "transport closed successfully")
		}
	}
	return errs
}

// waitForAcceptGoroutines waits up to 3 seconds for accept goroutines to exit
// after transports have been closed.
func (tmux *TransportMuxer) waitForAcceptGoroutines() {
	acceptExited := make(chan struct{})
	safeGo("TransportMuxer.waitForAcceptGoroutines", func() {
		tmux.acceptWg.Wait()
		close(acceptExited)
	})
	select {
	case <-acceptExited:
		tmux.logMuxerMethod("Close", logger.Fields{
			"reason": "accept_goroutines_exited",
		}, "debug", "all accept goroutines exited cleanly")
	case <-time.After(acceptGoroutineWaitTimeout):
		tmux.logMuxerMethod("Close", logger.Fields{
			"reason": "accept_goroutines_timeout",
		}, "warn", "timed out waiting for accept goroutines to exit")
	}
}

// Name returns the name of this transport combined with the names of all the ones that we mux.
func (tmux *TransportMuxer) Name() string {
	if len(tmux.trans) == 0 {
		return "Muxed Transport: (none)"
	}

	var sb strings.Builder
	sb.WriteString("Muxed Transport: ")
	first := true
	for _, t := range tmux.trans {
		if t == nil {
			continue
		}
		if !first {
			sb.WriteString(", ")
		}
		first = false
		sb.WriteString(t.Name())
	}
	return sb.String()
}

// tryGetSessionFromTransport attempts to get a session from a compatible transport.
// Returns the session and nil if successful, or nil and an error if it fails.
func (tmux *TransportMuxer) tryGetSessionFromTransport(t Transport, routerInfo router_info.RouterInfo, index int) (TransportSession, error) {
	peerHash, _ := routerInfo.IdentHash()
	startTime := time.Now()
	logAt("(TransportMuxer) GetSession").WithFields(logger.Fields{
		"reason":          "compatible_transport_found",
		"transport_index": index,
	}).Debug("found compatible transport, attempting session")

	s, err := t.GetSession(routerInfo)
	if err != nil {
		elapsedMs := time.Since(startTime).Milliseconds()
		logAt("(TransportMuxer) GetSession").WithFields(logger.Fields{
			"phase":           "session_establishment",
			"reason":          "session_creation_failed",
			"transport_name":  t.Name(),
			"transport_index": index,
			"peer_hash":       fmt.Sprintf("%x", peerHash[:]),
			"error":           err.Error(),
			"elapsed_ms":      elapsedMs,
			"impact":          "cannot communicate with this peer via this transport",
			"addresses":       len(routerInfo.RouterAddresses()),
		}).Debug("transport session failed, trying next transport")
		return nil, err
	}

	elapsedMs := time.Since(startTime).Milliseconds()
	logAt("(TransportMuxer) GetSession").WithFields(logger.Fields{
		"reason":          "session_established",
		"transport_index": index,
		"elapsed_ms":      elapsedMs,
	}).Debug("successfully got session from transport")
	return s, nil
}

// collectAddressTypes returns the transport style strings from all RouterAddresses.
func collectAddressTypes(routerInfo router_info.RouterInfo) []string {
	addressTypes := make([]string, 0, len(routerInfo.RouterAddresses()))
	for _, addr := range routerInfo.RouterAddresses() {
		style := addr.TransportStyle()
		if styleBytes, err := style.Data(); err == nil {
			addressTypes = append(addressTypes, string(styleBytes))
		}
	}
	return addressTypes
}

// logNoTransportError logs diagnostics when none of our registered transports
// know how to reach the peer's advertised address types at all.
func (tmux *TransportMuxer) logNoTransportError(routerInfo router_info.RouterInfo) {
	peerHash, _ := routerInfo.IdentHash()
	addressTypes := collectAddressTypes(routerInfo)

	logAt("(TransportMuxer) GetSession").WithFields(logger.Fields{
		"phase":          "session_establishment",
		"reason":         "no_compatible_transport",
		"peer_hash":      fmt.Sprintf("%x", peerHash[:]),
		"num_transports": len(tmux.trans),
		"addresses":      len(routerInfo.RouterAddresses()),
		"address_types":  addressTypes,
		"impact":         "peer completely unreachable",
		"diagnosis":      "none of our registered transports support this peer's address types",
	}).Error("failed to get session - no compatible transport for peer's address types")
}

// logAllTransportsFailed logs diagnostics when compatible transports were found
// but every attempt to establish a session failed.
func (tmux *TransportMuxer) logAllTransportsFailed(routerInfo router_info.RouterInfo, cause error) {
	peerHash, _ := routerInfo.IdentHash()
	addressTypes := collectAddressTypes(routerInfo)

	cooldown := tmux.recordPeerFailure(peerHash, !errors.Is(cause, ErrConnectionPoolFull))

	logAt("(TransportMuxer) GetSession").WithFields(logger.Fields{
		"phase":          "session_establishment",
		"reason":         "all_transports_failed",
		"peer_hash":      fmt.Sprintf("%x", peerHash[:]),
		"num_transports": len(tmux.trans),
		"addresses":      len(routerInfo.RouterAddresses()),
		"address_types":  addressTypes,
		"cooldown":       cooldown.String(),
		"impact":         "peer unreachable via all compatible transports",
		"diagnosis":      "all compatible transport handshakes or dials failed; set the log level to debug for each attempt",
	}).Info("failed to get session - all compatible transports failed")
}

// isPeerCoolingDown returns true if we recently failed to reach this peer and
// should skip retrying until the cooldown expires.
func (tmux *TransportMuxer) isPeerCoolingDown(peerHash [32]byte) bool {
	tmux.peerCooldownMu.Lock()
	defer tmux.peerCooldownMu.Unlock()

	failure, ok := tmux.failedPeers[peerHash]
	return ok && time.Since(failure.last) < failure.cooldown()
}

// recordPeerFailure marks a peer as recently failed so future GetSession calls
// are suppressed for the cooldown window, which it returns. The window only
// grows if the peer is to blame, and once for attempts made at the same time.
func (tmux *TransportMuxer) recordPeerFailure(peerHash [32]byte, peerAtFault bool) time.Duration {
	tmux.peerCooldownMu.Lock()
	defer tmux.peerCooldownMu.Unlock()

	now := time.Now()
	failure := tmux.failedPeers[peerHash]
	if peerAtFault && now.Sub(failure.last) >= failure.cooldown() {
		failure.count++
	}
	failure.last = now
	tmux.failedPeers[peerHash] = failure
	return failure.cooldown()
}

// clearPeerFailures forgets the failures of a peer that was reached.
func (tmux *TransportMuxer) clearPeerFailures(peerHash [32]byte) {
	tmux.peerCooldownMu.Lock()
	defer tmux.peerCooldownMu.Unlock()

	delete(tmux.failedPeers, peerHash)
}

// cleanupExpiredPeers removes failedPeers entries that are no longer needed.
// They outlive their cooldown so that the next failure extends it.
// This prevents unbounded map growth for peers that fail once and are never
// re-contacted.
func (tmux *TransportMuxer) cleanupExpiredPeers() {
	tmux.peerCooldownMu.Lock()
	defer tmux.peerCooldownMu.Unlock()
	for hash, failure := range tmux.failedPeers {
		if time.Since(failure.last) >= 2*maxPeerCooldown {
			delete(tmux.failedPeers, hash)
		}
	}
}

// failedPeersCleanupLoop periodically sweeps expired entries from the
// failedPeers map to prevent unbounded growth over the router's lifetime.
func (tmux *TransportMuxer) failedPeersCleanupLoop() {
	defer tmux.acceptWg.Done()
	ticker := time.NewTicker(failedPeersCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			// I2P-004: this cleanup loop runs unrecovered; a panic in
			// cleanupExpiredPeers would kill the router. Recover and skip one tick.
			tmux.cleanupExpiredPeersSafe()
		case <-tmux.acceptDone:
			return
		}
	}
}

// cleanupExpiredPeersSafe runs one failed-peer cleanup pass with panic
// recovery. I2P-004: the cleanup goroutine has no upstream recover seam, so a
// panic would otherwise take down the whole router process. The panic is
// logged and the tick skipped; the loop survives to the next interval.
func (tmux *TransportMuxer) cleanupExpiredPeersSafe() {
	defer func() {
		if r := recover(); r != nil {
			logAt("(TransportMuxer) failedPeersCleanupLoop").WithField("panic", r).
				Error("recovered from panic in failed-peer cleanup; skipping this interval")
		}
	}()
	tmux.cleanupExpiredPeers()
}

// get a transport session given a RouterInfo
// return session and nil if successful
// findCompatibleSession tries each registered transport in order, those with an
// open session first, and returns the first session. Returns the session, whether any
// compatible transport was found, whether a slot was consumed, and
// ErrConnectionPoolFull if a compatible transport had no room.
func (tmux *TransportMuxer) findCompatibleSession(routerInfo router_info.RouterInfo) (TransportSession, bool, bool, error) {
	var poolErr error
	peerHash, _ := routerInfo.IdentHash()
	for i, t := range tmux.openSessionsFirst(peerHash) {
		if !t.Compatible(routerInfo) {
			continue
		}
		s, err := tmux.tryGetSessionFromTransport(t, routerInfo, i)
		if err != nil {
			if errors.Is(err, ErrConnectionPoolFull) {
				poolErr = err
			}
			continue
		}
		tmux.clearPeerFailures(peerHash)
		return s, true, true, nil
	}
	// Walk again to report whether any compatible transport existed.
	for _, t := range tmux.trans {
		if t.Compatible(routerInfo) {
			return nil, true, false, poolErr
		}
	}
	return nil, false, false, nil
}

// openSessionsFirst returns the transports, those with a session to the peer first.
// Otherwise a message would wait for another transport to connect or fail.
func (tmux *TransportMuxer) openSessionsFirst(peerHash common.Hash) []Transport {
	open := make([]Transport, 0, len(tmux.trans))
	var others []Transport
	for _, t := range tmux.trans {
		if t.HasSession(peerHash) {
			open = append(open, t)
		} else {
			others = append(others, t)
		}
	}
	return append(open, others...)
}

func (tmux *TransportMuxer) beginSessionAttempt(routerInfo router_info.RouterInfo) error {
	atomic.AddUint64(&tmux.sessionAttemptsTotal, 1)

	peerHash, _ := routerInfo.IdentHash()

	// Skip peers that recently failed all transports (cooldown window), unless
	// they have connected to us since.
	if tmux.isPeerCoolingDown(peerHash) && !tmux.HasSession(peerHash) {
		atomic.AddUint64(&tmux.sessionCooldownSkippedTotal, 1)
		tmux.logMuxerMethod("GetSession", logger.Fields{
			"reason":    "peer_cooldown",
			"peer_hash": logutil.HashPrefix(peerHash),
		}, "debug", "skipping peer still in cooldown")
		return ErrNoTransportAvailable
	}

	tmux.logMuxerMethod("GetSession", logger.Fields{
		"reason":         "attempting_peer_connection",
		"peer_hash":      logutil.HashPrefix(peerHash),
		"num_transports": len(tmux.trans),
	}, "debug", "attempting to get session")

	return tmux.checkConnectionLimit()
}

func (tmux *TransportMuxer) handleSessionFailure(routerInfo router_info.RouterInfo, compatibleFound bool, cause error) error {
	peerHash, _ := routerInfo.IdentHash()

	if compatibleFound {
		atomic.AddUint64(&tmux.sessionAllFailedTotal, 1)
		tmux.logAllTransportsFailed(routerInfo, cause)
	} else {
		atomic.AddUint64(&tmux.sessionNoCompatibleTotal, 1)
		tmux.logNoTransportError(routerInfo)

		// Notify peer tracker of no compatible transport
		if tmux.peerConnNotifier != nil {
			tmux.peerConnNotifier.RecordTransportFailure(peerHash, "none", "no compatible transport for peer's address types")
		}
	}
	return ErrNoTransportAvailable
}

// GetSession returns nil and ErrNoTransportAvailable if we failed to get a session,
// or nil and ErrConnectionPoolFull if the connection limit has been reached.
//
// Only one attempt per peer runs at a time. Others wait for it and then use its
// session, or find the peer in cooldown.
func (tmux *TransportMuxer) GetSession(routerInfo router_info.RouterInfo) (s TransportSession, err error) {
	peerHash, _ := routerInfo.IdentHash()
	if !tmux.HasSession(peerHash) {
		defer tmux.beginDial(peerHash)()
	}

	if err := tmux.beginSessionAttempt(routerInfo); err != nil {
		return nil, err
	}

	// Ensure the reserved slot is released if we don't return a session.
	// This prevents permanent counter drift if a transport panics or all
	// transports fail to produce a session.
	slotUsed := false
	defer func() {
		if !slotUsed {
			atomic.AddInt32(&tmux.activeSessionCount, -1)
		}
	}()

	session, compatibleFound, slotConsumed, err := tmux.findCompatibleSession(routerInfo)
	if slotConsumed {
		slotUsed = true
		if tmux.onSession != nil {
			if peerHash, err := routerInfo.IdentHash(); err == nil {
				tmux.onSession(peerHash, session)
			}
		}
		return &trackedSession{TransportSession: session, mux: tmux}, nil
	}

	// No session established — slot will be released by defer.
	return nil, tmux.handleSessionFailure(routerInfo, compatibleFound, err)
}

// beginDial waits until no other attempt to reach the peer is running and returns
// a function that ends this one.
func (tmux *TransportMuxer) beginDial(peerHash [32]byte) (end func()) {
	for {
		tmux.dialingMu.Lock()
		other, busy := tmux.dialing[peerHash]
		if !busy {
			break
		}
		tmux.dialingMu.Unlock()
		<-other
	}
	defer tmux.dialingMu.Unlock()

	done := make(chan struct{})
	if tmux.dialing == nil {
		tmux.dialing = make(map[[32]byte]chan struct{})
	}
	tmux.dialing[peerHash] = done
	return func() {
		tmux.dialingMu.Lock()
		delete(tmux.dialing, peerHash)
		tmux.dialingMu.Unlock()
		close(done)
	}
}

// Compatible returns true if there is a transport that we mux that is compatible with this RouterInfo.
// It is used by higher layers to decide whether a peer is reachable through any
// of the muxed transports before attempting a session.
func (tmux *TransportMuxer) Compatible(routerInfo router_info.RouterInfo) bool {
	for _, t := range tmux.trans {
		if t.Compatible(routerInfo) {
			return true
		}
	}
	return false
}

// HasSession returns true if any underlying transport has an active session for the given peer hash.
// This allows higher layers to check session availability without triggering a new dial attempt.
func (tmux *TransportMuxer) HasSession(peerHash common.Hash) bool {
	for _, t := range tmux.trans {
		if t.HasSession(peerHash) {
			return true
		}
	}
	return false
}

// Accept accepts an incoming connection from any available transport.
// This implements the Transport interface requirement.
// It listens on ALL transports via a persistent accept loop and returns the first connection.
// Returns the connection and nil on success.
// Returns nil and ErrNoTransportAvailable if no transports are configured.
// Returns nil and ErrConnectionPoolFull if it had to refuse a connection because the
// connection limit has been reached.
func (tmux *TransportMuxer) Accept() (net.Conn, error) {
	tmux.logMuxerMethod("Accept", logger.Fields{
		"reason":          "awaiting_connection",
		"transport_count": len(tmux.trans),
	}, "debug", "accepting connection from all transports")

	if err := tmux.validateTransports(); err != nil {
		return nil, err
	}

	tmux.ensureAcceptLoop()

	return tmux.waitForAcceptedConnection()
}

// waitForAcceptedConnection blocks until a connection is available from the accept loop
// or the muxer shuts down. Returns the accepted connection wrapped in a trackedConn.
func (tmux *TransportMuxer) waitForAcceptedConnection() (net.Conn, error) {
	select {
	case res, ok := <-tmux.acceptChan:
		return tmux.handleAcceptResultCommon(res, ok, "Accept")
	case <-tmux.acceptDone:
		return nil, oops.Errorf("transport muxer closed")
	}
}

// Addr returns the address of the first transport's listener.
// This implements the Transport interface requirement.
// Returns nil if no transports are configured.
func (tmux *TransportMuxer) Addr() net.Addr {
	if len(tmux.trans) == 0 {
		return nil
	}
	return tmux.trans[0].Addr()
}

// AcceptWithTimeout accepts an incoming connection with a timeout.
// This method listens on ALL transports via a persistent accept loop with a timeout,
// enabling graceful shutdown of session monitoring loops.
// Returns the connection and nil on success.
// Returns nil and context.DeadlineExceeded if the timeout expires.
// Returns nil and ErrConnectionPoolFull if it had to refuse a connection because the
// connection limit has been reached.
// Returns nil and any other error from the underlying transport Accept().
func (tmux *TransportMuxer) AcceptWithTimeout(timeout time.Duration) (net.Conn, error) {
	tmux.logMuxerMethod("AcceptWithTimeout", logger.Fields{
		"reason":          "awaiting_connection",
		"timeout_ms":      timeout.Milliseconds(),
		"transport_count": len(tmux.trans),
	}, "debug", "accepting connection with timeout from all transports")

	if err := tmux.validateTransports(); err != nil {
		return nil, err
	}

	tmux.ensureAcceptLoop()

	return tmux.waitForConnection(timeout)
}

// waitForConnection blocks until a connection is accepted, the timeout expires,
// or the muxer is closed.
func (tmux *TransportMuxer) waitForConnection(timeout time.Duration) (net.Conn, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case res, ok := <-tmux.acceptChan:
		return tmux.handleAcceptResultCommon(res, ok, "AcceptWithTimeout")
	case <-timer.C:
		tmux.logMuxerMethod("AcceptWithTimeout", logger.Fields{
			"reason": "timeout_exceeded",
		}, "debug", "accept timed out")
		return nil, context.DeadlineExceeded
	case <-tmux.acceptDone:
		return nil, oops.Errorf("transport muxer closed")
	}
}

// handleAcceptResultCommon processes a result from the accept channel.
func (tmux *TransportMuxer) handleAcceptResultCommon(res acceptResult, ok bool, methodName string) (net.Conn, error) {
	if !ok {
		return nil, oops.Errorf("transport muxer closed")
	}
	if res.err != nil {
		return nil, res.err
	}
	if err := tmux.checkConnectionLimit(); err != nil {
		// Closing an SSU2 connection waits for the peer's answer.
		safeGo("TransportMuxer.refuseConnection", func() { _ = res.conn.Close() })
		return nil, err
	}
	tmux.logMuxerMethod(methodName, logger.Fields{
		"reason":          "connection_accepted",
		"transport_index": res.transportIndex,
		"active_sessions": atomic.LoadInt32(&tmux.activeSessionCount),
	}, "debug", "accept succeeded")
	return NewTrackedConn(res.conn, tmux.ReleaseSession), nil
}

// validateTransports checks that at least one transport is configured.
// Returns ErrNoTransportAvailable if no transports are registered.
func (tmux *TransportMuxer) validateTransports() error {
	if len(tmux.trans) == 0 {
		return ErrNoTransportAvailable
	}
	return nil
}

// ensureAcceptLoop starts the persistent accept goroutines exactly once.
// Each transport gets one long-lived goroutine that continuously calls Accept()
// and feeds results into the shared acceptChan. Goroutines exit when their
// transport.Accept() returns an error after Close() has been called, or
// when acceptDone is closed.
func (tmux *TransportMuxer) ensureAcceptLoop() {
	tmux.acceptOnce.Do(func() {
		// Buffer large enough so goroutines can always send without blocking
		tmux.acceptChan = make(chan acceptResult, len(tmux.trans)*acceptChanBufferPerTransport)
		for i, t := range tmux.trans {
			tmux.acceptWg.Add(1)
			go tmux.runAcceptWorker(t, i)
		}
	})
}

// runAcceptWorker runs a persistent accept loop for a single transport.
// It continuously calls Accept() on the transport and forwards results
// to the shared acceptChan. The worker exits when acceptDone is closed.
func (tmux *TransportMuxer) runAcceptWorker(t Transport, index int) {
	defer tmux.acceptWg.Done()
	for {
		if tmux.runAcceptIterationSafe(t, index) {
			return
		}
	}
}

// runAcceptIterationSafe performs one accept-and-deliver iteration with panic
// recovery. I2P-004: the accept worker runs unrecovered, and the connection it
// hands off can trigger parsing that panics, so a panic would otherwise kill
// the whole router process. On panic the iteration is abandoned and the worker
// survives (returns false to keep looping). Returns true only when the worker
// should exit (shutdown or terminal accept error).
func (tmux *TransportMuxer) runAcceptIterationSafe(t Transport, index int) (exit bool) {
	defer func() {
		if r := recover(); r != nil {
			logAt("(TransportMuxer) acceptLoop").WithFields(logger.Fields{
				"transport_index": index,
				"panic":           r,
			}).Error("recovered from panic in accept worker; continuing")
			exit = false
		}
	}()
	conn, err := t.Accept()
	if tmux.isShuttingDown(conn) {
		return true
	}
	return !tmux.processAcceptResult(conn, err, index)
}

// processAcceptResult processes accept result and returns false if worker should stop.
func (tmux *TransportMuxer) processAcceptResult(conn net.Conn, err error, index int) bool {
	if err != nil {
		tmux.logMuxerMethod("acceptLoop", logger.Fields{
			"transport_index": index,
			"error":           err.Error(),
		}, "debug", "accept error from transport")
		if tmux.shouldStopAfterError() {
			return false
		}
		// Temporary error — brief back-off then retry
		time.Sleep(acceptRetryBackoff)
		return true
	}
	return tmux.deliverAcceptResult(conn, index)
}

// isShuttingDown checks whether the muxer is shutting down and closes
// any just-accepted connection if so.
func (tmux *TransportMuxer) isShuttingDown(conn net.Conn) bool {
	select {
	case <-tmux.acceptDone:
		if conn != nil {
			conn.Close()
		}
		return true
	default:
		return false
	}
}

// shouldStopAfterError checks whether the muxer is shutting down after
// an accept error. Returns true if the accept loop should exit.
func (tmux *TransportMuxer) shouldStopAfterError() bool {
	select {
	case <-tmux.acceptDone:
		return true
	default:
		return false
	}
}

// deliverAcceptResult sends a successfully accepted connection to the
// shared acceptChan. Returns false if the muxer is shutting down.
func (tmux *TransportMuxer) deliverAcceptResult(conn net.Conn, index int) bool {
	select {
	case tmux.acceptChan <- acceptResult{conn: conn, err: nil, transportIndex: index}:
		return true
	case <-tmux.acceptDone:
		conn.Close()
		return false
	}
}

type acceptResult struct {
	conn           net.Conn
	err            error
	transportIndex int
}

// getMaxConnections returns the effective maximum connection limit.
// Returns DefaultMaxConnections if MaxConnections is not set (0 or negative).
func (tmux *TransportMuxer) getMaxConnections() int {
	if tmux.MaxConnections <= 0 {
		return DefaultMaxConnections
	}
	return tmux.MaxConnections
}

// ActiveSessionCount returns the current number of active sessions tracked by the muxer.
// It is used to enforce the connection limit and for monitoring. See also [TransportMuxer].
func (tmux *TransportMuxer) ActiveSessionCount() int {
	return int(atomic.LoadInt32(&tmux.activeSessionCount))
}

// checkConnectionLimit atomically reserves a connection slot. Returns
// ErrConnectionPoolFull if the maximum number of concurrent connections
// has been reached, or nil on success. The caller MUST call
// releaseConnectionSlot if the session creation ultimately fails.
func (tmux *TransportMuxer) checkConnectionLimit() error {
	max := int32(tmux.getMaxConnections())
	current, ok := atomicCompareAndSwapRetry(&tmux.activeSessionCount, func(value int32) bool {
		return value < max
	}, 1)
	if !ok {
		atomic.AddUint64(&tmux.sessionPoolFullTotal, 1)
		tmux.logMuxerMethod("checkConnectionLimit", logger.Fields{
			"reason":          "connection_pool_full",
			"active_sessions": int(current),
			"max_connections": int(max),
		}, "warn", "connection pool limit reached")
		return ErrConnectionPoolFull
	}
	return nil
}

// GetSessionFailureStats returns a snapshot of tracked session-attempt outcomes.
// It exposes the counters that explain why outbound sessions fail, which is
// useful for diagnostics. See also [MuxSessionFailureStats].
func (tmux *TransportMuxer) GetSessionFailureStats() MuxSessionFailureStats {
	return MuxSessionFailureStats{
		SessionAttempts:       atomic.LoadUint64(&tmux.sessionAttemptsTotal),
		NoCompatibleTransport: atomic.LoadUint64(&tmux.sessionNoCompatibleTotal),
		AllTransportsFailed:   atomic.LoadUint64(&tmux.sessionAllFailedTotal),
		PeerCooldownSkipped:   atomic.LoadUint64(&tmux.sessionCooldownSkippedTotal),
		ConnectionPoolFull:    atomic.LoadUint64(&tmux.sessionPoolFullTotal),
	}
}

// GetTransports returns a copy of the slice of transports in this muxer.
// This allows external code to iterate over transports without exposing internal state.
func (tmux *TransportMuxer) GetTransports() []Transport {
	// Return a copy to prevent external modifications
	transports := make([]Transport, len(tmux.trans))
	copy(transports, tmux.trans)
	return transports
}

// trackedSession wraps a TransportSession to auto-decrement the active
// session counter when Close() is called. This prevents counter drift
// that occurs when callers forget to call ReleaseSession().
type trackedSession struct {
	TransportSession
	mux      *TransportMuxer
	released int32 // atomic; 1 = already released
}

// Unwrap returns the underlying TransportSession without the tracking wrapper.
// This allows callers (e.g. registerNewSession) to type-assert the concrete
// session type (NTCP2Session, SSU2Session) for protocol-specific handling.
func (ts *trackedSession) Unwrap() TransportSession {
	return ts.TransportSession
}

// Close closes the underlying session and decrements the active session
// counter exactly once, even if Close is called multiple times.
func (ts *trackedSession) Close() error {
	if atomic.CompareAndSwapInt32(&ts.released, 0, 1) {
		ts.mux.ReleaseSession()
	}
	return ts.TransportSession.Close()
}
