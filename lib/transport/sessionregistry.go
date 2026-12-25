package transport

import (
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/logger"
)

// SessionRegistry manages the ownership invariant for transport session maps,
// eliminating duplication between NTCP2Transport and SSU2Transport.
// Session Map Ownership Invariant (X-3 fix):
// Each peerHash in the sessions map has EXACTLY ONE owner at any given time:
// - net.Conn (or transport-specific conn type): owned by trackInbound,
// transferable to Accept or promotion
// - acceptedConn: owned by the Accept() consumer; MUST NOT be promoted (dual-ownership)
// - Session: owned by the session lifecycle; cleanup via Remove
// State transitions use CompareAndSwap to prevent race conditions:
// - rawConn → acceptedConn: tracked but wrapped to prevent promotion
// - rawConn → Session: CAS in Promote (after successful session creation)
// If inbound Accept CAS fails, a concurrent GetSession has already promoted the connection;
// do not deliver to Accept (ownership already transferred to the session).
// If promotion CAS fails, another goroutine won the race; close the duplicate session.
type SessionRegistry struct {
	// sessions map[RouterHash]<value> where value can be:
	// - net.Conn (raw inbound connection after tracking, before Accept or promotion)
	// - acceptedConn (wrapper marking ownership transferred to Accept() consumer - MUST NOT promote)
	// - Session (fully established session)
	sessions sync.Map

	// sessionCount tracks active sessions (used for O(1) SessionCount queries)
	sessionCount int32

	// isShuttingDown is set during Close() for visibility
	isShuttingDown int32

	// logger is used for diagnostic output
	logger *logger.Entry
}

// NewSessionRegistry creates a new session registry with the given logger.
// It is shared by the NTCP2 and SSU2 transports to enforce the single-owner
// invariant on their session maps. See also [SessionRegistry].
func NewSessionRegistry(logger *logger.Entry) *SessionRegistry {
	return &SessionRegistry{
		logger: logger,
	}
}

// TrackInboundConnection attempts to track a raw inbound connection.
// Returns true if this is a fresh connection (first time seeing this peer).
// Returns false if a duplicate was detected (another connection from same peer already exists).
// On duplicate, the connection is NOT added to the registry; the caller should
// handle closing it. The session slot is unreserved by the caller.
// NOTE: This method does NOT increment the session count. The count was already
// incremented by CheckLimitAndIncrement when the slot was reserved before the handshake.
func (sr *SessionRegistry) TrackInboundConnection(conn interface{}, peerHash data.Hash) bool {
	_, loaded := sr.sessions.LoadOrStore(peerHash, conn)
	return !loaded
}

// MarkAccepted marks a tracked connection as delivered to Accept().
// This prevents the connection from being promoted to a session (dual-ownership protection).
// Returns true if the mark succeeded, false if the connection was already promoted
// or removed (in which case no accept should be delivered).
func (sr *SessionRegistry) MarkAccepted(peerHash data.Hash, original interface{}) bool {
	marker := &AcceptedConn{Value: original}
	return sr.sessions.CompareAndSwap(peerHash, original, marker)
}

// AdoptAccepted replaces the accepted marker of conn with the session that was
// built on it. It returns false if the entry no longer belongs to conn.
func (sr *SessionRegistry) AdoptAccepted(peerHash data.Hash, conn, session interface{}) bool {
	entry, _ := sr.sessions.Load(peerHash)
	owner, accepted := AcceptedConnValue(entry)
	return accepted && owner == conn && sr.sessions.CompareAndSwap(peerHash, entry, session)
}

// PromoteOptions configures promotion behavior. It carries the callbacks that
// Promote runs once a raw connection wins the promotion race, so the registry
// stays transport-agnostic. See also [SessionRegistry.Promote].
type PromoteOptions struct {
	// PreflightCheck is called after CAS succeeds but before callback/workers start.
	// Used for logging/validation. Can be nil.
	PreflightCheck func() error

	// SetCallback is called to set the session's cleanup callback.
	SetCallback func(callback func())

	// StartWorkers starts the session's background workers.
	// Called only after CAS succeeds and callback is set.
	StartWorkers func()
}

// Promote attempts to promote a raw connection to a session via CompareAndSwap.
// The newSession must be the session object to store in the registry.
// Returns (session, true) if promotion succeeded, (nil, false) if it lost the race.
// On promotion success:
// 1. PreflightCheck is called (if provided) for validation
// 2. SetCallback is called to install the cleanup callback
// 3. StartWorkers is called to begin session's background work
// On promotion failure (race lost):
// - The caller is responsible for closing the session and connection
func (sr *SessionRegistry) Promote(peerHash data.Hash, original, newSession interface{}, opts PromoteOptions) (interface{}, bool) {
	// Defense-in-depth: refuse to promote an AcceptedConn (dual-ownership protection)
	if IsAcceptedConn(original) {
		sr.logger.WithField("peer_hash", logutil.HashPrefixPlain(peerHash)).
			Error("Refusing to promote acceptedConn (already delivered to Accept)")
		return nil, false
	}

	// Attempt CAS: replace the raw conn with the session
	if !sr.sessions.CompareAndSwap(peerHash, original, newSession) {
		// CAS failed: another goroutine won the promotion race
		return nil, false
	}

	// CAS succeeded! We own the session now. Run the setup callbacks.
	if !sr.runPreflightOrRollback(peerHash, original, newSession, opts.PreflightCheck) {
		return nil, false
	}

	// Install cleanup callback BEFORE starting workers.
	// Removal is identity-scoped: if the peer reconnected and this session is
	// no longer the registry's entry, closing it must not evict the newer
	// session that now owns the hash and its slot reservation.
	if opts.SetCallback != nil {
		opts.SetCallback(func() {
			sr.RemoveIfSession(peerHash, newSession)
		})
	}

	// Start workers NOW that we've won the promotion race
	if opts.StartWorkers != nil {
		opts.StartWorkers()
	}

	return newSession, true
}

func (sr *SessionRegistry) runPreflightOrRollback(peerHash data.Hash, original, newSession interface{}, preflight func() error) bool {
	if preflight == nil {
		return true
	}

	if err := preflight(); err != nil {
		sr.logger.WithField("peer_hash", logutil.HashPrefixPlain(peerHash)).
			WithError(err).Error("Preflight check failed after CAS; rolling back promotion")

		if !sr.sessions.CompareAndSwap(peerHash, newSession, original) {
			current, exists := sr.sessions.Load(peerHash)
			sr.logger.WithField("peer_hash", logutil.HashPrefixPlain(peerHash)).WithFields(logger.Fields{
				"entry_exists": exists,
				"entry_type":   fmt.Sprintf("%T", current),
			}).Error("Failed to roll back session promotion after preflight failure")
		}

		return false
	}

	return true
}

// Remove removes a session from the registry and decrements the session count safely.
// Called when a session closes via its cleanup callback.
func (sr *SessionRegistry) Remove(peerHash data.Hash) {
	if _, loaded := sr.sessions.LoadAndDelete(peerHash); loaded {
		sr.DecrementCountSafe()
	}
}

// RemoveIfSession deletes the registry entry only when it still holds the given
// session, and reports whether it did.
//
// A closing session must not remove its peer's *replacement*: when an error
// tears a session down, the transport can already have re-dialled and stored a
// new session under the same hash. An unconditional Remove would drop the live
// session from the registry while its socket stays open, leaking both the
// entry and its slot reservation. Callers that lose the race (the entry is
// already something else) must not decrement either, because the surviving
// entry still owns its reservation.
func (sr *SessionRegistry) RemoveIfSession(peerHash data.Hash, session interface{}) bool {
	if session == nil {
		return false
	}
	if sr.sessions.CompareAndDelete(peerHash, session) {
		sr.DecrementCountSafe()
		return true
	}
	return false
}

func atomicCompareAndSwapRetry(ptr *int32, predicate func(int32) bool, delta int32) (int32, bool) {
	for {
		current := atomic.LoadInt32(ptr)
		if !predicate(current) {
			return current, false
		}
		if atomic.CompareAndSwapInt32(ptr, current, current+delta) {
			return current + delta, true
		}
	}
}

// DecrementCountSafe performs a safe atomic decrement with runtime assertions.
// Catches double-decrements and other accounting errors at runtime.
// If the counter would go negative, logs error and force-resets to 0 (safety net).
func (sr *SessionRegistry) DecrementCountSafe() {
	current, ok := atomicCompareAndSwapRetry(&sr.sessionCount, func(value int32) bool {
		return value > 0
	}, -1)
	if !ok {
		sr.logger.WithField("current_count", current).
			Error("CRITICAL: sessionCount would go negative on decrement (accounting bug detected)")
		// Force-reset as safety net to prevent persistent negative state
		atomic.StoreInt32(&sr.sessionCount, 0)
	}
}

// Count returns the current session count. It is an O(1) read of the
// maintained counter, used to enforce the session limit. See also [SessionRegistry].
func (sr *SessionRegistry) Count() int32 {
	return atomic.LoadInt32(&sr.sessionCount)
}

// IncrementCount safely increments the session count.
// Called when a new session is promoted to the map.
func (sr *SessionRegistry) IncrementCount() {
	atomic.AddInt32(&sr.sessionCount, 1)
}

// CheckLimitAndIncrement atomically checks if count < maxLimit and increments if true.
// Returns true if count was below limit and has been incremented (slot reserved).
// Returns false if already at/over limit (no increment, no slot reserved).
// Used to reserve a slot before expensive operations (handshakes, dials) to prevent
// oversubscription when multiple goroutines call this concurrently.
// On success, the caller MUST ensure either:
// - The session/connection is stored in the map (via TrackInboundConnection or LoadOrStore), OR
// - unreserveSessionSlot() is called if the operation fails (e.g., handshake timeout)
func (sr *SessionRegistry) CheckLimitAndIncrement(maxLimit int) bool {
	for {
		current := atomic.LoadInt32(&sr.sessionCount)
		if int(current) >= maxLimit {
			return false // At/over limit, no slot reserved
		}
		// Try to increment atomically
		if atomic.CompareAndSwapInt32(&sr.sessionCount, current, current+1) {
			return true // Incremented successfully, slot reserved
		}
		// CAS failed (another goroutine changed the count), retry
	}
}

// SetShutdown marks the registry as shutting down.
// Used for visibility during Close().
func (sr *SessionRegistry) SetShutdown() {
	atomic.StoreInt32(&sr.isShuttingDown, 1)
}

// IsShuttingDown returns true if the registry is shutting down. Callers use it
// to stop accepting new inbound connections during transport shutdown.
func (sr *SessionRegistry) IsShuttingDown() bool {
	return atomic.LoadInt32(&sr.isShuttingDown) != 0
}

// GetSessions returns a snapshot of all active sessions in the registry.
// Used for iteration/cleanup on shutdown.
func (sr *SessionRegistry) GetSessions() []interface{} {
	var sessions []interface{}
	sr.sessions.Range(func(_, value interface{}) bool {
		// Skip AcceptedConn markers (those are owned by Accept consumers)
		if !IsAcceptedConn(value) {
			sessions = append(sessions, value)
		}
		return true
	})
	return sessions
}

// Load retrieves a session from the registry by hash.
// Returns (value, exists).
func (sr *SessionRegistry) Load(peerHash data.Hash) (interface{}, bool) {
	return sr.sessions.Load(peerHash)
}

// LoadOrStore atomically loads or stores a value in the registry.
// Returns (value, loaded) where value is the stored or loaded value,
// and loaded is true if the value was already present.
// NOTE: This method does NOT increment the count. The caller must have already
// called CheckLimitAndIncrement to reserve a slot before storing.
func (sr *SessionRegistry) LoadOrStore(peerHash data.Hash, value interface{}) (interface{}, bool) {
	actual, loaded := sr.sessions.LoadOrStore(peerHash, value)
	return actual, loaded
}

// Delete removes an entry from the registry without adjusting the session
// count. Use Remove instead when the entry represents a counted session.
func (sr *SessionRegistry) Delete(peerHash data.Hash) {
	sr.sessions.Delete(peerHash)
}

// Range iterates over all entries in the registry, passing the raw sync.Map key/value pairs.
// The callback receives (key, value) as interface{} types for backwards compatibility with tests.
// Most code should prefer RangeWithHash which provides typed Hash parameters.
func (sr *SessionRegistry) Range(callback func(key, value interface{}) bool) {
	sr.sessions.Range(callback)
}

// RangeWithHash iterates over all entries in the registry with typed Hash parameters.
// The callback receives (hash, value) and should return true to continue iteration.
func (sr *SessionRegistry) RangeWithHash(callback func(hash data.Hash, value interface{}) bool) {
	sr.sessions.Range(func(k, v interface{}) bool {
		if hash, ok := k.(data.Hash); ok {
			return callback(hash, v)
		}
		return true
	})
}

// Store stores a value in the registry without atomically checking for existing entries.
// This is primarily for testing. Prefer LoadOrStore for production code.
func (sr *SessionRegistry) Store(peerHash data.Hash, value interface{}) {
	sr.sessions.Store(peerHash, value)
}

// StoreWithCount stores a value and increments the session count.
// This is a test-only helper that ensures session count stays in sync when directly storing test entries.
func (sr *SessionRegistry) StoreWithCount(peerHash data.Hash, value interface{}) {
	_, loaded := sr.sessions.LoadOrStore(peerHash, value)
	if !loaded {
		// Fresh entry: increment count
		atomic.AddInt32(&sr.sessionCount, 1)
	}
}

// CompareAndSwap atomically swaps the old value with the new value if the current value matches old.
// Returns true if the swap succeeded, false otherwise.
// This is primarily for testing. Prefer Promote for production code.
func (sr *SessionRegistry) CompareAndSwap(peerHash data.Hash, old, new interface{}) bool {
	return sr.sessions.CompareAndSwap(peerHash, old, new)
}
