// Tests for cleanup callback timing (SA-1). Validates that session
// cleanup callbacks run without racing the close path.

package ntcp2

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSetCleanupCallback_CalledSynchronouslyOnClose verifies that cleanup callbacks fire
// synchronously when Close() completes, not deferred.
// SA-1 FIX: Confirms callback timing is correct with HIGH-8.2 fix
// (SetCleanupCallback before StartWorkers).
func TestSetCleanupCallback_CalledSynchronouslyOnClose(t *testing.T) {
	transport := newNilListenerTestTransport(t, 100)

	// Create a session with cleanup callback
	peerHash := newTestPeerHash("callback-test")
	conn := newAcceptMockConn("10.0.0.1:5001")
	session := NewNTCP2SessionDeferred(conn, transport.ctx, transport.logger)

	var callbackFired atomic.Bool

	// Set callback BEFORE starting workers (HIGH-8.2 fix)
	session.SetCleanupCallback(func() {
		callbackFired.Store(true)
	})

	session.StartWorkers()

	// Store in transport map to simulate real usage
	transport.sessionRegistry.StoreWithCount(peerHash, session)

	// Close the session
	err := session.Close()
	require.NoError(t, err)

	// Verify callback fired synchronously (not deferred)
	assert.True(t, callbackFired.Load(), "cleanup callback should have fired during Close()")

	// Close transport
	err = transport.Close()
	require.NoError(t, err)
}

// TestSetCleanupCallback_FiresExactlyOnce verifies that cleanup callbacks
// are called exactly once, even under concurrent Close() attempts.
// SA-1 FIX: sync.Once protection prevents double-decrement.
func TestSetCleanupCallback_FiresExactlyOnce(t *testing.T) {
	transport := newNilListenerTestTransport(t, 100)

	peerHash := newTestPeerHash("once-test")
	conn := newAcceptMockConn("10.0.0.1:5001")
	session := NewNTCP2SessionDeferred(conn, transport.ctx, transport.logger)

	var callbackCount int32

	session.SetCleanupCallback(func() {
		atomic.AddInt32(&callbackCount, 1)
	})
	session.StartWorkers()

	transport.sessionRegistry.StoreWithCount(peerHash, session)

	// Attempt concurrent Close() calls
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = session.Close()
		}()
	}
	wg.Wait()

	// Verify callback fired exactly once
	finalCount := atomic.LoadInt32(&callbackCount)
	assert.Equal(t, int32(1), finalCount, "callback should fire exactly once despite concurrent Close() calls")

	// Close transport
	err := transport.Close()
	require.NoError(t, err)
}

// TestPromoteInboundConnection_CallbackFiresBeforeMapRemoval verifies that
// promoted sessions have cleanup callbacks installed BEFORE workers start.
// SA-1 FIX: Ensures HIGH-8.2 fix (callback before StartWorkers) prevents orphaned sessions.
func TestPromoteInboundConnection_CallbackFiresBeforeMapRemoval(t *testing.T) {
	transport := newNilListenerTestTransport(t, 100)

	// Create an accepted connection
	peerHash := newTestPeerHash("promote-test")
	conn := newAcceptMockConn("10.0.0.1:5001")

	// Simulate checkSessionLimit being called first (production inbound path)
	transport.sessionRegistry.CheckLimitAndIncrement(100)

	tracked, fresh := transport.trackInboundConnection(conn)
	require.True(t, fresh)

	// Store in map as accepted connection
	transport.sessionRegistry.LoadOrStore(peerHash, tracked)

	// Create and promote a session
	session := NewNTCP2SessionDeferred(tracked, transport.ctx, transport.logger)

	// Simulate promotion with callback installation BEFORE StartWorkers
	var callbackExecuted atomic.Bool
	session.SetCleanupCallback(func() {
		callbackExecuted.Store(true)
		// Actually remove from map and decrement count like removeSession does
		transport.sessionRegistry.Remove(peerHash)
	})
	session.StartWorkers()

	// Replace in map with promoted session
	transport.sessionRegistry.LoadOrStore(peerHash, session)

	// Close the session
	err := session.Close()
	require.NoError(t, err)

	// Verify callback executed and session was removed from map
	assert.True(t, callbackExecuted.Load(), "callback should execute on session close")

	_, exists := transport.sessionRegistry.Load(peerHash)
	assert.False(t, exists, "session should be removed from map after callback")

	// Verify sessionCount was decremented
	assert.Equal(t, int32(0), transport.GetSessionCount())

	// Close transport
	err = transport.Close()
	require.NoError(t, err)
}

// TestCloseAllActiveSessions_AllCallbacksFire verifies that during transport
// Close(), all session cleanup callbacks fire before the transport finishes closing.
// SA-1 FIX: Verifies that reconciliation doesn't find stale sessions (callbacks fired).
func TestCloseAllActiveSessions_AllCallbacksFire(t *testing.T) {
	transport := newNilListenerTestTransport(t, 100)

	const numSessions = 20
	var callbacksFired int32

	// Create multiple sessions with tracked callbacks
	for i := 0; i < numSessions; i++ {
		peerHash := newTestPeerHash("multi-callback-" + string(rune(i)))
		conn := newAcceptMockConn("10.0.0.1:5001")
		session := NewNTCP2SessionDeferred(conn, transport.ctx, transport.logger)

		session.SetCleanupCallback(func() {
			atomic.AddInt32(&callbacksFired, 1)
		})
		session.StartWorkers()

		transport.sessionRegistry.StoreWithCount(peerHash, session)
		// Skipped: sessionCount management moved to sessionRegistry
		// atomic.AddInt32(&transport.sessionCount, 1)
	}

	assert.Equal(t, numSessions, int(transport.GetSessionCount()))

	// Close all sessions
	transport.closeAllActiveSessions()

	// Verify all callbacks fired
	finalCallbackCount := atomic.LoadInt32(&callbacksFired)
	assert.Equal(t, int32(numSessions), finalCallbackCount,
		"all cleanup callbacks should fire during closeAllActiveSessions()")

	// Verify sessionCount is 0 after close
	assert.Equal(t, int32(0), transport.GetSessionCount(), "sessionCount should be 0 after closeAllActiveSessions()")

	// Verify no stale sessions remain
	staleSessions := 0
	transport.sessionRegistry.Range(func(key, value interface{}) bool {
		staleSessions++
		return true
	})
	assert.Equal(t, 0, staleSessions, "no sessions should remain in map")

	// Close transport
	err := transport.Close()
	require.NoError(t, err)
}
