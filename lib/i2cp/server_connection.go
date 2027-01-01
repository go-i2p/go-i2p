package i2cp

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
	"golang.org/x/time/rate"
)

const (
	hostLookupLimit = rate.Limit(10)
	hostLookupBurst = 60
)

// recoverAcceptIterationPanic recovers from any panic in an accept-loop
// iteration so the acceptor keeps running instead of silently dying.
func recoverAcceptIterationPanic() {
	if r := recover(); r != nil {
		log.WithFields(logger.Fields{
			"at":    "i2cp.Server.acceptLoop",
			"panic": r,
		}).Error("panic_in_accept_loop_iteration")
	}
}

// acceptAndLogConnection accepts a new connection and logs the connection attempt.
// Returns the accepted connection and a boolean indicating if the loop should terminate.
func (s *Server) acceptAndLogConnection() (net.Conn, bool) {
	conn, err := s.listener.Accept()
	if err != nil {
		return nil, s.handleAcceptError(err)
	}

	log.WithFields(logger.Fields{
		"at":         "i2cp.Server.acceptLoop",
		"remoteAddr": conn.RemoteAddr().String(),
		"localAddr":  conn.LocalAddr().String(),
	}).Debug("new_i2cp_connection")

	return conn, false
}

// acceptLoop accepts incoming connections
func (s *Server) acceptLoop() {
	defer s.wg.Done()

	for {
		if s.acceptLoopIteration() {
			return
		}
	}
}

// acceptLoopIteration processes a single accept-loop iteration.
// Returns true when the loop should terminate.
func (s *Server) acceptLoopIteration() bool {
	shouldStop := false

	func() {
		defer recoverAcceptIterationPanic()

		conn, stop := s.acceptAndLogConnection()
		if stop {
			shouldStop = true
			return
		}
		if conn == nil {
			return
		}

		if s.shouldRejectConnection(conn) {
			return
		}

		s.wg.Add(1)
		go s.handleConnection(conn)
	}()

	return shouldStop
}

// sessionTimeoutCleanup periodically checks for idle sessions and closes them
func (s *Server) sessionTimeoutCleanup() {
	defer s.wg.Done()

	// Check for idle sessions every minute
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	log.WithFields(logger.Fields{
		"at":             "i2cp.Server.sessionTimeoutCleanup",
		"sessionTimeout": s.config.SessionTimeout,
	}).Info("session_timeout_cleanup_started")

	for {
		select {
		case <-ticker.C:
			s.cleanupIdleSessions()
		case <-s.ctx.Done():
			return
		}
	}
}

// cleanupIdleSessions checks all sessions and closes those that have been idle beyond SessionTimeout.
// Uses DestroySession for coordinated cleanup to prevent races with cleanupSessionConnection.
func (s *Server) cleanupIdleSessions() {
	sessions := s.manager.GetAllSessions()
	now := time.Now()

	for _, session := range sessions {
		s.cleanupSessionIfIdle(session, now)
	}
}

// cleanupSessionIfIdle checks if a session is idle and cleans it up if necessary.
func (s *Server) cleanupSessionIfIdle(session *Session, now time.Time) {
	if !session.IsActive() {
		return
	}

	idleTime := now.Sub(session.LastActivity())
	if idleTime <= s.config.SessionTimeout {
		return
	}

	sessionID := session.ID()
	log.WithFields(logger.Fields{
		"at":        "i2cp.Server.cleanupIdleSessions",
		"sessionID": sessionID,
		"idleTime":  idleTime,
		"timeout":   s.config.SessionTimeout,
	}).Info("closing_idle_session")

	s.mu.RLock()
	conn := s.sessionConns[sessionID]
	s.mu.RUnlock()

	if !s.claimSessionCleanup(sessionID) {
		return
	}

	if err := s.manager.DestroySession(sessionID); err != nil {
		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.cleanupIdleSessions",
			"sessionID": sessionID,
		}).Debug("session already destroyed by connection cleanup")
	}

	s.sendDisconnectMessage(conn, "session idle timeout")
	conn.Close()
}

// claimSessionCleanup attempts to claim ownership of session cleanup.
// Returns true if cleanup ownership was claimed, false if already handled.
func (s *Server) claimSessionCleanup(sessionID uint16) bool {
	s.mu.Lock()
	_, owned := s.sessionConns[sessionID]
	delete(s.sessionConns, sessionID)
	delete(s.connWriteMu, sessionID)
	s.mu.Unlock()
	return owned
}

// forgetSessionConnection releases the connection's ownership of a session
// without claiming cleanup. DestroySession uses it so that async MessageStatus
// writes (which look the connection up by session ID) stop targeting a session
// that no longer exists.
func (s *Server) forgetSessionConnection(sessionID uint16) {
	s.mu.Lock()
	delete(s.sessionConns, sessionID)
	delete(s.connWriteMu, sessionID)
	s.mu.Unlock()
}

// handleAcceptError processes errors from listener.Accept().
// Returns true if the accept loop should terminate, false to continue.
func (s *Server) handleAcceptError(err error) bool {
	select {
	case <-s.ctx.Done():
		// Server is shutting down
		return true
	default:
		log.WithError(err).Error("failed_to_accept_connection")
		return false
	}
}

// shouldRejectConnection checks if a connection should be rejected due to
// connection or session limits. Tracks active TCP connections separately from
// sessions to prevent resource exhaustion from unauthenticated connections.
// Returns true if rejected (handled by caller), false if accepted.
func (s *Server) shouldRejectConnection(conn net.Conn) bool {
	connCount := s.activeConnCount.Load()
	sessionCount := s.manager.SessionCount()
	maxSessions := s.config.MaxSessions

	// Reject if either active connections OR sessions exceed the limit.
	// Use 2x MaxSessions as the connection limit to allow some headroom
	// for connections that haven't created sessions yet.
	maxConns := maxSessions * connectionLimitMultiplier
	if int(connCount) >= maxConns {
		log.WithFields(logger.Fields{
			"at":           "i2cp.Server.shouldRejectConnection",
			"activeConns":  connCount,
			"maxConns":     maxConns,
			"sessionCount": sessionCount,
			"remoteAddr":   conn.RemoteAddr().String(),
		}).Warn("max_connections_reached_rejecting")
		// Send Disconnect message before closing
		s.sendDisconnectMessage(conn, "connection_limit_reached")
		conn.Close()
		return true
	}
	if sessionCount >= maxSessions {
		log.WithFields(logger.Fields{
			"at":           "i2cp.Server.shouldRejectConnection",
			"sessionCount": sessionCount,
			"maxSessions":  maxSessions,
			"remoteAddr":   conn.RemoteAddr().String(),
		}).Warn("max_sessions_reached_rejecting_connection")
		// Send Disconnect message before closing (protocol compliance)
		s.sendDisconnectMessage(conn, "session_limit_reached")
		conn.Close()
		return true
	}
	s.activeConnCount.Add(1)
	return false
}

// buildDisconnectMessage constructs an I2CP Disconnect (type 30) message whose
// payload is the spec's single Reason [String] (i2cp.rst:832-834), encoded with
// the 1-byte length prefix from common-structures.rst via common/data.
func (s *Server) buildDisconnectMessage(reason string) (*Message, error) {
	payload, err := (&DisconnectPayload{Reason: reason}).MarshalBinary()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to marshal disconnect payload")
	}

	return &Message{
		Type:      MessageTypeDisconnect,
		SessionID: SessionIDReservedControl,
		Payload:   payload,
	}, nil
}

// sendDisconnectMessage sends an I2CP Disconnect message to the client
// before closing the connection. This provides proper protocol-level error signaling.
func (s *Server) sendDisconnectMessage(conn net.Conn, reason string) {
	defer func() {
		if r := recover(); r != nil {
			log.WithFields(logger.Fields{
				"at":     "i2cp.Server.sendDisconnectMessage",
				"panic":  r,
				"reason": reason,
			}).Debug("panic_while_sending_disconnect")
		}
	}()

	disconnectMsg, err := s.buildDisconnectMessage(reason)
	if err != nil {
		log.WithFields(logger.Fields{
			"at":     "i2cp.Server.sendDisconnectMessage",
			"reason": reason,
			"error":  err,
		}).Debug("failed_to_marshal_disconnect_payload")
		return
	}

	// Send with short timeout (don't block indefinitely)
	if err := conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		return // Can't set deadline, give up
	}
	defer func() { _ = conn.SetWriteDeadline(time.Time{}) }() // Clear deadline

	if err := WriteMessage(conn, disconnectMsg); err != nil {
		log.WithFields(logger.Fields{
			"at":     "i2cp.Server.sendDisconnectMessage",
			"reason": reason,
			"error":  err,
		}).Debug("failed_to_send_disconnect_message")
	}
}

// handleConnection processes a single client connection
func (s *Server) handleConnection(conn net.Conn) {
	defer s.wg.Done()
	defer s.recoverFromConnectionPanic(conn)
	defer conn.Close()
	defer s.cleanupConnectionState(conn)

	s.logClientConnected(conn)

	// Read and validate protocol version byte (0x2a) per I2CP specification.
	// This must be the first byte sent by the client before any I2CP messages.
	if !s.readProtocolByte(conn) {
		return
	}

	var session *Session
	defer s.cleanupSessionConnection(&session)

	s.runConnectionLoop(conn, &session)
}

func (s *Server) recoverFromConnectionPanic(conn net.Conn) {
	if r := recover(); r != nil {
		log.WithFields(logger.Fields{
			"at":         "i2cp.Server.handleConnection",
			"remoteAddr": conn.RemoteAddr().String(),
			"localAddr":  conn.LocalAddr().String(),
			"panic":      r,
		}).Error("panic_in_connection_handler")
	}
}

// recoverFromMonitoringPanic recovers from a panic in the per-session tunnel
// monitoring goroutine so one bad session cannot crash the router process.
func (s *Server) recoverFromMonitoringPanic(session *Session) {
	if r := recover(); r != nil {
		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.monitorTunnelsAndRequestLeaseSet",
			"sessionID": session.ID(),
			"panic":     r,
		}).Error("panic_in_tunnel_monitoring_goroutine")
	}
}

// logClientConnected logs when a client connects to the server.
func (s *Server) logClientConnected(conn net.Conn) {
	// i2psnark compatibility: Track client connection details for debugging
	log.WithFields(logger.Fields{
		"at":             "i2cp.Server.handleConnection",
		"remoteAddr":     conn.RemoteAddr().String(),
		"localAddr":      conn.LocalAddr().String(),
		"network":        conn.RemoteAddr().Network(),
		"activeSessions": s.manager.SessionCount(),
	}).Info("client_connected")
}

// cleanupSessionConnection removes the session connection mapping on disconnect
// and properly destroys the session to release all associated resources.
// Uses delete-from-map as a coordination mechanism with cleanupIdleSessions:
// only the path that successfully removes the session from the map proceeds
// with DestroySession, preventing double-cleanup races.
// Now delegates to claimSessionCleanup for consistent lock-delete-check pattern.
func (s *Server) cleanupSessionConnection(sessionPtr **Session) {
	if *sessionPtr != nil {
		session := *sessionPtr
		sessionID := session.ID()

		// Attempt to claim ownership of cleanup using shared helper.
		// If the key is already gone, cleanupIdleSessions already handled it.
		if !s.claimSessionCleanup(sessionID) {
			log.WithFields(logger.Fields{
				"at":        "i2cp.Server.cleanupSessionConnection",
				"sessionID": sessionID,
			}).Debug("session already cleaned up by idle cleanup, skipping")
			return
		}

		// We own the cleanup — destroy the session.
		if err := s.manager.DestroySession(sessionID); err != nil {
			log.WithFields(logger.Fields{
				"at":        "i2cp.Server.cleanupSessionConnection",
				"sessionID": sessionID,
			}).Debug("session already destroyed")
		}

		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.cleanupSessionConnection",
			"sessionID": sessionID,
		}).Info("client_disconnected")
	}
}

// cleanupConnectionState removes connection state tracking on disconnect
// and decrements the active connection counter.
func (s *Server) cleanupConnectionState(conn net.Conn) {
	s.connMutex.Lock()
	delete(s.connStates, conn)
	s.connMutex.Unlock()
	s.activeConnCount.Add(-1)
}

// readProtocolByte reads and validates the I2CP protocol version byte (0x2a).
// Per I2CP specification, this must be the first byte sent by the client.
// Returns true if the protocol byte is valid, false otherwise.
func (s *Server) readProtocolByte(conn net.Conn) bool {
	// H-NEW-1 FIX: apply the configured read timeout before the first read so
	// that clients which connect but never send data cannot hold goroutines
	// (and session slots) indefinitely. The deadline is cleared immediately
	// after the read so it does not interfere with the per-message deadlines
	// applied later in readClientMessage.
	if s.config.ReadTimeout > 0 {
		if err := conn.SetReadDeadline(time.Now().Add(s.config.ReadTimeout)); err != nil {
			log.WithFields(logger.Fields{
				"at":    "i2cp.Server.readProtocolByte",
				"error": err.Error(),
			}).Warn("failed_to_set_protocol_byte_read_deadline")
		}
		defer func() { _ = conn.SetReadDeadline(time.Time{}) }() // clear so runConnectionLoop starts fresh
	}

	protocolByte := make([]byte, 1)
	if _, err := io.ReadFull(conn, protocolByte); err != nil {
		log.WithFields(logger.Fields{
			"at":         "i2cp.Server.readProtocolByte",
			"remoteAddr": conn.RemoteAddr().String(),
			"error":      err.Error(),
		}).Error("failed_to_read_protocol_byte")
		return false
	}

	const expectedProtocolByte = 0x2a
	if protocolByte[0] != expectedProtocolByte {
		log.WithFields(logger.Fields{
			"at":         "i2cp.Server.readProtocolByte",
			"remoteAddr": conn.RemoteAddr().String(),
			"expected":   fmt.Sprintf("0x%02x", expectedProtocolByte),
			"received":   fmt.Sprintf("0x%02x", protocolByte[0]),
		}).Error("invalid_protocol_byte")
		return false
	}

	log.WithFields(logger.Fields{
		"at":           "i2cp.Server.readProtocolByte",
		"remoteAddr":   conn.RemoteAddr().String(),
		"protocolByte": fmt.Sprintf("0x%02x", protocolByte[0]),
	}).Info("protocol_handshake_successful")

	return true
}

// runConnectionLoop processes messages from the client connection.
func (s *Server) runConnectionLoop(conn net.Conn, sessionPtr **Session) {
	for {
		if s.shouldStopConnectionLoop() {
			return
		}

		if !s.processOneMessage(conn, sessionPtr) {
			return
		}
	}
}

// shouldStopConnectionLoop checks if the connection loop should terminate.
func (s *Server) shouldStopConnectionLoop() bool {
	select {
	case <-s.ctx.Done():
		return true
	default:
		return false
	}
}

// processOneMessage handles a single message from the client connection.
// Returns false if the connection should be closed, true to continue.
//
// An idle read timeout (errIdleTimeout) is not terminal: the caller re-arms
// the deadline and continues reading rather than closing the connection.
func (s *Server) processOneMessage(conn net.Conn, sessionPtr **Session) bool {
	msg, err := s.readClientMessage(conn)
	if err != nil {
		if errors.Is(err, errIdleTimeout) {
			return true // idle gap exceeded; re-arm and continue reading
		}
		return false
	}

	s.logReceivedMessage(msg)

	if msg.Type == MessageTypeGetDate {
		s.attemptAuthFromGetDate(conn, msg)
	}

	if !s.checkMessageAuthentication(conn, msg) {
		return false
	}

	if rateLimitedResponse, allowed := s.allowHostLookup(conn, msg); !allowed {
		if err := s.sendResponse(conn, rateLimitedResponse, sessionPtr); err != nil {
			return false
		}
		return true
	}

	if msg.Type == MessageTypeHostLookup {
		lookups := s.getOrCreateConnectionState(conn).lookups
		select {
		case lookups <- struct{}{}:
		case <-s.ctx.Done():
			return false
		}
		session := *sessionPtr
		s.wg.Add(1)
		go func() {
			defer func() { <-lookups }()
			s.answerHostLookup(conn, msg, session)
		}()
		return true
	}

	return s.processAndRespond(conn, msg, sessionPtr)
}

// maxLookupsAtOnce is how many lookups of a client are answered at the same
// time. Network lookups alone can reach 160, as each takes up to 10 seconds. A
// client that doesn't read its replies has to wait once it has this many.
const maxLookupsAtOnce = 256

// answerHostLookup handles a HostLookup and sends the reply. It runs on its own
// goroutine, since a network lookup takes up to 10 seconds, and the messages and
// lookups of all other streams of the client would have to wait for it.
func (s *Server) answerHostLookup(conn net.Conn, msg *Message, session *Session) {
	defer s.wg.Done()

	if !s.processAndRespond(conn, msg, &session) {
		conn.Close()
	}
}

// checkMessageAuthentication verifies the client is authenticated for protected
// operations. GetDate, GetBandwidthLimits, and Disconnect remain available
// without authentication to preserve the I2CP handshake flow.
func (s *Server) checkMessageAuthentication(conn net.Conn, msg *Message) bool {
	if !s.requiresAuthentication(msg.Type) {
		return true
	}
	state := s.getOrCreateConnectionState(conn)
	if s.isConnectionAuthenticated(state) {
		return true
	}
	log.WithFields(logger.Fields{
		"at":         "i2cp.Server.processOneMessage",
		"msgType":    MessageTypeName(msg.Type),
		"remoteAddr": conn.RemoteAddr().String(),
	}).Warn("unauthenticated_client_rejected")
	return false
}

// processAndRespond processes the client message and sends the response.
// Returns false if the connection should be closed, true to continue.
//
// A handler that returns a response together with errCloseAfterResponse wants
// that final response written before the socket closes (DestroySession's
// DisconnectMessage, i2cp.rst:803). Every other terminal error is silent.
func (s *Server) processAndRespond(conn net.Conn, msg *Message, sessionPtr **Session) bool {
	previous := *sessionPtr
	response, err := s.processClientMessage(conn, msg, sessionPtr)
	if err != nil {
		if errors.Is(err, errCloseAfterResponse) && response != nil {
			s.sendFinalResponseBeforeClose(conn, response, sessionPtr)
			return false
		}
		return !shouldCloseConnection(err)
	}

	// A refused CreateSession leaves the connection's session as it was, and
	// that one is already running.
	if *sessionPtr != previous {
		s.handleNewSessionTracking(msg, sessionPtr, conn)
	}

	if err := s.sendResponse(conn, response, sessionPtr); err != nil {
		return false
	}

	return true
}

// readClientMessage reads an I2CP message from the connection with rate limiting.
//
// Deadline discipline:
//   - ServerConfig.ReadTimeout bounds the idle gap between messages (header
//     wait). It is applied once per iteration, before the header read, and
//     never races a concurrent writer because only the read goroutine owns
//     the read side of the connection.
//   - MessageReadTimeout bounds only the per-message byte read (payload), set
//     by ReadMessage after the header is read and refreshed on each body read.
//   - A timeout while waiting for a header is NOT an error: re-arm and
//     continue, do not close the connection, do not log at warn level per
//     occurrence. A timeout during body/flag/payload continuation IS fatal.
//   - s.ctx cancels a blocked header read so shutdown does not wait out a
//     deadline.
func (s *Server) readClientMessage(conn net.Conn) (*Message, error) {
	// Pace the client before reading; TCP holds back whatever it has queued
	if err := s.waitForConnectionRateLimit(conn); err != nil {
		return nil, err
	}

	// Apply the configured idle timeout (ServerConfig.ReadTimeout) before the
	// header read so idle clients don't hang forever. This is per-iteration:
	// only the read goroutine sets it, so it never races a concurrent writer.
	if s.config.ReadTimeout > 0 {
		if err := conn.SetReadDeadline(time.Now().Add(s.config.ReadTimeout)); err != nil {
			log.WithFields(logger.Fields{
				"at":    "i2cp.Server.readClientMessage",
				"error": err.Error(),
			}).Warn("failed_to_set_read_deadline")
		}
	}

	// ReadMessage bounds only the per-message payload read via
	// MessageReadTimeout; the idle gap is bounded by ReadTimeout above.
	msg, err := ReadMessage(s.ctx, conn, MessageReadTimeout*time.Second)
	if err != nil {
		state := s.getOrCreateConnectionState(conn)

		// A timeout while waiting for a header is not an error: re-arm and
		// continue. Distinguish via errors.Is/errIdleTimeout and
		// net.Error.Timeout() — never string comparison.
		if errors.Is(err, errIdleTimeout) || (err != nil && isTimeoutError(err)) {
			log.WithFields(logger.Fields{
				"at":           "i2cp.Server.readClientMessage",
				"remoteAddr":   conn.RemoteAddr().String(),
				"error":        err.Error(),
				"messageCount": state.messageCount,
				"bytesRead":    state.bytesRead,
			}).Debug("idle_read_timeout_rearming")
			return nil, errIdleTimeout
		}

		// A timeout during body/flag/payload continuation (slow-send) or any
		// other read error is fatal: close the connection.
		log.WithFields(logger.Fields{
			"at":           "i2cp.Server.readClientMessage",
			"remoteAddr":   conn.RemoteAddr().String(),
			"error":        err.Error(),
			"messageCount": state.messageCount,
			"bytesRead":    state.bytesRead,
		}).Warn("failed_to_read_message")
		return nil, err
	}

	// Update connection state after successful read
	s.updateConnectionState(conn, msg)

	return msg, nil
}

// isTimeoutError reports whether err is a deadline-exceeded or I/O timeout
// error, using errors.Is and net.Error.Timeout() — never string comparison.
func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return false
}

// waitForConnectionRateLimit blocks until the connection may send its next
// message. Clients legitimately send bursts, so a connection that reaches a
// limit is slowed down rather than closed. Returns an error if the server stops.
func (s *Server) waitForConnectionRateLimit(conn net.Conn) error {
	delay := s.connectionRateLimitDelay(conn)
	if delay <= 0 {
		return nil
	}

	log.WithFields(logger.Fields{
		"at":         "i2cp.Server.waitForConnectionRateLimit",
		"remoteAddr": conn.RemoteAddr().String(),
		"delay":      delay,
	}).Debug("connection_rate_limited")

	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

// connectionRateLimitDelay returns how long the connection must wait before its
// next message, or 0 if it is within the per-second limits.
func (s *Server) connectionRateLimitDelay(conn net.Conn) time.Duration {
	const (
		maxMessagesPerSecond = 100              // Maximum 100 messages/second per connection (conservative for security)
		maxBytesPerSecond    = 10 * 1024 * 1024 // Maximum 10 MB/second per connection
	)

	state := s.getOrCreateConnectionState(conn)

	s.connMutex.Lock()
	defer s.connMutex.Unlock()

	now := time.Now()
	s.resetCountersIfNeeded(state, now)
	if state.messageCount < maxMessagesPerSecond && state.bytesRead < maxBytesPerSecond {
		return 0
	}
	return state.lastResetTime.Add(time.Second).Sub(now)
}

// getOrCreateConnectionState retrieves or creates connection state.
func (s *Server) getOrCreateConnectionState(conn net.Conn) *connectionState {
	s.connMutex.Lock()
	defer s.connMutex.Unlock()

	state, exists := s.connStates[conn]
	if !exists {
		state = &connectionState{
			conn:              conn,
			messageCount:      0,
			bytesRead:         0,
			hostLookupLimiter: rate.NewLimiter(hostLookupLimit, hostLookupBurst),
			lookups:           make(chan struct{}, maxLookupsAtOnce),
		}
		s.connStates[conn] = state
	}
	if state.conn == nil {
		state.conn = conn
	}
	return state
}

// resetCountersIfNeeded resets rate limit counters after one calendar second.
// L-NEW-4 FIX: Previously the reset was gated on time since last message,
// which means a burst sent within one second was never reset as long as
// messages kept arriving, allowing an attacker to bypass the per-second
// message and byte-count limits by sustaining a steady stream. Now the
// counters are reset once per wall-clock second regardless of inter-message
// spacing.
func (s *Server) resetCountersIfNeeded(state *connectionState, now time.Time) {
	if now.Sub(state.lastResetTime) >= time.Second {
		state.messageCount = 0
		state.bytesRead = 0
		state.lastResetTime = now
	}
}

// updateConnectionState updates connection statistics after reading a message.
func (s *Server) updateConnectionState(conn net.Conn, msg *Message) {
	s.connMutex.Lock()
	defer s.connMutex.Unlock()

	if state, exists := s.connStates[conn]; exists {
		state.messageCount++
		state.bytesRead += uint64(7 + len(msg.Payload)) // Header + payload
	}
}

// logReceivedMessage logs details about a received message.
func (s *Server) logReceivedMessage(msg *Message) {
	log.WithFields(logger.Fields{
		"at":          "i2cp.Server.handleConnection",
		"type":        MessageTypeName(msg.Type),
		"typeID":      msg.Type,
		"sessionID":   msg.SessionID,
		"payloadSize": len(msg.Payload),
	}).Debug("received_message")
}

// processClientMessage handles a client message and returns a response.
func (s *Server) processClientMessage(conn net.Conn, msg *Message, sessionPtr **Session) (response *Message, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.WithFields(logger.Fields{
				"at":         "i2cp.Server.processClientMessage",
				"msgType":    MessageTypeName(msg.Type),
				"remoteAddr": conn.RemoteAddr().String(),
				"panic":      r,
			}).Error("panic_in_message_handler")
			response = nil
			err = oops.Errorf("panic handling %s: %v", MessageTypeName(msg.Type), r)
		}
	}()

	response, err = s.handleMessage(conn, msg, sessionPtr)
	if err != nil {
		log.WithError(err).Error("failed_to_handle_message")
		// Keep the response: a handler may return a final message together with
		// a terminal error (errCloseAfterResponse).
		return response, err
	}
	return response, nil
}

// sendFinalResponseBeforeClose writes a last response before the socket is
// closed. Best effort: the close is not conditional on the write succeeding.
func (s *Server) sendFinalResponseBeforeClose(conn net.Conn, response *Message, sessionPtr **Session) {
	if err := s.sendResponse(conn, response, sessionPtr); err != nil {
		log.WithFields(logger.Fields{
			"at":   "i2cp.Server.sendFinalResponseBeforeClose",
			"type": MessageTypeName(response.Type),
		}).Debug("failed_to_write_final_response_before_close")
	}
}

func (s *Server) allowHostLookup(conn net.Conn, msg *Message) (*Message, bool) {
	if msg.Type != MessageTypeHostLookup {
		return nil, true
	}

	if s.answersFromMemory(msg.Payload) {
		return nil, true
	}

	state := s.getOrCreateConnectionState(conn)
	if state.hostLookupLimiter.Allow() {
		return nil, true
	}

	log.WithFields(logger.Fields{
		"at":         "i2cp.Server.allowHostLookup",
		"remoteAddr": conn.RemoteAddr().String(),
		"burst":      hostLookupBurst,
		"rate":       float64(hostLookupLimit),
	}).Warn("host_lookup_rate_limited")

	// Generic failure (1). The spec defines no rate-limit code, and the old
	// value here (2) means "Lookup password required" -- a client would have
	// gone hunting for a credential that was never the problem.
	response, err := buildHostReplyMessage(msg.SessionID, &HostReplyPayload{
		RequestID:  extractHostLookupRequestID(msg.Payload),
		ResultCode: HostReplyFailure,
	})
	if err != nil {
		log.WithFields(logger.Fields{
			"at":    "i2cp.Server.allowHostLookup",
			"error": err.Error(),
		}).Warn("failed_to_build_host_lookup_rate_limit_reply")
		return nil, false
	}

	return response, false
}

// answersFromMemory reports whether a HostLookup sends nothing to other routers.
// The limit is there to protect those. Clients look up a name and its address
// again for each connection, so a page with many images needs a lot of lookups.
func (s *Server) answersFromMemory(payload []byte) bool {
	lookup, err := ParseHostLookupPayload(payload)
	if err != nil {
		return false
	}

	var hash common.Hash
	switch lookup.LookupType {
	case HostLookupTypeHash:
		copy(hash[:], lookup.Hash)
	case HostLookupTypeHostname:
		if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(lookup.Query)), ".b32.i2p") {
			return true
		}
		var ok bool
		if hash, ok = hashFromB32Address(lookup.Query); !ok {
			return false
		}
	default:
		return false
	}
	db, ok := s.netdb.(interface{ HasLeaseSetLocal(common.Hash) bool })
	return ok && db.HasLeaseSetLocal(hash)
}

func extractHostLookupRequestID(payload []byte) uint32 {
	lookupMsg, err := ParseHostLookupPayload(payload)
	if err != nil {
		return 0
	}
	return lookupMsg.RequestID
}

// handleNewSessionTracking tracks new session connections and starts message delivery.
func (s *Server) handleNewSessionTracking(msg *Message, sessionPtr **Session, conn net.Conn) {
	if *sessionPtr != nil && msg.Type == MessageTypeCreateSession {
		// Capture the session value to avoid data race with handleDestroySession
		// which can nil out *sessionPtr from another connection's goroutine.
		session := *sessionPtr

		s.mu.Lock()
		s.sessionConns[session.ID()] = conn
		s.connWriteMu[session.ID()] = &sync.Mutex{}
		s.mu.Unlock()

		s.wg.Add(1)
		go s.deliverMessagesToClient(session, conn)

		// Start tunnel monitoring to send RequestVariableLeaseSet when ready
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			// I2P-E-1: this monitoring loop runs for up to 2 minutes on its own
			// goroutine and touches session/tunnel state; a panic here would
			// otherwise crash the whole router process. Recover and log, matching
			// the seam on the sibling deliverMessagesToClient goroutine.
			defer s.recoverFromMonitoringPanic(session)
			s.monitorTunnelsAndRequestLeaseSet(session, conn)
		}()

		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.recoverFromMonitoringPanic(session)
			s.checkTunnels(session)
		}()
	}
}

// sendResponse writes a response message to the connection if present.
// Uses per-connection write mutex to prevent concurrent write corruption.
func (s *Server) sendResponse(conn net.Conn, response *Message, sessionPtr **Session) error {
	if response == nil {
		return nil
	}

	s.applyWriteDeadline(conn)

	log.WithFields(logger.Fields{
		"at":          "i2cp.Server.sendResponse",
		"type":        MessageTypeName(response.Type),
		"sessionID":   response.SessionID,
		"payloadSize": len(response.Payload),
	}).Debug("sending_response")

	writeMu, holdingRLock := s.acquireWriteMutex(sessionPtr)

	err := WriteMessage(conn, response)

	s.releaseWriteMutex(writeMu, holdingRLock)

	if err != nil {
		log.WithFields(logger.Fields{
			"at":    "i2cp.Server.sendResponse",
			"type":  MessageTypeName(response.Type),
			"error": err.Error(),
		}).Error("failed_to_write_response")
		return err
	}
	return nil
}

// minimumWriteTimeout is the bounded write deadline used only when WriteTimeout
// is unset (<= 0). It prevents a stalled client from blocking *indefinitely*
// while holding the per-connection write mutex. Despite the name, it is NOT a
// floor on a configured WriteTimeout: see applyWriteDeadline (GI-I2CP-008).
const minimumWriteTimeout = 5 * time.Minute

// applyWriteDeadline sets the connection write deadline.
//
// GI-I2CP-008: a configured WriteTimeout > 0 is honored as-is. The previous
// behavior clamped every value below minimumWriteTimeout up to 5 minutes, which
// silently ignored the operator's write_timeout knob (default 30s) and let a
// stalled zero-window client hold the per-connection write mutex for 5 minutes.
// Because acquireWriteMutex holds the server RLock across writeMu.Lock(), that
// stall also held RLock for up to 5 minutes, widening GI-I2CP-003's convoy
// window (Go's RWMutex queues new RLock() behind a pending Lock()).
//
// The bounded fallback (minimumWriteTimeout) still applies when WriteTimeout is
// <= 0 (disabled/unset), preserving the M-9 DoS guard against indefinite
// blocking while holding the write mutex.
func (s *Server) applyWriteDeadline(conn net.Conn) {
	timeout := s.config.WriteTimeout

	// Only fall back to the bounded default when the knob is disabled/unset.
	// A configured positive timeout is respected exactly as given.
	if timeout <= 0 {
		timeout = minimumWriteTimeout
	}

	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		log.WithFields(logger.Fields{
			"at":    "i2cp.Server.sendResponse",
			"error": err.Error(),
		}).Warn("failed_to_set_write_deadline")
	}
}

// acquireWriteMutex acquires the per-connection write mutex for the session
// if available. Returns the mutex and whether the server RLock is being held.
// Keep RLock held across mutex acquisition to prevent TOCTOU between
// map lookup and mutex lock during session destruction/recreation races.
// Caller MUST release the returned mutex AND call releaseWriteMutex to
// properly release both the write mutex and the server RLock.
func (s *Server) acquireWriteMutex(sessionPtr **Session) (*sync.Mutex, bool) {
	if *sessionPtr == nil {
		return nil, false
	}
	s.mu.RLock()
	writeMu := s.connWriteMu[(*sessionPtr).ID()]
	if writeMu == nil {
		s.mu.RUnlock()
		return nil, false
	}
	// Hold RLock while acquiring write mutex to prevent
	// TOCTOU where session is destroyed and ID reused between lookup and lock
	writeMu.Lock()
	s.mu.RUnlock()        // Release RLock only after acquiring write mutex
	return writeMu, false // Write mutex is locked, RLock is released
}

// releaseWriteMutex releases the write mutex and the server RLock if held.
func (s *Server) releaseWriteMutex(writeMu *sync.Mutex, holdingRLock bool) {
	if writeMu != nil {
		writeMu.Unlock()
	}
	if holdingRLock {
		s.mu.RUnlock()
	}
}
