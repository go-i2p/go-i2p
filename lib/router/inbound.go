package router

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"

	common "github.com/go-i2p/common/data"
	cryptotunnel "github.com/go-i2p/crypto/tunnel"
	"github.com/go-i2p/go-i2p/lib/i2cp"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// ErrTransitNextHopUnresolved signals that a transit tunnel's next hop could
// not be resolved (no session / RouterInfo available). forwardToNextHop returns
// it wrapped; handleTransitTunnelData uses errors.Is to detect the condition,
// mark the participant failed, and tear the tunnel down so the failure is
// logged once per tunnel rather than once per arriving record.
var ErrTransitNextHopUnresolved = errors.New("transit next hop unresolvable")

// InboundMessageHandler processes inbound tunnel messages and delivers them to I2CP sessions.
// This component bridges tunnel endpoints with I2CP client sessions, enabling end-to-end
// message delivery from the I2P network to local applications.
// It also handles forwarding of transit tunnel data (when this router is an intermediate hop).
//
// Design:
// - Maps tunnel IDs to I2CP sessions for message routing
// - Uses tunnel endpoints to decrypt incoming TunnelData messages
// - Delivers decrypted I2NP messages to appropriate I2CP session queues
// - Forwards transit tunnel messages through the participant manager
// - Thread-safe for concurrent message processing
// See [I2P Spec: I2NP Tunnel Messages](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/i2np.rst) for the TunnelData format.
// See also [GarlicMessageRouter], [Router].
type InboundMessageHandler struct {
	mu sync.RWMutex

	// Map tunnel ID to the session that owns it and its endpoint
	tunnelSessions map[tunnel.TunnelID]*inboundTunnelEntry

	// I2CP session manager for looking up sessions
	sessionManager *i2cp.SessionManager

	// Participant manager for transit tunnel relaying
	participantManager *tunnel.ParticipantManager

	// Session provider for forwarding transit tunnel messages
	sessionProvider i2np.SessionProvider

	// processor is the I2NP message processor used for control-plane (exploratory)
	// tunnel message delivery. Set via SetProcessor after construction.
	processor *i2np.MessageProcessor

	// routerGarlic is the router's own ECIES-X25519 garlic session manager, used
	// to decrypt TunnelData frames addressed to tunnelID 0 (build replies the
	// reference implementation wraps in one-time-keyed garlic and addresses to
	// the creator's router rather than a tunnel). Set via
	// SetRouterGarlicSessionManager after construction.
	routerGarlic *i2np.GarlicSessionManager

	// tunnelZeroTagMisses rate-limits the per-tag-miss drop log so a flood of
	// undecryptable tunnel-0 frames (e.g. a dialect regression) does not emit a
	// line per frame while still keeping the drop signal observable.
	tunnelZeroTagMisses uint64
}

// SetProcessor wires the I2NP message processor into this handler so that
// decrypted messages from exploratory/reply inbound tunnels (registered via
// RegisterExploratoryTunnel) can be re-dispatched as I2NP messages rather
// than routed to an I2CP session.
func (h *InboundMessageHandler) SetProcessor(p *i2np.MessageProcessor) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.processor = p
}

// SetRouterGarlicSessionManager wires the router's own garlic session manager so
// that TunnelData frames addressed to tunnelID 0 - the dialect the reference
// implementation uses to answer an inbound short-tunnel build - can be decrypted
// by their one-time garlic tag and dispatched to the processor.
func (h *InboundMessageHandler) SetRouterGarlicSessionManager(g *i2np.GarlicSessionManager) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.routerGarlic = g
}

// inboundTunnelEntry tracks the session and endpoint for an inbound tunnel
type inboundTunnelEntry struct {
	sessionID uint16
	endpoint  *tunnel.Endpoint
}

// NewInboundMessageHandler creates a new inbound message handler.
// It is constructed with the I2CP session manager used to look up the local
// session that owns each inbound tunnel.
// See also [InboundMessageHandler].
func NewInboundMessageHandler(sessionManager *i2cp.SessionManager) *InboundMessageHandler {
	log.WithFields(logger.Fields{
		"at":     "NewInboundMessageHandler",
		"reason": "initialization",
	}).Debug("creating inbound message handler")
	return &InboundMessageHandler{
		tunnelSessions: make(map[tunnel.TunnelID]*inboundTunnelEntry),
		sessionManager: sessionManager,
	}
}

// SetParticipantManager wires the participant manager for transit tunnel forwarding.
// It is called during router startup so that transit TunnelData messages can be
// relayed to the next hop when this router is an intermediate tunnel participant.
// See also [InboundMessageHandler].
func (h *InboundMessageHandler) SetParticipantManager(pm *tunnel.ParticipantManager) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.participantManager = pm
}

// SetSessionProvider wires the session provider for forwarding transit tunnel messages.
// It is called during router startup so that transit deliveries can be sent to
// the next hop over an active transport session.
// See also [InboundMessageHandler].
func (h *InboundMessageHandler) SetSessionProvider(sp i2np.SessionProvider) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sessionProvider = sp
}

// RegisterTunnel registers an inbound tunnel for a specific I2CP session.
// This must be called when a new inbound tunnel is created so that
// incoming messages can be routed to the correct session.
//
// Parameters:
// - tunnelID: the ID of the inbound tunnel
// - sessionID: the I2CP session ID that owns this tunnel
// - endpoint: the tunnel endpoint for decrypting messages
//
// Returns an error if the tunnel is already registered.
func (h *InboundMessageHandler) RegisterTunnel(tunnelID tunnel.TunnelID, sessionID uint16, endpoint *tunnel.Endpoint) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	if _, exists := h.tunnelSessions[tunnelID]; exists {
		// A duplicate registration is an expected, explicitly-handled condition,
		// not a failure. The exploratory build path deliberately registers a
		// tunnel twice (early in prepareAndSendBuild so the build reply can be
		// routed, then again in finalizePendingBuild as a fallback), and the
		// caller checks for this error and treats it as fine. Logging at Error
		// here produced hundreds of false-alarm "Failed to register tunnel"
		// lines per run. The error is still returned so callers can classify it;
		// severity is left to them.
		log.WithFields(logger.Fields{
			"at":         "RegisterTunnel",
			"tunnel_id":  tunnelID,
			"session_id": sessionID,
			"reason":     "tunnel already registered",
		}).Debug("tunnel already registered (expected on fallback re-registration)")
		return oops.Errorf("tunnel %d already registered", tunnelID)
	}

	h.tunnelSessions[tunnelID] = &inboundTunnelEntry{
		sessionID: sessionID,
		endpoint:  endpoint,
	}

	log.WithFields(logger.Fields{
		"tunnel_id":  tunnelID,
		"session_id": sessionID,
	}).Debug("Registered inbound tunnel for session")

	return nil
}

// CreateEndpointForSession creates a tunnel endpoint with the message handler
// already wired to deliver decrypted messages to the specified I2CP session.
// The returned endpoint is also registered with this handler.
//
// This is the preferred way to create inbound tunnel endpoints, as it ensures
// the decrypted message delivery pipeline (tunnel → I2CP) is complete.
//
// Parameters:
// - tunnelID: the ID of the inbound tunnel
// - sessionID: the I2CP session ID that owns this tunnel
// - decryption: the tunnel decryption object for layered decryption
//
// Returns the created endpoint or an error if creation or registration fails.
func (h *InboundMessageHandler) CreateEndpointForSession(tunnelID tunnel.TunnelID, sessionID uint16, decryption cryptotunnel.TunnelEncryptor) (*tunnel.Endpoint, error) {
	if h.sessionManager == nil {
		return nil, oops.Errorf("cannot create endpoint for session %d: I2CP session manager not configured", sessionID)
	}

	// Build the per-session garlic decryptor from the destination's ECIES key so
	// inbound end-to-end-encrypted garlic can be decrypted before delivery.
	decryptor := h.buildSessionGarlicDecryptor(sessionID)

	// Create the message handler that decrypts and delivers messages to the I2CP session
	messageHandler := h.createMessageHandler(sessionID, decryptor)

	// Create the endpoint with the handler wired in
	endpoint, err := tunnel.NewEndpoint(tunnelID, decryption, messageHandler)
	if err != nil {
		log.WithFields(logger.Fields{
			"at":         "CreateEndpointForSession",
			"tunnel_id":  tunnelID,
			"session_id": sessionID,
			"reason":     "endpoint creation failed",
		}).WithError(err).Error("Failed to create endpoint")
		return nil, oops.Wrapf(err, "failed to create endpoint")
	}
	endpoint.SetForwarder(h)

	// Register the tunnel
	if err := h.RegisterTunnel(tunnelID, sessionID, endpoint); err != nil {
		endpoint.Stop()
		return nil, err
	}

	log.WithFields(logger.Fields{
		"at":         "CreateEndpointForSession",
		"tunnel_id":  tunnelID,
		"session_id": sessionID,
	}).Debug("Created and registered inbound endpoint with I2CP message handler")

	return endpoint, nil
}

// UnregisterTunnel removes an inbound tunnel from the handler.
// This should be called when a tunnel expires or is destroyed, so that
// subsequent TunnelData for that ID is not delivered to a stale session.
// See also [InboundMessageHandler].
func (h *InboundMessageHandler) UnregisterTunnel(tunnelID tunnel.TunnelID) {
	h.mu.Lock()
	defer h.mu.Unlock()

	delete(h.tunnelSessions, tunnelID)

	log.WithFields(logger.Fields{
		"at":        "(InboundMessageHandler) UnregisterTunnel",
		"reason":    "tunnel_removed",
		"tunnel_id": tunnelID,
	}).Debug("unregistered inbound tunnel")
}

// HandleTunnelData processes an incoming TunnelData message.
// This is the main entry point for inbound message delivery.
//
// Process:
// 1. Extract tunnel ID from the TunnelCarrier interface
// 2. Check if this is a transit tunnel (participant) or inbound endpoint
// 3a. For transit: decrypt one layer and forward to next hop
// 3b. For inbound: decrypt and deliver to I2CP session
//
// Parameters:
// - msg: the I2NP TunnelData message to process
//
// Returns an error if processing fails at any step.
//
// The wire format for TunnelData is 1028 bytes:
//
//	[Tunnel ID (4 bytes)] + [Encrypted Data (1024 bytes)]
//
// HandleTunnelData processes an inbound TunnelData I2NP message by validating,
// looking up the owning session, decrypting, and delivering to the I2CP client.
func (h *InboundMessageHandler) HandleTunnelData(msg i2np.Message) error {
	data, tunnelID, err := extractTunnelPayload(msg)
	if err != nil {
		return err
	}

	log.WithFields(logger.Fields{
		"at":        "HandleTunnelData",
		"tunnel_id": tunnelID,
		"data_size": len(data),
	}).Debug("Processing tunnel data message")

	// Check if this is a transit (participant) tunnel
	if participant := h.getParticipant(tunnelID); participant != nil {
		// Extract the source peer (when the dispatcher threaded it) so the
		// transit relay can enforce previous-hop pinning.
		var source common.Hash
		if sp, ok := msg.(i2np.SourceHashProvider); ok {
			source = sp.SourceHash()
		}
		return h.handleTransitTunnelData(tunnelID, data, participant, source)
	}

	// Otherwise, handle as inbound endpoint tunnel.
	// Unregistered tunnels are treated as an error so misrouted or stale messages
	// are not silently dropped.
	entry, ok := h.lookupTunnelEntry(tunnelID)
	if !ok {
		// TunnelID 0 is not a registered tunnel: it is the address the reference
		// implementation uses to answer an inbound short-tunnel build. The reply
		// arrives here as a TunnelData frame whose payload is ECIES-X25519 garlic
		// keyed by a one-time tag the creator registered (see
		// TunnelManager.registerGarlicReplyKeys). Decrypt it and dispatch the
		// unwrapped build reply through the processor.
		if tunnelID == 0 {
			if handled, zeroErr := h.handleTunnelZeroGarlic(data); handled {
				return zeroErr
			}
		}
		return oops.Errorf("tunnel %d is not registered for inbound delivery", tunnelID)
	}

	return h.decryptAndDeliver(tunnelID, data, entry)
}

// handleTunnelZeroGarlic decrypts a TunnelData payload addressed to tunnelID 0 as
// tagged ECIES-X25519 garlic and dispatches the unwrapped build reply through the
// I2NP processor. This is the receive-side completion of an inbound short-tunnel
// build: the reference implementation answers such a build with a garlic frame
// keyed by a one-time tag the creator registered (see
// TunnelManager.registerGarlicReplyKeys); its LOCAL-delivery clove carries the
// ShortTunnelBuild (type 25) reply set, which the processor routes to
// tryCompleteInboundBuild.
//
// The payload is the garlic ciphertext block [4-byte length][8-byte tag][AEAD],
// padded out to the 1024-byte tunnel block size. We slice to the declared length
// so the AEAD sees exactly the bytes the peer encrypted, then hand it to the
// processor's garlic path (WrapInGarlicMessage -> processGarlicMessage), which
// performs the one-time-tag decryption and LOCAL-clove dispatch.
//
// It returns handled=true when the payload was consumed as a garlic frame (err
// reports the outcome) and handled=false when the caller should fall back to the
// unregistered-tunnel error - either because no router garlic manager is wired or
// because the payload did not decrypt as garlic addressed to us (a tag miss).
//
// Tag misses are expected at volume (transit traffic and stale replies also
// arrive at tunnelID 0), so the drop is logged at a rate-limited cadence rather
// than once per frame, while still keeping the signal observable.
func (h *InboundMessageHandler) handleTunnelZeroGarlic(data []byte) (handled bool, err error) {
	h.mu.RLock()
	garlicMgr := h.routerGarlic
	proc := h.processor
	h.mu.RUnlock()

	if garlicMgr == nil || proc == nil {
		return false, nil
	}

	ciphertext, ok := sliceGarlicPayload(data)
	if !ok {
		h.logTunnelZeroDrop(oops.Errorf("tunnel-0 payload too short for garlic length prefix"))
		return false, nil
	}

	garlicMsg, err := i2np.WrapInGarlicMessage(ciphertext)
	if err != nil {
		h.logTunnelZeroDrop(err)
		return false, nil
	}
	// The reply arrived over the network addressed to our router (tunnelID 0), so
	// mark it tunnel-received for the DatabaseStore reply-token security rule,
	// consistent with createControlPlaneHandler.
	garlicMsg.SetReceivedViaTunnel(true)

	if err := proc.ProcessMessage(garlicMsg); err != nil {
		// A garlic message that fails to decrypt (tag miss / transit traffic) is
		// swallowed by the processor and returns nil; a non-nil error here is a
		// post-decrypt dispatch failure worth surfacing.
		log.WithFields(logger.Fields{
			"at":       "handleTunnelZeroGarlic",
			"msg_size": len(ciphertext),
			"error":    err,
		}).Debug("tunnel-0 garlic dispatch returned error")
	}
	return true, nil
}

// sliceGarlicPayload extracts the exact garlic ciphertext from a padded
// tunnel-0 payload. The peer frames it as [4-byte big-endian length][ciphertext]
// and pads the surrounding tunnel block with zeros; we return data[4:4+len] so
// the AEAD decrypt operates on precisely the encrypted bytes. If the length
// prefix is absent or inconsistent, the payload is returned unchanged.
func sliceGarlicPayload(data []byte) ([]byte, bool) {
	const lengthFieldSize = 4
	if len(data) < lengthFieldSize {
		return nil, false
	}
	declaredLen := int(binary.BigEndian.Uint32(data[:lengthFieldSize]))
	if declaredLen <= 0 || lengthFieldSize+declaredLen > len(data) {
		// No usable length prefix; fall back to the whole payload.
		return data, true
	}
	return data[lengthFieldSize : lengthFieldSize+declaredLen], true
}

// logTunnelZeroDrop emits a rate-limited debug log for a tunnel-0 frame that did
// not decrypt as garlic addressed to us, so a dialect regression stays visible
// without emitting a line per frame.
func (h *InboundMessageHandler) logTunnelZeroDrop(err error) {
	n := atomic.AddUint64(&h.tunnelZeroTagMisses, 1)
	if n == 1 || n%100 == 0 {
		log.WithFields(logger.Fields{
			"at":         "handleTunnelZeroGarlic",
			"tag_misses": n,
			"error":      err,
		}).Debug("tunnel-0 frame not decryptable as garlic addressed to us (dropped)")
	}
}

// extractTunnelPayload validates the message type and data size, returning
// the 1024-byte tunnel payload and the tunnel ID.
func extractTunnelPayload(msg i2np.Message) ([]byte, tunnel.TunnelID, error) {
	tunnelCarrier, ok := msg.(i2np.TunnelCarrier)
	if !ok {
		log.WithFields(logger.Fields{
			"at":           "HandleTunnelData",
			"message_type": msg.Type(),
			"reason":       "message does not implement TunnelCarrier",
		}).Error("Invalid message type")
		return nil, 0, oops.Errorf("message does not implement TunnelCarrier interface")
	}

	data := tunnelCarrier.GetTunnelData()
	if len(data) != tunnelDataPayloadSize {
		log.WithFields(logger.Fields{
			"at":       "HandleTunnelData",
			"expected": tunnelDataPayloadSize,
			"actual":   len(data),
			"reason":   "wrong tunnel data size",
		}).Error("Invalid tunnel data")
		return nil, 0, oops.Errorf("tunnel data wrong size: expected %d bytes, got %d", tunnelDataPayloadSize, len(data))
	}

	return data, tunnelCarrier.GetTunnelID(), nil
}

// lookupTunnelEntry finds the session and endpoint registered for a tunnel ID.
// Returns nil and false if the tunnel is not registered (e.g. transit or exploratory).
func (h *InboundMessageHandler) lookupTunnelEntry(tunnelID tunnel.TunnelID) (*inboundTunnelEntry, bool) {
	h.mu.RLock()
	entry, exists := h.tunnelSessions[tunnelID]
	registeredCount := len(h.tunnelSessions)
	registeredIDs := make([]tunnel.TunnelID, 0, len(h.tunnelSessions))
	if !exists {
		for id := range h.tunnelSessions {
			registeredIDs = append(registeredIDs, id)
		}
	}
	h.mu.RUnlock()

	if !exists {
		sort.Slice(registeredIDs, func(i, j int) bool { return registeredIDs[i] < registeredIDs[j] })
		if len(registeredIDs) > maxLoggedTunnelIDs {
			registeredIDs = registeredIDs[:maxLoggedTunnelIDs]
		}
		log.WithFields(logger.Fields{
			"at":                      "(InboundMessageHandler) HandleTunnelData",
			"reason":                  "unregistered_tunnel",
			"tunnel_id":               tunnelID,
			"registered_tunnel_count": registeredCount,
			"registered_tunnel_ids":   registeredIDs,
		}).Debug("received TunnelData for unregistered tunnel")
		return nil, false
	}
	return entry, true
}

// decryptAndDeliver reconstructs the wire-format message and passes it to the
// tunnel endpoint for decryption and delivery.
func (h *InboundMessageHandler) decryptAndDeliver(tunnelID tunnel.TunnelID, data []byte, entry *inboundTunnelEntry) error {
	// The endpoint.Receive() expects exactly 1028 bytes: 4-byte tunnel ID + 1024-byte data.
	fullMsg := make([]byte, 1028)
	binary.BigEndian.PutUint32(fullMsg[0:4], uint32(tunnelID))
	copy(fullMsg[4:], data)

	if err := entry.endpoint.Receive(fullMsg); err != nil {
		log.WithFields(logger.Fields{
			"tunnel_id":  tunnelID,
			"session_id": entry.sessionID,
			"error":      err,
		}).Error("Failed to decrypt tunnel message")
		return oops.Wrapf(err, "failed to decrypt tunnel message")
	}

	log.WithFields(logger.Fields{
		"tunnel_id":  tunnelID,
		"session_id": entry.sessionID,
	}).Debug("Successfully processed inbound tunnel message")

	return nil
}

// createMessageHandler creates a message handler callback for a specific session.
// This handler is called by the tunnel endpoint when a reassembled message is ready.
//
// The handler:
//  1. Receives the reassembled I2NP message bytes from the endpoint. For client
//     traffic this is an I2NP Garlic message (type 11) encrypted end-to-end to
//     the destination.
//  2. Decrypts the garlic using the session's ECIES-X25519 key and extracts the
//     application payload from the Data clove(s).
//  3. Looks up the I2CP session and queues each payload for delivery to the client.
//
// decryptor is the per-session garlic decryptor built from the destination's
// encryption private key. When nil (no usable key), the handler falls back to
// queuing the raw bytes so control/testing paths still function; this fallback
// path cannot deliver real application data.
//
// Returns a MessageHandler callback function.
func (h *InboundMessageHandler) createMessageHandler(sessionID uint16, decryptor *i2np.GarlicSessionManager) tunnel.MessageHandler {
	return func(msgBytes []byte) error {
		if h.sessionManager == nil {
			return oops.Errorf("cannot deliver message for session %d: I2CP session manager not configured", sessionID)
		}

		session, ok := h.sessionManager.GetSession(sessionID)
		if !ok {
			log.WithFields(logger.Fields{
				"at":         "createMessageHandler",
				"session_id": sessionID,
				"reason":     "session not found",
			}).Error("Failed to lookup session")
			return oops.Errorf("session %d not found", sessionID)
		}

		payloads, err := h.extractClientPayloads(sessionID, msgBytes, decryptor)
		if err != nil {
			return err
		}

		for _, payload := range payloads {
			if err := session.QueueIncomingMessage(payload); err != nil {
				log.WithFields(logger.Fields{
					"session_id": sessionID,
					"error":      err,
				}).Error("Failed to queue incoming message")
				return oops.Wrapf(err, "failed to queue message")
			}
			log.WithFields(logger.Fields{
				"session_id":   sessionID,
				"message_size": len(payload),
			}).Debug("Queued incoming message for I2CP session")
		}

		return nil
	}
}

// extractClientPayloads turns the reassembled inbound message bytes into the
// application payload(s) that should be delivered to the I2CP client.
//
// For client traffic the bytes are an I2NP Garlic message encrypted to the
// destination: it is decrypted with the session's ECIES key and the Data clove
// payload(s) are returned. If the bytes are not a garlic message, or no
// decryptor is available, the raw bytes are returned unchanged (best-effort
// fallback) so non-garlic/control and legacy paths keep working.
func (h *InboundMessageHandler) extractClientPayloads(sessionID uint16, msgBytes []byte, decryptor *i2np.GarlicSessionManager) ([][]byte, error) {
	if decryptor == nil {
		log.WithFields(logger.Fields{
			"at":         "extractClientPayloads",
			"session_id": sessionID,
			"reason":     "no garlic decryptor for session",
		}).Error("refusing inbound payload without garlic decryptor")
		return nil, oops.Errorf("no garlic decryptor available for session %d", sessionID)
	}

	inner := &i2np.BaseI2NPMessage{}
	if err := inner.UnmarshalBinary(msgBytes); err != nil {
		if err2 := inner.UnmarshalShortI2NP(msgBytes); err2 != nil {
			return nil, oops.Errorf("failed to parse inbound I2NP message for session %d: %v", sessionID, err2)
		}
	}

	if inner.Type() != i2np.I2NPMessageTypeGarlic {
		return nil, oops.Errorf("expected I2NP garlic message for session %d, got %v", sessionID, inner.Type())
	}

	payloads, err := i2np.ExtractDataPayloadsFromInboundGarlic(decryptor, inner.GetData())
	if err != nil {
		log.WithFields(logger.Fields{
			"at":         "extractClientPayloads",
			"session_id": sessionID,
			"error":      err.Error(),
		}).Error("failed to decrypt/extract inbound garlic for I2CP session")
		return nil, oops.Wrapf(err, "failed to extract client payloads for session %d", sessionID)
	}

	return payloads, nil
}

// buildSessionGarlicDecryptor constructs a per-session garlic decryptor from the
// destination's ECIES-X25519 private key. Returns nil (with a warning) when the
// session has no usable key, in which case inbound application data cannot be
// decrypted for that session.
func (h *InboundMessageHandler) buildSessionGarlicDecryptor(sessionID uint16) *i2np.GarlicSessionManager {
	session, ok := h.sessionManager.GetSession(sessionID)
	if !ok {
		return nil
	}

	key, ok := session.ECIESDecryptionKey()
	if !ok {
		log.WithFields(logger.Fields{
			"at":         "buildSessionGarlicDecryptor",
			"session_id": sessionID,
			"reason":     "no ECIES private key available",
		}).Warn("cannot build inbound garlic decryptor; inbound data delivery will be impaired")
		return nil
	}

	decryptor, err := i2np.NewGarlicSessionManager(key)
	if err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at":         "buildSessionGarlicDecryptor",
			"session_id": sessionID,
		}).Error("failed to create inbound garlic decryptor for session")
		return nil
	}
	return decryptor
}

// createControlPlaneHandler returns a MessageHandler that deserialises the
// decrypted tunnel payload as an I2NP message and dispatches it through the
// router's MessageProcessor.  This mirrors what tunnelGatewayDispatcher does
// for TunnelGateway messages, but for TunnelData arriving at an exploratory /
// reply inbound endpoint.
func (h *InboundMessageHandler) createControlPlaneHandler(tunnelID tunnel.TunnelID) tunnel.MessageHandler {
	return func(msgBytes []byte) error {
		h.mu.RLock()
		proc := h.processor
		h.mu.RUnlock()

		if proc == nil {
			log.WithFields(logger.Fields{
				"at":     "createControlPlaneHandler",
				"reason": "processor not wired",
			}).Warn("control-plane message received but MessageProcessor is nil — dropping")
			return oops.Errorf("MessageProcessor not wired into InboundMessageHandler")
		}

		// Try full I2NP header first, then fall back to short (9-byte) header.
		inner := &i2np.BaseI2NPMessage{}
		if err := inner.UnmarshalBinary(msgBytes); err != nil {
			if err2 := inner.UnmarshalShortI2NP(msgBytes); err2 != nil {
				log.WithFields(logger.Fields{
					"at":        "createControlPlaneHandler",
					"reason":    "i2np parse failed",
					"msg_len":   len(msgBytes),
					"full_err":  err.Error(),
					"short_err": err2.Error(),
				}).Warn("failed to parse I2NP message from control-plane tunnel payload")
				return oops.Errorf("parse I2NP from control-plane payload: %v", err2)
			}
		}

		if inner.Type() == i2np.I2NPMessageTypeDeliveryStatus {
			log.WithFields(logger.Fields{
				"at":           "createControlPlaneHandler",
				"tunnel_id":    tunnelID,
				"message_type": inner.Type(),
				"message_id":   inner.MessageID(),
				"message_len":  len(msgBytes),
			}).Debug("control-plane inbound tunnel delivered DeliveryStatus to processor")
		}

		// This inner I2NP message arrived down an inbound control-plane
		// tunnel, so mark it as tunnel-delivered for the DatabaseStore
		// reply-token security rule.
		inner.SetReceivedViaTunnel(true)
		return proc.ProcessMessage(inner)
	}
}

// RegisterExploratoryTunnel registers an inbound control-plane tunnel so that
// TunnelData messages delivered to it (e.g. build replies forwarded in TUNNEL
// delivery mode by a remote OBEP) are decrypted and dispatched through the
// MessageProcessor rather than silently dropped.
//
// layers are the hops' keys in path order, empty for a zero-hop tunnel.
func (h *InboundMessageHandler) RegisterExploratoryTunnel(tunnelID tunnel.TunnelID, layers []tunnel.TunnelLayer) error {
	decryption, err := tunnel.NewLayeredEncryptor(layers)
	if err != nil {
		return oops.Wrapf(err, "create layer decryption for tunnel %d", tunnelID)
	}
	endpoint, err := tunnel.NewEndpoint(tunnelID, decryption, h.createControlPlaneHandler(tunnelID))
	if err != nil {
		return oops.Wrapf(err, "create exploratory endpoint for tunnel %d", tunnelID)
	}
	endpoint.SetForwarder(h)

	if err := h.RegisterTunnel(tunnelID, 0, endpoint); err != nil {
		endpoint.Stop()
		return oops.Wrapf(err, "register exploratory tunnel %d", tunnelID)
	}

	log.WithFields(logger.Fields{
		"at":        "RegisterExploratoryTunnel",
		"tunnel_id": tunnelID,
	}).Debug("registered inbound exploratory tunnel endpoint")

	return nil
}

// RegisterClientTunnel registers an inbound client tunnel endpoint for message delivery to an I2CP session.
// The endpoint is created with a message handler that queues decrypted messages to the owning I2CP session.
//
// Parameters:
// - tunnelID: the ID of the inbound tunnel
// - sessionID: the I2CP session ID that owns this tunnel
// - layers: the hops' keys in path order, empty for a zero-hop tunnel
//
// Returns an error if the tunnel cannot be registered or if the session is not found.
func (h *InboundMessageHandler) RegisterClientTunnel(tunnelID tunnel.TunnelID, sessionID uint16, layers []tunnel.TunnelLayer) error {
	if h.sessionManager == nil {
		log.WithFields(logger.Fields{
			"at":         "RegisterClientTunnel",
			"tunnel_id":  tunnelID,
			"session_id": sessionID,
			"reason":     "I2CP session manager not configured",
		}).Error("Failed to register client tunnel")
		return oops.Errorf("cannot register client tunnel %d: I2CP session manager not configured", tunnelID)
	}

	// Keep explicit session existence validation so tunnel builds fail fast when
	// the owning session has already been removed.
	if _, exists := h.sessionManager.GetSession(sessionID); !exists {
		log.WithFields(logger.Fields{
			"at":         "RegisterClientTunnel",
			"tunnel_id":  tunnelID,
			"session_id": sessionID,
			"reason":     "session not found",
		}).Error("Failed to register client tunnel: session not found")
		return oops.Errorf("session %d not found for client tunnel %d", sessionID, tunnelID)
	}

	decryption, err := tunnel.NewLayeredEncryptor(layers)
	if err != nil {
		return oops.Wrapf(err, "create layer decryption for client tunnel %d", tunnelID)
	}
	if _, err := h.CreateEndpointForSession(tunnelID, sessionID, decryption); err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at":         "RegisterClientTunnel",
			"tunnel_id":  tunnelID,
			"session_id": sessionID,
			"reason":     "create endpoint for session failed",
		}).Error("Failed to register client tunnel")
		return oops.Wrapf(err, "register client tunnel %d for session %d", tunnelID, sessionID)
	}

	log.WithFields(logger.Fields{
		"at":         "RegisterClientTunnel",
		"tunnel_id":  tunnelID,
		"session_id": sessionID,
	}).Debug("Registered inbound client tunnel endpoint with I2CP message delivery")

	return nil
}

// GetTunnelCount returns the number of registered inbound tunnels.
// It is used by I2PControl status reporting to expose the router's current
// inbound tunnel load.
// See also [InboundMessageHandler].
func (h *InboundMessageHandler) GetTunnelCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.tunnelSessions)
}

// GetTunnelSession returns the session ID for a given tunnel ID, if registered.
// It is used by the I2CP layer to route replies back through the session that
// owns the tunnel.
// See also [InboundMessageHandler].
func (h *InboundMessageHandler) GetTunnelSession(tunnelID tunnel.TunnelID) (uint16, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()

	entry, exists := h.tunnelSessions[tunnelID]
	if !exists {
		return 0, false
	}

	return entry.sessionID, true
}

// ForwardToTunnel routes endpoint DTTunnel deliveries via transport by wrapping
// the payload in a TunnelGateway message addressed to the gateway router.
// It is used when a decrypted endpoint message must continue to a remote
// destination through a tunnel whose gateway is another router.
// See [I2P Spec: I2NP Tunnel Messages](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/i2np.rst) for the TunnelGateway format.
// See also [InboundMessageHandler].
func (h *InboundMessageHandler) ForwardToTunnel(tunnelID uint32, gatewayHash [32]byte, msgBytes []byte) error {
	h.mu.RLock()
	sp := h.sessionProvider
	h.mu.RUnlock()

	if sp == nil {
		return oops.Errorf("session provider not wired for tunnel forwarding")
	}

	gateway := common.Hash(gatewayHash)
	session, err := sp.GetSessionByHash(gateway)
	if err != nil {
		return oops.Wrapf(err, "failed to get session for tunnel forwarding to %s", logutil.HashPrefix(gateway))
	}

	gwMsg := i2np.NewTunnelGatewayMessage(tunnel.TunnelID(tunnelID), msgBytes)
	if err := session.QueueSendI2NP(gwMsg); err != nil {
		return oops.Wrapf(err, "failed to send tunnel forwarding message via %s", logutil.HashPrefix(gateway))
	}

	return nil
}

// ForwardToRouter routes endpoint DTRouter deliveries via transport by parsing
// the I2NP payload and sending it to the target router.
// It is used when a decrypted endpoint message is addressed directly to a
// peer router rather than to a destination.
// See [I2P Spec: I2NP](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/i2np.rst) for the I2NP message format.
// See also [InboundMessageHandler].
func (h *InboundMessageHandler) ForwardToRouter(routerHash [32]byte, msgBytes []byte) error {
	h.mu.RLock()
	sp := h.sessionProvider
	h.mu.RUnlock()

	if sp == nil {
		return oops.Errorf("session provider not wired for router forwarding")
	}

	target := common.Hash(routerHash)
	session, err := sp.GetSessionByHash(target)
	if err != nil {
		return oops.Wrapf(err, "failed to get session for router forwarding to %s", logutil.HashPrefix(target))
	}

	inner := &i2np.BaseI2NPMessage{}
	if err := inner.UnmarshalBinary(msgBytes); err != nil {
		if err2 := inner.UnmarshalShortI2NP(msgBytes); err2 != nil {
			return oops.Errorf("parse forwarded router message failed (standard: %v, short: %v)", err, err2)
		}
	}

	if err := session.QueueSendI2NP(inner); err != nil {
		return oops.Wrapf(err, "failed to send router forwarding message to %s", logutil.HashPrefix(target))
	}

	return nil
}

// getParticipant retrieves a participant tunnel by tunnel ID.
// Returns nil if no participant is registered for this tunnel ID.
func (h *InboundMessageHandler) getParticipant(tunnelID tunnel.TunnelID) *tunnel.Participant {
	if h.participantManager == nil {
		return nil
	}
	return h.participantManager.GetParticipant(tunnelID)
}

// handleTransitTunnelData processes a transit tunnel message by adding our layer
// and forwarding to the next hop.
//
// Parameters:
// - tunnelID: the tunnel ID for this transit tunnel
// - data: the 1024-byte encrypted tunnel data
// - participant: the participant tunnel that adds our layer
//
// Returns an error if processing fails.
func (h *InboundMessageHandler) handleTransitTunnelData(tunnelID tunnel.TunnelID, data []byte, participant *tunnel.Participant, source common.Hash) error {
	if participant == nil {
		log.WithFields(logger.Fields{
			"at":        "handleTransitTunnelData",
			"tunnel_id": tunnelID,
			"reason":    "nil_participant",
		}).Error("participant tunnel is nil")
		return oops.Errorf("participant tunnel is nil for tunnel %d", tunnelID)
	}

	// A transit tunnel already marked failed (its next hop proved unresolvable)
	// drops subsequent records silently. The failure was logged once when it
	// first occurred; re-attempting per packet would spam the log and the
	// manager will expire the tunnel shortly. Returning nil keeps the caller
	// from logging it again.
	if participant.IsFailed() {
		log.WithFields(logger.Fields{
			"at":        "handleTransitTunnelData",
			"tunnel_id": tunnelID,
			"reason":    "tunnel_failed",
		}).Debug("dropped transit record for already-failed tunnel")
		return nil
	}

	// Previous-hop pinning: only the tunnel's previous hop holds the layer key
	// and may feed this tunnel. Drop records arriving from any other peer.
	// Unpinned participants and an unknown (zero) source are accepted.
	if err := participant.VerifySource(source); err != nil {
		if errors.Is(err, tunnel.ErrWrongPrevHop) {
			log.WithFields(logger.Fields{
				"at":        "handleTransitTunnelData",
				"tunnel_id": tunnelID,
				"reason":    "wrong_prev_hop",
			}).Debug("dropped transit record from non-pinned source")
			return nil
		}
		return oops.Wrapf(err, "previous-hop verification failed")
	}

	if participant.IsGateway() {
		return oops.Errorf("tunnel %d starts here, it only takes TunnelGateway messages", tunnelID)
	}

	// Participant.Process expects exactly 1028 bytes: 4-byte tunnel ID + 1024-byte data.
	// Reconstruct the wire-format message by prepending the tunnel ID.
	fullMsg := make([]byte, 1028)
	binary.BigEndian.PutUint32(fullMsg[0:4], uint32(tunnelID))
	copy(fullMsg[4:], data)

	nextHopID, processed, err := participant.Process(fullMsg)
	if err != nil {
		// A duplicate IV is a benign drop (IV-bloom duplicate-delivery
		// suppression), not a forwarding failure: the record was already
		// processed on this tunnel. Drop it silently rather than logging an error.
		if errors.Is(err, tunnel.ErrDuplicateTunnelRecord) {
			return nil
		}
		log.WithFields(logger.Fields{
			"at":        "handleTransitTunnelData",
			"tunnel_id": tunnelID,
			"error":     err,
		}).Debug("Failed to decrypt participant tunnel data")
		return oops.Wrapf(err, "failed to decrypt transit tunnel data")
	}

	if participant.IsEndpoint() {
		if err := participant.Deliver(processed); err != nil {
			return oops.Wrapf(err, "failed to deliver data leaving tunnel %d", tunnelID)
		}
		if h.participantManager != nil {
			h.participantManager.ObserveTransitForwardedBytes(len(processed))
		}
		return nil
	}

	return h.relayToNextHop(tunnelID, participant, nextHopID, processed)
}

// relayToNextHop forwards a processed tunnel message and tears the tunnel down
// if its next hop is gone.
func (h *InboundMessageHandler) relayToNextHop(tunnelID tunnel.TunnelID, participant *tunnel.Participant, nextHopID tunnel.TunnelID, processed []byte) error {
	if err := h.forwardToNextHop(participant, nextHopID, processed); err != nil {
		// A next-hop that cannot be resolved (no session / RouterInfo) is a
		// persistent condition for this tunnel, not a transient one: mark the
		// participant failed so subsequent records drop silently, and let the
		// manager expire the tunnel. Log this once; returning nil prevents the
		// caller from logging the same failure again per packet.
		if errors.Is(err, ErrTransitNextHopUnresolved) {
			participant.MarkFailed()
			log.WithFields(logger.Fields{
				"at":          "handleTransitTunnelData",
				"tunnel_id":   tunnelID,
				"next_hop_id": nextHopID,
				"error":       err,
			}).Error("Failed to forward decrypted transit data: next hop unresolvable, tearing down tunnel")
			return nil
		}
		log.WithFields(logger.Fields{
			"at":        "handleTransitTunnelData",
			"tunnel_id": tunnelID,
			"error":     err,
		}).Error("Failed to forward decrypted transit data")
		return oops.Wrapf(err, "failed to forward transit tunnel data")
	}

	log.WithFields(logger.Fields{
		"at":          "handleTransitTunnelData",
		"tunnel_id":   tunnelID,
		"next_hop_id": nextHopID,
	}).Debug("Successfully forwarded transit tunnel data")

	return nil
}

// forwardToNextHop sends a decrypted tunnel message to the next hop.
// The message is already decrypted and contains the next hop tunnel ID in the header.
//
// Parameters:
// - participant: the participant tunnel that knows about the next hop
// - nextHopID: the tunnel ID at the next hop
// - decryptedData: the decrypted tunnel message (1028 bytes with next hop tunnel ID in header)
//
// Returns an error if forwarding fails.
func (h *InboundMessageHandler) forwardToNextHop(participant *tunnel.Participant, nextHopID tunnel.TunnelID, decryptedData []byte) error {
	// Validate decrypted data size
	if len(decryptedData) != tunnelMessageSize {
		return oops.Errorf("invalid decrypted data size: expected %d bytes, got %d", tunnelMessageSize, len(decryptedData))
	}

	// If nextHopID is 0, this reaches the local endpoint (not a transit case)
	// This should not happen in transit forwarding path
	if nextHopID == 0 {
		return oops.Errorf("tunnel endpoint (ID 0) reached in transit forwarding - should not occur")
	}

	// Verify session provider is available
	if h.sessionProvider == nil {
		return oops.Errorf("session provider not wired for transit tunnel forwarding")
	}

	// Get the next hop router identity
	nextHopIdent := participant.NextHopIdent()
	// Check if the identity is empty (zero hash).
	// NOTE: bytes.Equal is safe here because we're comparing a public router hash
	// against a zero value, not secret/auth material. Constant-time comparison
	// is not required for this use case.
	emptyHash := [32]byte{}
	if bytes.Equal(nextHopIdent[:], emptyHash[:]) {
		return oops.Errorf("next hop identity is empty in participant tunnel")
	}

	// Create TunnelData message for forwarding
	// Build the 1024-byte payload from the decrypted data
	payload := [1024]byte{}
	copy(payload[:], decryptedData[4:1028])
	tunnelDataMsg := i2np.NewTunnelDataMessage(nextHopID, payload)

	// Get session to the next hop router
	session, err := h.sessionProvider.GetSessionByHash(nextHopIdent)
	if err != nil {
		log.WithFields(logger.Fields{
			"at":          "forwardToNextHop",
			"next_hop_id": nextHopID,
			"error":       err,
		}).Debug("Failed to get session for transit forwarding (peer may be unavailable)")
		// Tag with the sentinel so handleTransitTunnelData can distinguish a
		// persistent next-hop failure (peer gone / RouterInfo unresolvable)
		// from a transient forwarding error and tear the tunnel down once.
		return oops.Wrapf(fmt.Errorf("%w: %w", ErrTransitNextHopUnresolved, err), "failed to get session for transit tunnel forwarding with ID %d", nextHopID)
	}

	// Queue the message for transmission
	if err := session.QueueSendI2NP(tunnelDataMsg); err != nil {
		log.WithFields(logger.Fields{
			"at":          "forwardToNextHop",
			"next_hop_id": nextHopID,
			"error":       err,
		}).Error("Failed to queue transit tunnel data for sending")
		return oops.Wrapf(err, "failed to queue transit tunnel data for sending")
	}
	if h.participantManager != nil {
		// Count full tunnel message bytes (tunnel ID + payload) to match relay load.
		h.participantManager.ObserveTransitForwardedBytes(len(decryptedData))
	}

	log.WithFields(logger.Fields{
		"at":          "forwardToNextHop",
		"next_hop_id": nextHopID,
	}).Debug("Successfully queued transit tunnel data for forwarding")

	return nil
}
