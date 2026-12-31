package i2np

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/crypto/rand"
	"github.com/go-i2p/crypto/types"
	noiseratchet "github.com/go-i2p/go-noise/ratchet"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// GarlicSessionManager is a thin adapter around go-noise/ratchet.SessionManager.
// It translates between the go-i2p common.Hash type used in the I2NP layer and the
// [32]byte type used in the go-noise ratchet layer.
//
// All cryptographic operations (ECIES key exchange, ratchet advancement, encryption,
// and decryption) are delegated to the underlying ratchet.SessionManager.
//
// Session lifecycle:
//  1. New Session: First message uses ephemeral-static DH (ECIES)
//  2. Existing Session: Subsequent messages use ratchet for forward secrecy
//  3. Session Expiry: Sessions expire after inactivity timeout
type GarlicSessionManager struct {
	inner *noiseratchet.SessionManager

	// oneTimeDiag mirrors one-time tag registrations for diagnostics only.
	// It helps correlate inbound garlic tags with registration activity.
	oneTimeDiagMu sync.Mutex
	oneTimeDiag   map[[8]byte]struct{}

	// repliedTo records when we answered each peer's New Session, by key hash.
	// See EncryptToPeer.
	repliedMu sync.Mutex
	repliedTo map[[32]byte]time.Time

	// opened records which destination each session that EncryptToPeer opened is
	// for, by session hash.
	openedMu sync.Mutex
	opened   map[[32]byte]openedSession
}

const (
	// garlicSessionReplaceAge is when a New Session replaces the peer's previous
	// session, and so needs a new reply (ratchet.sessionReplaceAge).
	garlicSessionReplaceAge = 3 * time.Minute
	// garlicReplyRecordTTL outlives any unconfirmed session.
	garlicReplyRecordTTL = 15 * time.Minute
	// openedSessionTTL outlives any idle session.
	openedSessionTTL = 15 * time.Minute
)

// garlicEncryptionCacheSize is the package-level cap on active garlic sessions
// per manager, set at router startup from performance.garlic_encryption_cache_size
// (C1: the knob previously never reached behavior — every manager used go-noise's
// hardcoded MaxGarlicSessions). Zero selects go-noise's built-in default.
// Guarded by garlicEncryptionCacheSizeMu because it is read at manager
// construction while the router sets it once during startup.
var (
	garlicEncryptionCacheSize   int
	garlicEncryptionCacheSizeMu sync.RWMutex
)

// SetGarlicEncryptionCacheSize sets the active-garlic-session cap applied to
// newly created GarlicSessionManagers. A non-positive value selects go-noise's
// built-in default. Called from router startup with
// performance.garlic_encryption_cache_size.
func SetGarlicEncryptionCacheSize(size int) {
	garlicEncryptionCacheSizeMu.Lock()
	if size < 0 {
		size = 0
	}
	garlicEncryptionCacheSize = size
	garlicEncryptionCacheSizeMu.Unlock()
}

// GetGarlicEncryptionCacheSize returns the configured cap (0 = go-noise default).
func GetGarlicEncryptionCacheSize() int {
	garlicEncryptionCacheSizeMu.RLock()
	defer garlicEncryptionCacheSizeMu.RUnlock()
	return garlicEncryptionCacheSize
}

// NewGarlicSessionManager creates a new garlic session manager with the given private key.
// The private key is used for decrypting New Session messages.
func NewGarlicSessionManager(privateKey [32]byte) (*GarlicSessionManager, error) {
	log.WithFields(logger.Fields{
		"at": "NewGarlicSessionManager",
	}).Debug("Creating new garlic session manager")

	var opts []noiseratchet.SessionManagerOption
	if limit := GetGarlicEncryptionCacheSize(); limit > 0 {
		opts = append(opts, noiseratchet.WithMaxSessions(limit))
	}

	inner, err := noiseratchet.NewSessionManager(privateKey, opts...)
	if err != nil {
		return nil, oops.Wrapf(err, "failed to create session manager")
	}

	return &GarlicSessionManager{inner: inner, oneTimeDiag: make(map[[8]byte]struct{})}, nil
}

// GenerateGarlicSessionManager creates a session manager with a fresh ECIES-X25519
// key pair. Use this when the router is starting for the first time or regenerating
// its identity, as opposed to NewGarlicSessionManager which loads an existing key.
// See also [GarlicSessionManager].
func GenerateGarlicSessionManager() (*GarlicSessionManager, error) {
	log.WithFields(logger.Fields{
		"at": "GenerateGarlicSessionManager",
	}).Debug("Generating new garlic session manager with fresh key pair")

	var opts []noiseratchet.SessionManagerOption
	if limit := GetGarlicEncryptionCacheSize(); limit > 0 {
		opts = append(opts, noiseratchet.WithMaxSessions(limit))
	}

	inner, err := noiseratchet.GenerateSessionManager(opts...)
	if err != nil {
		return nil, oops.Wrapf(err, "failed to generate session manager")
	}

	return &GarlicSessionManager{inner: inner, oneTimeDiag: make(map[[8]byte]struct{})}, nil
}

// EncryptGarlicMessage encrypts garlic cloves for the given destination.
// This translates the common.Hash destinationHash to [32]byte and delegates to
// the underlying ratchet.SessionManager.
//
// Each clove payload (DeliveryInstructions + 9-byte short I2NP header + body,
// as produced by serializeGarlicClove / GarlicBuilder.BuildClovePayloads) is
// wrapped in its own type-11 GarlicClove block inside the ECIES-X25519-AEAD-Ratchet
// payload, per ratchet.md §"Garlic Clove": "The Clove Set format specified in
// [I2NP] is not used. Each clove is contained in its own block."
//
// Parameters:
//   - destinationHash: Hash of the destination's public key (common.Hash)
//   - destinationPubKey: The destination's X25519 public key (32 bytes)
//   - cloves: One serialized spec-compliant clove payload per clove
//
// Returns encrypted garlic message ready to send via I2NP.
// See also [GarlicBuilder] and [WrapInGarlicMessage].
func (sm *GarlicSessionManager) EncryptGarlicMessage(
	destinationHash common.Hash,
	destinationPubKey [32]byte,
	cloves [][]byte,
) ([]byte, error) {
	msg, _, err := sm.encryptGarlicMessage(destinationHash, destinationPubKey, cloves, nil)
	return msg, err
}

func (sm *GarlicSessionManager) encryptGarlicMessage(
	destinationHash common.Hash,
	destinationPubKey [32]byte,
	cloves [][]byte,
	onAck func(),
) ([]byte, bool, error) {
	if len(cloves) == 0 {
		return nil, false, oops.Errorf("cannot encrypt garlic message with zero cloves")
	}
	hashArr := [32]byte(destinationHash)

	// Build the ratchet payload: DateTime block first (required for New Session,
	// valid for Existing Session), then one GarlicClove block per clove.
	builder := noiseratchet.NewSessionPayloadBuilder()
	for _, clove := range cloves {
		builder = builder.AddBlock(noiseratchet.NewGarlicCloveBlock(clove))
	}
	payload, err := builder.Build()
	if err != nil {
		return nil, false, oops.Wrapf(err, "failed to build ratchet payload")
	}

	return sm.inner.EncryptGarlicMessageWithAck(hashArr, destinationPubKey, payload, onAck)
}

// EncryptToPeer encrypts garlic cloves for a destination, continuing whichever
// garlic session it has with us. Sessions we opened are stored under the hash of
// the destination and its key, and sessions the peer opened under the hash of its
// key. The routers of a multihomed destination have different keys, and none can
// read messages for a session with another.
//
// With onAck the peer is asked to acknowledge the message, and onAck is called
// when it does. This is only possible once the session is established, so
// ackRequested reports whether it was asked.
func (sm *GarlicSessionManager) EncryptToPeer(
	destinationHash common.Hash,
	destinationPubKey [32]byte,
	cloves [][]byte,
	onAck func(),
) (msg []byte, ackRequested bool, err error) {
	if len(cloves) == 0 {
		return nil, false, oops.Errorf("cannot encrypt garlic message with zero cloves")
	}
	builder := noiseratchet.NSReplyPayloadBuilder()
	for _, clove := range cloves {
		builder = builder.AddBlock(noiseratchet.NewGarlicCloveBlock(clove))
	}
	payload, err := builder.Build()
	if err != nil {
		return nil, false, oops.Wrapf(err, "failed to build ratchet payload")
	}

	// A New Session must be answered before we may continue it, and only once: the
	// peer drops its handshake state on the first reply and cannot read another.
	// Until it confirms, we use a session of our own.
	peerHash := types.SHA256(destinationPubKey[:])
	if msg, ok := sm.replyOnce(peerHash, payload); ok {
		return msg, false, nil
	}
	// Without a DateTime block this payload cannot open a session, so this fails
	// unless there is one to continue.
	if msg, requested, err := sm.inner.EncryptGarlicMessageWithAck(peerHash, destinationPubKey, payload, onAck); err == nil {
		return msg, requested, nil
	}
	ownHash := types.SHA256(append(destinationHash[:], destinationPubKey[:]...))
	sm.noteOpened(ownHash, destinationHash)
	return sm.encryptGarlicMessage(ownHash, destinationPubKey, cloves, onAck)
}

type openedSession struct {
	destination common.Hash
	lastUsed    time.Time
}

func (sm *GarlicSessionManager) noteOpened(sessionHash [32]byte, destination common.Hash) {
	sm.openedMu.Lock()
	defer sm.openedMu.Unlock()

	now := time.Now()
	if _, known := sm.opened[sessionHash]; !known {
		maps.DeleteFunc(sm.opened, func(_ [32]byte, s openedSession) bool {
			return now.Sub(s.lastUsed) > openedSessionTTL
		})
	}
	if sm.opened == nil {
		sm.opened = make(map[[32]byte]openedSession)
	}
	sm.opened[sessionHash] = openedSession{destination, now}
}

// OpenedTo returns the destination of a session that EncryptToPeer opened.
func (sm *GarlicSessionManager) OpenedTo(sessionHash [32]byte) (common.Hash, bool) {
	sm.openedMu.Lock()
	defer sm.openedMu.Unlock()

	s, ok := sm.opened[sessionHash]
	if ok {
		s.lastUsed = time.Now()
		sm.opened[sessionHash] = s
	}
	return s.destination, ok
}

func (sm *GarlicSessionManager) replyOnce(peerHash [32]byte, payload []byte) ([]byte, bool) {
	sm.repliedMu.Lock()
	defer sm.repliedMu.Unlock()

	if _, replied := sm.repliedTo[peerHash]; replied {
		return nil, false
	}
	msg, err := sm.inner.EncryptNewSessionReply(peerHash, payload)
	if err != nil {
		return nil, false
	}
	now := time.Now()
	for hash, at := range sm.repliedTo {
		if now.Sub(at) > garlicReplyRecordTTL {
			delete(sm.repliedTo, hash)
		}
	}
	if sm.repliedTo == nil {
		sm.repliedTo = make(map[[32]byte]time.Time)
	}
	sm.repliedTo[peerHash] = now
	return msg, true
}

var errNoCloves = errors.New("ratchet payload contains no GarlicClove block")

// maxReplyDelay is when we give up on a reply that could not be sent.
const maxReplyDelay = 10 * time.Second

// OverdueReplies returns the peers that wait for a reply which the client has
// not sent in time.
func (sm *GarlicSessionManager) OverdueReplies() []noiseratchet.ResponseOwed {
	return slices.DeleteFunc(sm.inner.SweepResponses(), func(r noiseratchet.ResponseOwed) bool {
		return r.OverdueBy > maxReplyDelay
	})
}

// EncryptEmptyReply encrypts a reply without any cloves.
func (sm *GarlicSessionManager) EncryptEmptyReply(to noiseratchet.ResponseOwed) ([]byte, error) {
	padding := noiseratchet.NewPaddingBlock(rand.Intn(16))
	payload, err := noiseratchet.NSReplyPayloadBuilder().AddBlock(padding).Build()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to build empty reply")
	}
	if msg, ok := sm.replyOnce(to.PeerHash, payload); ok {
		return msg, nil
	}
	return sm.inner.EncryptGarlicMessage(to.PeerHash, to.PeerKey, payload)
}

// noteNewSession allows another reply once a New Session replaces the old one.
func (sm *GarlicSessionManager) noteNewSession(peerHash [32]byte) {
	sm.repliedMu.Lock()
	defer sm.repliedMu.Unlock()
	if at, replied := sm.repliedTo[peerHash]; replied && time.Since(at) > garlicSessionReplaceAge {
		delete(sm.repliedTo, peerHash)
	}
}

// DecryptGarlicMessage decrypts an encrypted garlic message.
// Handles both New Session and Existing Session message types.
//
// Returns:
//   - cloves: all GarlicClove payloads from the ratchet payload. A spec-compliant
//     payload may contain more than one GarlicClove block; all are returned so that
//     every clove's delivery instructions are executed rather than silently dropped.
//   - sessionTag: the 8-byte tag used to identify the session (zero for NS and NSR)
//   - sessionHash: SHA-256(initiatorStaticPub) for New Session messages; nil otherwise.
//     Callers that need to send a New Session Reply must pass the dereferenced
//     value to EncryptNewSessionReply.
func (sm *GarlicSessionManager) DecryptGarlicMessage(encryptedGarlic []byte) ([][]byte, [8]byte, *[32]byte, error) {
	incomingTag := sm.extractIncomingTag(encryptedGarlic)
	oneTimeTagRegistered, oneTimeTagMapSizeBefore := sm.getOneTimeTagDiagnostics(incomingTag)

	sm.logDecryptStart(incomingTag, oneTimeTagRegistered, oneTimeTagMapSizeBefore, len(encryptedGarlic))

	payload, sessionTag, sessionHash, err := sm.inner.DecryptGarlicMessage(encryptedGarlic)

	oneTimeTagMapSizeAfter := sm.cleanupOneTimeTag(incomingTag, oneTimeTagRegistered)

	if err != nil {
		sm.logDecryptFailure(incomingTag, oneTimeTagRegistered, oneTimeTagMapSizeAfter, err)
		return nil, [8]byte{}, nil, err
	}

	sm.logDecryptSuccess(incomingTag, oneTimeTagRegistered, oneTimeTagMapSizeAfter, sessionTag)
	if sessionHash != nil {
		sm.noteNewSession(*sessionHash)
	}

	garlicData, err := extractGarlicFromPayload(payload)
	if err != nil {
		return nil, [8]byte{}, nil, oops.Wrapf(err, "failed to extract garlic from ratchet payload")
	}

	return garlicData, sessionTag, sessionHash, nil
}

// extractIncomingTag extracts the 8-byte session tag from the encrypted message.
func (sm *GarlicSessionManager) extractIncomingTag(encryptedGarlic []byte) [garlicSessionTagSize]byte {
	var incomingTag [garlicSessionTagSize]byte
	if len(encryptedGarlic) >= garlicSessionTagSize {
		copy(incomingTag[:], encryptedGarlic[:garlicSessionTagSize])
	}
	return incomingTag
}

// getOneTimeTagDiagnostics retrieves diagnostic information about a one-time tag.
func (sm *GarlicSessionManager) getOneTimeTagDiagnostics(incomingTag [garlicSessionTagSize]byte) (bool, int) {
	sm.oneTimeDiagMu.Lock()
	defer sm.oneTimeDiagMu.Unlock()
	_, oneTimeTagRegistered := sm.oneTimeDiag[incomingTag]
	return oneTimeTagRegistered, len(sm.oneTimeDiag)
}

// cleanupOneTimeTag removes a one-time tag if it was registered and returns the current map size.
func (sm *GarlicSessionManager) cleanupOneTimeTag(incomingTag [garlicSessionTagSize]byte, oneTimeTagRegistered bool) int {
	sm.oneTimeDiagMu.Lock()
	defer sm.oneTimeDiagMu.Unlock()
	if oneTimeTagRegistered {
		delete(sm.oneTimeDiag, incomingTag)
	}
	return len(sm.oneTimeDiag)
}

// logDecryptStart logs diagnostics at the start of decryption.
func (sm *GarlicSessionManager) logDecryptStart(incomingTag [garlicSessionTagSize]byte, oneTimeTagRegistered bool, mapSize, encryptedSize int) {
	if encryptedSize >= garlicSessionTagSize {
		ourPubKey := sm.GetPublicKey()
		ourPubKeyHex := fmt.Sprintf("%x", ourPubKey[:garlicSessionTagLogPrefix])

		log.WithFields(logger.Fields{
			"at":                           "DecryptGarlicMessage",
			"incoming_tag":                 fmt.Sprintf("%x", incomingTag),
			"one_time_tag_registered":      oneTimeTagRegistered,
			"one_time_tag_map_size_before": mapSize,
			"encrypted_size":               encryptedSize,
			"our_public_key":               ourPubKeyHex,
			"session_count":                sm.GetSessionCount(),
		}).Debug("Garlic decrypt starting - checking key compatibility")
	}
}

// logDecryptFailure logs diagnostics when decryption fails.
// CONTEXT: Noise IK authentication failures are EXPECTED when:
//  1. Peers have cached OLD RouterInfo with different X25519 key
//  2. Our router restarted/regenerated keys but hasn't republished yet
//  3. Network hasn't converged on newest RouterInfo version
//
// Solution: RouterInfo republish is handled by publisher.ForceRouterInfoRepublish()
func (sm *GarlicSessionManager) logDecryptFailure(incomingTag [8]byte, oneTimeTagRegistered bool, mapSize int, err error) {
	ourPubKey := sm.GetPublicKey()
	ourPubKeyHex := fmt.Sprintf("%x", ourPubKey[:8])

	errStr := fmt.Sprintf("%v", err)
	isNoiseError := strings.Contains(errStr, "chacha20poly1305") || strings.Contains(errStr, "Noise IK")

	// Log as INFO (not WARN) for expected Noise IK failures from old RouterInfo cached at peers
	logLevel := "Info"
	if isNoiseError {
		logLevel = "Info (expected from old cached RouterInfo at peers)"
	}

	log.WithFields(logger.Fields{
		"at":                          "DecryptGarlicMessage",
		"incoming_tag":                fmt.Sprintf("%x", incomingTag),
		"one_time_tag_registered":     oneTimeTagRegistered,
		"one_time_tag_map_size_after": mapSize,
		"our_public_key":              ourPubKeyHex,
		"session_count":               sm.GetSessionCount(),
		"error":                       err,
		"is_crypto_error":             isNoiseError,
		"log_level":                   logLevel,
		"mitigation":                  "call publisher.ForceRouterInfoRepublish() to propagate current key",
	}).Debug("Garlic decrypt failed - likely cause is peers have old cached RouterInfo with different X25519 key")
}

// logDecryptSuccess logs diagnostics when decryption succeeds.
func (sm *GarlicSessionManager) logDecryptSuccess(incomingTag [8]byte, oneTimeTagRegistered bool, mapSize int, sessionTag [8]byte) {
	log.WithFields(logger.Fields{
		"at":                          "DecryptGarlicMessage",
		"incoming_tag":                fmt.Sprintf("%x", incomingTag),
		"one_time_tag_registered":     oneTimeTagRegistered,
		"one_time_tag_map_size_after": mapSize,
		"session_tag":                 fmt.Sprintf("%x", sessionTag),
	}).Debug("Garlic decrypt succeeded")
}

// extractGarlicFromPayload parses a ratchet payload and returns the data from
// all GarlicClove blocks. A spec-compliant ECIES-X25519-AEAD-Ratchet payload may
// contain more than one GarlicClove block; returning only the first would silently
// drop the remaining cloves' delivery instructions.
// Returns an error if no GarlicClove block is found.
func extractGarlicFromPayload(payload []byte) ([][]byte, error) {
	log.WithFields(logger.Fields{
		"at":          "extractGarlicFromPayload",
		"payload_len": len(payload),
	}).Debug("Extracting garlic from ratchet payload")

	blocks, err := noiseratchet.ParsePayload(payload)
	if err != nil {
		return nil, oops.Wrapf(err, "failed to parse ratchet payload")
	}

	log.WithFields(logger.Fields{
		"at":          "extractGarlicFromPayload",
		"block_count": len(blocks),
	}).Debug("Parsed ratchet payload blocks")

	var cloves [][]byte
	for i, block := range blocks {
		log.WithFields(logger.Fields{
			"at":         "extractGarlicFromPayload",
			"block_idx":  i,
			"block_type": block.Type,
			"data_len":   len(block.Data),
		}).Debug("Ratchet payload block")

		if block.Type == noiseratchet.BlockGarlicClove {
			log.WithFields(logger.Fields{
				"at":        "extractGarlicFromPayload",
				"clove_idx": len(cloves),
				"data_len":  len(block.Data),
			}).Debug("Found GarlicClove block")
			cloves = append(cloves, block.Data)
		}
	}

	if len(cloves) == 0 {
		return nil, errNoCloves
	}

	log.WithFields(logger.Fields{
		"at":          "extractGarlicFromPayload",
		"clove_count": len(cloves),
	}).Debug("Extracted GarlicClove blocks from ratchet payload")

	return cloves, nil
}

// RegisterOneTimeGarlicKey registers a one-time symmetric garlic key derived
// from a STBM Noise transcript hash via HKDF("AttachLayerEncryption"). The
// OBEP uses this key to wrap the OutboundTunnelBuildReply garlic; it is consumed
// on first use and never reused.
//
// tag is garlicKeyMaterial[24:32], key is garlicKeyMaterial[0:32].
func (sm *GarlicSessionManager) RegisterOneTimeGarlicKey(tag [8]byte, key [32]byte) {
	sm.oneTimeDiagMu.Lock()
	// M-NEW-1 FIX: Cap the diagnostic map to prevent unbounded growth from
	// failed/dropped tunnel builds whose tags are never consumed.
	// When at capacity, evict an arbitrary existing entry before inserting.
	const maxOneTimeDiagEntries = 10_000
	if len(sm.oneTimeDiag) >= maxOneTimeDiagEntries {
		for oldest := range sm.oneTimeDiag {
			delete(sm.oneTimeDiag, oldest)
			break
		}
	}
	sm.oneTimeDiag[tag] = struct{}{}
	oneTimeTagMapSize := len(sm.oneTimeDiag)
	sm.oneTimeDiagMu.Unlock()

	log.WithFields(logger.Fields{
		"at":                    "RegisterOneTimeGarlicKey",
		"tag":                   fmt.Sprintf("%x", tag),
		"one_time_tag_map_size": oneTimeTagMapSize,
	}).Debug("Registered one-time garlic key (diagnostic mirror)")

	sm.inner.RegisterOneTimeKey(tag, key)
}

// GetPublicKey returns this session manager's X25519 public key.
// Peers embed this key in their RouterInfo so they can initiate ECIES
// New Session handshakes toward this router.
func (sm *GarlicSessionManager) GetPublicKey() [32]byte {
	return sm.inner.GetPublicKey()
}

// GetSessionCount returns the number of active ratchet sessions.
// This is used for diagnostics and to detect session growth from
// peers that have not yet converged on the current RouterInfo key.
func (sm *GarlicSessionManager) GetSessionCount() int {
	return sm.inner.GetSessionCount()
}

// OneTimeKeyCount returns the number of registered one-time garlic reply keys
// currently held by the underlying ratchet session manager. Used to assert the
// count stays bounded under sustained inbound-build load (GN-009).
func (sm *GarlicSessionManager) OneTimeKeyCount() int {
	return sm.inner.OneTimeKeyCount()
}

// CleanupExpiredSessions removes sessions that haven't been used recently.
// Without periodic cleanup, ratchet key material for inactive peers would
// accumulate in memory indefinitely. Returns the number of sessions removed.
func (sm *GarlicSessionManager) CleanupExpiredSessions() int {
	return sm.inner.CleanupExpiredSessions()
}

// StartCleanupLoop starts periodic cleanup of expired sessions.
// The loop runs until ctx is cancelled, which normally happens when the
// router shuts down (see Close).
func (sm *GarlicSessionManager) StartCleanupLoop(ctx context.Context) {
	sm.inner.StartCleanupLoop(ctx)
}

// EncryptNewSessionReply constructs a New Session Reply (NSR) for a session
// established by a received New Session message. The responder calls this
// to complete the Noise IK handshake and transition to Existing Session encryption.
//
// sessionHash is the [32]byte value returned by DecryptGarlicMessage (dereference
// the *[32]byte). payload is the reply plaintext.
func (sm *GarlicSessionManager) EncryptNewSessionReply(sessionHash [32]byte, payload []byte) ([]byte, error) {
	return sm.inner.EncryptNewSessionReply(sessionHash, payload)
}

// Close stops the cleanup loop, removes all sessions, and zeroes key material.
// It is safe to call Close multiple times.
func (sm *GarlicSessionManager) Close() error {
	return sm.inner.Close()
}

// EncryptGarlicWithBuilder is a convenience function that builds and encrypts a garlic message.
// This combines GarlicBuilder.BuildClovePayloads with GarlicSessionManager.EncryptGarlicMessage,
// emitting one spec-compliant type-11 GarlicClove block per clove.
func EncryptGarlicWithBuilder(
	sm *GarlicSessionManager,
	builder *GarlicBuilder,
	destinationHash common.Hash,
	destinationPubKey [32]byte,
) ([]byte, error) {
	cloves, err := builder.BuildClovePayloads()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to build garlic message")
	}

	ciphertext, err := sm.EncryptGarlicMessage(destinationHash, destinationPubKey, cloves)
	if err != nil {
		return nil, oops.Wrapf(err, "failed to encrypt garlic message")
	}

	return ciphertext, nil
}

// WrapInGarlicMessage creates a Garlic I2NP message from encrypted garlic data.
// This wraps the encrypted garlic in the proper I2NP message structure with
// the spec-required 4-byte length prefix.
//
// Spec-compliant garlic message format (per i2np.rst "Garlic"):
//
//	Encrypted ::
//	  +----+----+----+----+----+----+----+----+
//	  |      length       | data              |
//	  +----+----+----+----+                   +
//	  |                                       |
//	  ~                                       ~
//	  |                                       |
//	  +----+----+----+----+----+----+----+----+
//
//	length :: 4 byte Integer (number of bytes that follow)
//	data   :: $length bytes of encrypted garlic
//
// F459/F461 fix: Add the mandatory 4-byte length prefix before the encrypted payload.
func WrapInGarlicMessage(encryptedGarlic []byte) (*BaseI2NPMessage, error) {
	if len(encryptedGarlic) == 0 {
		return nil, oops.Errorf("cannot wrap empty garlic data")
	}

	// Validate payload size against the 4-byte length field limit
	if len(encryptedGarlic) > MaxI2NPStandardPayload {
		return nil, oops.Errorf("encrypted garlic exceeds maximum size: %d > %d", len(encryptedGarlic), MaxI2NPStandardPayload)
	}

	msgIDBytes := make([]byte, I2NPMessageIDSize)
	if _, err := rand.Read(msgIDBytes); err != nil {
		return nil, oops.Wrapf(err, "failed to generate message ID")
	}
	messageID := int(binary.BigEndian.Uint32(msgIDBytes) & 0x7FFFFFFF)

	msg := NewBaseI2NPMessage(I2NPMessageTypeGarlic)
	msg.SetMessageID(messageID)
	msg.SetExpiration(time.Now().Add(garlicMessageTTL))

	// F459/F461: Prepend the 4-byte length prefix (spec-required)
	lengthPrefix := make([]byte, I2NPMessageIDSize)
	binary.BigEndian.PutUint32(lengthPrefix, uint32(len(encryptedGarlic)))
	msg.data = append(lengthPrefix, encryptedGarlic...)

	return msg, nil
}

// ExtractDataPayloadsFromInboundGarlic decrypts an inbound I2NP Garlic message's
// encrypted payload using the supplied GarlicSessionManager (which must wrap the
// recipient destination's ECIES-X25519 private key), then extracts the
// application payload from every Data (type 20) clove it contains.
//
// This is the receive-side inverse of the send path
// (i2cp.MessageRouter builds a Data clove, encrypts it to the destination, and
// wraps it via WrapInGarlicMessage). It is used by the router's inbound tunnel
// handler to turn the encrypted garlic delivered by a client's inbound tunnel
// into the plaintext payloads that are queued to the owning I2CP session.
//
// encryptedGarlic is the raw I2NP Garlic message data (GetData()); a 4-byte
// length prefix, if present, is stripped automatically. Returns one byte slice
// per Data clove found. Non-Data cloves (e.g. status/delivery cloves) are
// skipped. Returns an error if decryption fails or no Data clove is present.
func ExtractDataPayloadsFromInboundGarlic(sm *GarlicSessionManager, encryptedGarlic []byte) ([][]byte, error) {
	payloads, _, _, err := ExtractInboundGarlic(sm, encryptedGarlic)
	if err == nil && len(payloads) == 0 {
		err = oops.Errorf("inbound garlic contained no Data cloves")
	}
	return payloads, err
}

// ExtractInboundGarlic decrypts a garlic message for a client and returns the
// payloads of its Data cloves and the LeaseSets the sender attached. sender is
// the hash of the sender's key if the message opened a garlic session.
func ExtractInboundGarlic(sm *GarlicSessionManager, encryptedGarlic []byte) (payloads [][]byte, leaseSets []*DatabaseStore, sender *[32]byte, err error) {
	if sm == nil {
		return nil, nil, nil, oops.Errorf("nil garlic session manager")
	}
	if len(encryptedGarlic) == 0 {
		return nil, nil, nil, oops.Errorf("empty garlic ciphertext")
	}

	ciphertext, err := stripGarlicLengthPrefixIfPresent(encryptedGarlic, 0)
	if err != nil {
		return nil, nil, nil, oops.Wrapf(err, "failed to strip garlic length prefix")
	}

	decrypted, _, sender, err := sm.DecryptGarlicMessage(ciphertext)
	if errors.Is(err, errNoCloves) {
		// The peer only acknowledged something or replaced a key.
		return nil, nil, nil, nil
	}
	if err != nil {
		return nil, nil, nil, oops.Wrapf(err, "failed to decrypt inbound garlic")
	}

	// Each decrypted entry is a single spec-compliant clove payload
	// (DeliveryInstructions + 9-byte short I2NP header + body-to-end), one per
	// type-11 GarlicClove block, so it is parsed with parseECIESGarlicClove —
	// the same code path used by the production garlic processor.
	for _, cloveBytes := range decrypted {
		garlic, err := ParseECIESGarlicClove(cloveBytes)
		if err != nil {
			log.WithError(err).Debug("skipping unparseable inbound garlic clove")
			continue
		}
		for i := range garlic.Cloves {
			payload, ok := extractDataClovePayload(garlic.Cloves[i])
			if ok {
				payloads = append(payloads, payload)
			} else if store, ok := extractLeaseSetClove(garlic.Cloves[i]); ok {
				leaseSets = append(leaseSets, store)
			}
		}
	}

	if len(payloads) == 0 && len(leaseSets) == 0 {
		return nil, nil, nil, oops.Errorf("inbound garlic contained no Data or LeaseSet cloves")
	}
	return payloads, leaseSets, sender, nil
}

func extractLeaseSetClove(clove GarlicClove) (*DatabaseStore, bool) {
	if clove.Message == nil || clove.Message.Type() != I2NPMessageTypeDatabaseStore ||
		clove.DeliveryInstructions.Flag != garlicDeliveryFlagLocal {
		return nil, false
	}
	store, err := coerceDatabaseStoreMessage(clove.Message)
	if err != nil || !store.IsLeaseSet2() {
		return nil, false
	}
	return store, true
}

// ExtractDataClovePayload returns the application payload carried by a Data
// (type 20) garlic clove. The clove's inner message data is framed as
// [4-byte length][payload]; this strips that framing. Returns (nil, false) for
// non-Data cloves or malformed framing.
// See also [ExtractDataPayloadsFromInboundGarlic].
func ExtractDataClovePayload(clove GarlicClove) ([]byte, bool) {
	return extractDataClovePayload(clove)
}

func extractDataClovePayload(clove GarlicClove) ([]byte, bool) {
	if clove.Message == nil || clove.Message.Type() != I2NPMessageTypeData {
		return nil, false
	}

	carrier, ok := clove.Message.(DataCarrier)
	if !ok {
		return nil, false
	}
	data := carrier.GetData()
	if len(data) < dataPayloadLengthFieldSize {
		return nil, false
	}

	declaredLen := int(binary.BigEndian.Uint32(data[0:dataPayloadLengthFieldSize]))
	body := data[dataPayloadLengthFieldSize:]
	if declaredLen != len(body) {
		// Framing mismatch: fall back to the raw data body so a length-field
		// discrepancy does not silently drop an otherwise-valid payload.
		log.WithFields(logger.Fields{
			"at":           "extractDataClovePayload",
			"declared_len": declaredLen,
			"actual_len":   len(body),
		}).Debug("Data clove length prefix mismatch; using raw body")
	}
	return body, true
}
