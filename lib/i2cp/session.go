package i2cp

import (
	"crypto/ed25519"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-i2p/crypto/curve25519"
	ed25519i2p "github.com/go-i2p/crypto/ed25519"
	"github.com/go-i2p/crypto/rand"
	cryptoRed25519 "github.com/go-i2p/crypto/red25519"
	"github.com/go-i2p/crypto/types"
	"github.com/samber/oops"

	"github.com/go-i2p/common/data"
	"github.com/go-i2p/common/destination"
	"github.com/go-i2p/common/encrypted_leaseset"
	"github.com/go-i2p/common/key_certificate"
	"github.com/go-i2p/common/lease"
	"github.com/go-i2p/common/lease_set2"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/keys"
	"github.com/go-i2p/go-i2p/lib/netdb"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/logger"
)

// simpleRateLimiter implements a token bucket rate limiter with fractional
// token tracking for smooth delivery at low rates.
type simpleRateLimiter struct {
	tokens    float64   // Current token count (fractional for smooth low-rate delivery)
	maxTokens int       // Maximum tokens (burst size)
	rate      int       // Tokens added per second
	lastCheck time.Time // Last time tokens were added
	mu        sync.Mutex
}

// newSimpleRateLimiter creates a new rate limiter
func newSimpleRateLimiter(rate, burst int) *simpleRateLimiter {
	return &simpleRateLimiter{
		tokens:    float64(burst),
		maxTokens: burst,
		rate:      rate,
		lastCheck: time.Now(),
	}
}

// allow checks if an action is allowed under the rate limit
func (rl *simpleRateLimiter) allow() bool {
	if rl == nil || rl.rate == 0 {
		return true // No rate limiting
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(rl.lastCheck)

	// Limit token accumulation to prevent excessive burst after long idle periods.
	// Cap elapsed time at 5 seconds to limit burst to rate*5 messages.
	// For a 100 msg/s rate, this allows up to 500 messages in a burst,
	// which is sufficient for normal traffic patterns without overwhelming
	// downstream processing after long idle periods.
	const maxAccumulationWindow = 5 * time.Second
	if elapsed > maxAccumulationWindow {
		elapsed = maxAccumulationWindow
	}

	// Add tokens based on elapsed time (fractional for smooth low-rate delivery)
	tokensToAdd := elapsed.Seconds() * float64(rl.rate)
	rl.tokens += tokensToAdd
	if rl.tokens > float64(rl.maxTokens) {
		rl.tokens = float64(rl.maxTokens)
	}
	// Always update lastCheck to prevent token accumulation drift
	rl.lastCheck = now

	// Check if we have a token available
	if rl.tokens >= 1.0 {
		rl.tokens -= 1.0
		return true
	}

	return false
}

// SessionConfig holds the configuration for an I2CP session
// i2cp.messageReliability values (i2cp.rst:1421-1437).
//
// "None" is a delivery-reporting mode: the router sends neither the "accepted"
// nor the asynchronous MessageStatusMessage_ (i2cp.rst:1421-1423), except that
// since 0.9.14 a nonzero nonce requests the later success/failure status
// (i2cp.rst:1431-1437). Delivery itself is still attempted.
const (
	MessageReliabilityBestEffort = "BestEffort"
	MessageReliabilityGuaranteed = "Guaranteed"
	MessageReliabilityNone       = "None"
)

type SessionConfig struct {
	// Tunnel parameters
	InboundTunnelLength  int           // Number of hops for inbound tunnels (default: 3)
	OutboundTunnelLength int           // Number of hops for outbound tunnels (default: 3)
	InboundTunnelCount   int           // Number of inbound tunnels (default: 5)
	OutboundTunnelCount  int           // Number of outbound tunnels (default: 5)
	TunnelLifetime       time.Duration // Tunnel lifetime before rotation (default: 10 minutes)

	// Backup tunnel parameters (per I2CP spec)
	InboundBackupQuantity  int // Extra standby inbound tunnels (default: 0)
	OutboundBackupQuantity int // Extra standby outbound tunnels (default: 0)

	// Tunnel length variance (per I2CP spec)
	// When non-zero, the actual tunnel length is randomized within
	// [length - |variance|, length + |variance|] (clamped to [0, 7]).
	// A negative variance means "subtract only" (shorter tunnels only).
	InboundLengthVariance  int // Variance for inbound tunnel length (default: 0)
	OutboundLengthVariance int // Variance for outbound tunnel length (default: 0)

	// Network parameters
	MessageTimeout time.Duration // Message delivery timeout (default: 60 seconds)

	// Message queue configuration
	MessageQueueSize     int // Incoming message queue buffer size (default: 100)
	MessageRateLimit     int // Maximum incoming messages per second (default: 0 = unlimited)
	MessageRateBurstSize int // Maximum burst size for rate limiting (default: 200)

	// Message delivery semantics (per I2CP spec)
	// Supported values: "BestEffort" (default), "Guaranteed", "None"
	//
	// "None" is honored for MessageStatus reporting: the router sends neither
	// the "accepted" nor the delivery MessageStatusMessage_ (i2cp.rst:1421-1423,
	// :1479-1481), except that a nonzero nonce requests the later success/failure
	// status (i2cp.rst:1431-1437, :1485-1487). See sendStatusRequested().
	//
	// NOTE: Guaranteed mode acknowledgment tracking is not implemented and is
	// downgraded to BestEffort. Applications requiring guaranteed delivery must
	// implement their own acknowledgment layer (e.g., via the streaming library).
	MessageReliability string // Message reliability mode (default: "BestEffort")

	// LeaseSet configuration
	DontPublishLeaseSet bool // If true, the LeaseSet is created but not published to the NetDB (default: false)

	// EncryptedLeaseSet configuration (requires Ed25519 destination)
	UseEncryptedLeaseSet bool   // Enable EncryptedLeaseSet generation (default: false)
	BlindingSecret       []byte // Secret for destination blinding (if empty, random generated)

	// Gzip compression (per I2CP spec, compression is performed by the client library)
	GzipEnabled bool // If true, the I2CP client library compresses/decompresses payloads (default: true per spec)

	// ExplicitlySetFields tracks which fields were explicitly set by the client
	// during reconfiguration, allowing zero values (e.g., zero-hop tunnels) to
	// be distinguished from "not provided".
	ExplicitlySetFields map[string]bool
	LeaseSetExpiration  uint16 // LeaseSet expiration in seconds (default: 600 = 10 minutes)

	// Session metadata
	Nickname string // Optional nickname for debugging

	// UnsupportedOptions lists I2CP options that the client set but this
	// implementation does not support. Each entry maps option name → value.
	// Clients can inspect this after session creation to detect unsupported features.
	UnsupportedOptions map[string]string
}

// DefaultSessionConfig returns a SessionConfig with sensible defaults
func DefaultSessionConfig() *SessionConfig {
	return &SessionConfig{
		InboundTunnelLength:    defaultTunnelLength,
		OutboundTunnelLength:   defaultTunnelLength,
		InboundTunnelCount:     defaultTunnelCount,
		OutboundTunnelCount:    defaultTunnelCount,
		InboundBackupQuantity:  0,
		OutboundBackupQuantity: 0,
		InboundLengthVariance:  0,
		OutboundLengthVariance: 0,
		TunnelLifetime:         defaultSessionTunnelLifetime,
		MessageTimeout:         defaultMessageTimeout,
		MessageQueueSize:       defaultMessageQueueSize,
		MessageRateLimit:       defaultMessageRateLimit,
		MessageRateBurstSize:   defaultMessageRateBurst,
		MessageReliability:     MessageReliabilityBestEffort,
		DontPublishLeaseSet:    false,
		UseEncryptedLeaseSet:   false,
		BlindingSecret:         nil,
		GzipEnabled:            true, // Per I2CP spec, gzip is enabled by default
		LeaseSetExpiration:     defaultLeaseSetExpirationSeconds,
		Nickname:               "",
	}
}

// Session represents an active I2CP client session
type Session struct {
	mu sync.RWMutex

	// Session identity
	id              uint16                    // Session ID (assigned by router)
	destination     *destination.Destination  // Client's I2P destination
	keys            *keys.DestinationKeyStore // Private keys for LeaseSet signing and decryption
	config          *SessionConfig            // Session configuration
	protocolVersion string                    // Client's I2CP protocol version (from GetDate)

	// Tunnel pools
	inboundPool  *tunnel.Pool // Pool of inbound tunnels
	outboundPool *tunnel.Pool // Pool of outbound tunnels

	tunnelChecker *tunnelChecker

	// NetDB isolation - each client gets its own LeaseSet-only database
	clientNetDB *netdb.ClientNetDB // Isolated NetDB for this client (LeaseSets only)

	// Session state
	createdAt    time.Time // Session creation time
	lastActivity time.Time // Last activity timestamp for timeout tracking
	active       bool      // Session is active

	// Message queues
	incomingMessages chan *IncomingMessage // Messages received from I2P network

	// Rate limiting for message queue
	messageRateLimiter *simpleRateLimiter // Rate limiter for incoming messages
	queueHighWaterMark int                // Track when queue is getting full

	// LeaseSet state
	currentLeaseSet     []byte            // Currently published LeaseSet
	leaseSetPublishedAt time.Time         // When LeaseSet was last published
	publisher           LeaseSetPublisher // Publisher for distributing LeaseSets to network
	// storeType is the kind of structure in currentLeaseSet, so that publication
	// uses the matching NetDB record type and lookup key. Defaults to LeaseSet2.
	storeType LeaseSetStoreType
	publishMu sync.Mutex // Held while a client's LeaseSet is being published

	received receivedLeaseSets

	// EncryptedLeaseSet state (only used if UseEncryptedLeaseSet is true)
	blindedDestination *destination.Destination // Blinded destination for EncryptedLeaseSet
	// blindedSigningKey is the blinded RedDSA scalar a' = (a + alpha) mod L that
	// corresponds to blindedDestination's signing key A'. The outer
	// EncryptedLeaseSet signature MUST be made with a', never with the
	// destination's long-term signing key: a structure signed with the
	// long-term key fails verification against its own blinded key at a
	// spec-following floodfill, and is linkable to the destination by anyone
	// who can read the netdb. Rotated with the blinded destination at UTC
	// midnight.
	blindedSigningKey cryptoRed25519.Red25519PrivateKey
	blindingSecret    []byte    // Secret used for blinding (cached)
	lastBlindingDate  time.Time // Last date used for blinding (triggers rotation at UTC midnight)

	// encLSClientAuth restricts who may decrypt this session's EncryptedLeaseSet
	// (nil = auth type 0, readable by anyone who knows the destination). See
	// SetEncryptedLeaseSetClientAuth.
	encLSClientAuth *encrypted_leaseset.ClientAuthConfig

	// Lifecycle
	stopCh      chan struct{}  // Signal to stop session
	held        atomic.Int32   // messages that wait for tunnels
	stopOnce    sync.Once      // Ensure cleanup happens only once
	maintWg     sync.WaitGroup // Track maintenance goroutine
	maintTicker *time.Ticker   // Ticker for LeaseSet maintenance

	// requestedLeases holds the inbound tunnels in the last LeaseSet request.
	// Only the session's tunnel monitor uses it.
	requestedLeases map[tunnel.TunnelID]struct{}

	// Client-provided encryption keys from CreateLeaseSet2 (for decrypting inbound messages)
	clientEncryptionKeys map[uint16][]byte // KeyType -> Private key data

	// See WithGarlicSessions.
	garlicMu     sync.RWMutex
	garlic       *i2np.GarlicSessionManager
	garlicKey    [32]byte
	garlicClosed bool

	// sendPaths remembers which tunnels reach each destination.
	sendPaths sendPaths

	attachments leaseSetAttachments
}

// StorePrivateKeys stores client-provided encryption keys from CreateLeaseSet2.
// These keys are used to decrypt inbound messages sent to tunnels in this LeaseSet.
// Maps KeyType to private key data for use in inbound message decryption.
func (s *Session) StorePrivateKeys(keys map[uint16][]byte) error {
	if len(keys) == 0 {
		return nil // No keys to store
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.clientEncryptionKeys == nil {
		s.clientEncryptionKeys = make(map[uint16][]byte)
	}

	// Store each key by type
	for keyType, keyData := range keys {
		if len(keyData) == 0 {
			continue // Skip empty keys
		}

		// Make a copy to avoid holding reference to external buffer
		keyDataCopy := make([]byte, len(keyData))
		copy(keyDataCopy, keyData)
		s.clientEncryptionKeys[keyType] = keyDataCopy
	}

	return nil
}

// ClientEncryptionKeys returns a copy of the client-provided private keys from
// CreateLeaseSet2, keyed by encryption type (i2cp.rst:673-681).
func (s *Session) ClientEncryptionKeys() map[uint16][]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make(map[uint16][]byte, len(s.clientEncryptionKeys))
	for k, v := range s.clientEncryptionKeys {
		cp := make([]byte, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out
}

// GetEncryptionPrivateKey retrieves a client-provided encryption private key by type.
// Returns nil if the key type is not stored.
func (s *Session) GetEncryptionPrivateKey(keyType uint16) []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.clientEncryptionKeys[keyType]
}

// ECIESDecryptionKey returns the 32-byte X25519 (ECIES) private key used to
// decrypt inbound garlic messages addressed to this session's destination.
//
// It prefers a client-provided key from CreateLeaseSet2 (the authoritative key
// matching the published LeaseSet2 when the client manages its own keys) and
// falls back to the session's own key store (when the router generated the
// destination). Returns ok=false if no usable 32-byte X25519 key is available.
func (s *Session) ECIESDecryptionKey() ([32]byte, bool) {
	var key [32]byte

	s.mu.RLock()
	clientKey := s.clientEncryptionKeys[key_certificate.KEYCERT_CRYPTO_X25519]
	keystore := s.keys
	s.mu.RUnlock()

	if len(clientKey) == x25519KeySize {
		copy(key[:], clientKey)
		return key, true
	}

	if keystore != nil {
		if priv := keystore.EncryptionPrivateKey(); priv != nil {
			b := priv.Bytes()
			if len(b) == x25519KeySize {
				copy(key[:], b)
				return key, true
			}
		}
	}

	return key, false
}

// IncomingMessage represents a message received from the I2P network
type IncomingMessage struct {
	Payload   []byte    // Message data
	Timestamp time.Time // When the message was received
}

// SessionKeys holds the private keys and optional padding for an I2CP session.
// The destination parameter can be nil, in which case a new destination will be generated.
// SessionKeys holds the private keys and optional padding for an I2CP session.
// This replaces the type-unsafe variadic interface{} approach in NewSession.
type SessionKeys struct {
	Signing         types.SigningPrivateKey    // Signing private key
	Encryption      types.PrivateEncryptionKey // Encryption private key
	IdentityPadding []byte                     // Optional identity padding
}

// NewSessionKeys generates new session keys
func NewSessionKeys() (*SessionKeys, error) {
	// Create SigningPrivateKey
	_, signingPrivKey, err := ed25519i2p.GenerateEd25519KeyPair()
	if err != nil {
		log.WithFields(logger.Fields{
			"at":    "NewSessionKeys",
			"error": err.Error(),
		}).Error("failed to generate signing key")
		return nil, err
	}

	// Create PrivateEncryptionKey
	_, encPrivKey, err := curve25519.GenerateKeyPair()
	if err != nil {
		log.WithFields(logger.Fields{
			"at":    "NewSessionKeys",
			"error": err.Error(),
		}).Error("failed to generate encryption key")
		return nil, err
	}

	// return SessionKeys
	return &SessionKeys{
		Signing:    signingPrivKey,
		Encryption: encPrivKey,
	}, nil
}

// NewSession creates a new I2CP session with its own isolated in-memory NetDB.
// The signingPrivKey and encryptionPrivKey parameters allow clients to provide their own
// key material for persistent identity across sessions. When both private keys are provided,
// the destination is reconstructed from them (honoring the client's identity per I2CP spec).
// When nil, fresh keys are generated.
// Each session gets a completely separate in-memory StdNetDB instance to prevent client linkability.
// Client NetDBs are ephemeral and not persisted to disk.
// NewSession creates a new I2CP session with its own isolated in-memory NetDB.
func NewSession(id uint16, dest *destination.Destination, config *SessionConfig, privKeys ...interface{}) (*Session, error) {
	config = ensureValidConfig(config)

	log.WithFields(logger.Fields{
		"at":                   "i2cp.NewSession",
		"sessionID":            id,
		"hasDestination":       dest != nil,
		"hasPrivateKeys":       len(privKeys) >= minPrivateKeysForSession,
		"inboundTunnelLength":  config.InboundTunnelLength,
		"outboundTunnelLength": config.OutboundTunnelLength,
		"inboundTunnelCount":   config.InboundTunnelCount,
		"outboundTunnelCount":  config.OutboundTunnelCount,
	}).Info("creating_i2cp_session")

	sigPriv, encPriv, identityPadding := extractPrivateKeys(privKeys)
	return newSessionInternal(id, dest, config, sigPriv, encPriv, identityPadding)
}

// NewSessionWithKeys creates an I2CP session with typed key material.
// This is the preferred constructor that ensures type safety for key parameters.
//
// Parameters:
//   - id: The I2CP session ID
//   - dest: The destination for this session (optional; if nil, generated from keys)
//   - config: Session configuration (optional; defaults applied if nil)
//   - keys: Typed session key material
//
// Returns:
//   - *Session: The created session, or an error if initialization fails
func NewSessionWithKeys(id uint16, dest *destination.Destination, config *SessionConfig, keys *SessionKeys) (*Session, error) {
	config = ensureValidConfig(config)

	var sigPriv types.SigningPrivateKey
	var encPriv types.PrivateEncryptionKey
	var identityPadding []byte

	if keys != nil {
		sigPriv = keys.Signing
		encPriv = keys.Encryption
		identityPadding = keys.IdentityPadding
	}

	log.WithFields(logger.Fields{
		"at":                   "i2cp.NewSessionWithKeys",
		"sessionID":            id,
		"hasDestination":       dest != nil,
		"hasPrivateKeys":       sigPriv != nil && encPriv != nil,
		"inboundTunnelLength":  config.InboundTunnelLength,
		"outboundTunnelLength": config.OutboundTunnelLength,
		"inboundTunnelCount":   config.InboundTunnelCount,
		"outboundTunnelCount":  config.OutboundTunnelCount,
	}).Info("creating_i2cp_session_with_keys")

	return newSessionInternal(id, dest, config, sigPriv, encPriv, identityPadding)
}

// newSessionInternal is the internal implementation shared by both NewSession and NewSessionWithKeys.
func newSessionInternal(id uint16, dest *destination.Destination, config *SessionConfig, sigPriv types.SigningPrivateKey, encPriv types.PrivateEncryptionKey, identityPadding []byte) (*Session, error) {
	keyStore, dest, err := prepareDestinationAndKeys(dest, sigPriv, encPriv, identityPadding)
	if err != nil {
		log.WithFields(logger.Fields{
			"at":        "i2cp.NewSession",
			"sessionID": id,
			"error":     err.Error(),
		}).Error("failed_to_prepare_destination")
		return nil, err
	}

	queueSize := determineQueueSize(config)

	session := &Session{
		id:                 id,
		destination:        dest,
		keys:               keyStore,
		config:             config,
		clientNetDB:        createIsolatedNetDB(),
		createdAt:          time.Now(),
		lastActivity:       time.Now(),
		active:             true,
		incomingMessages:   make(chan *IncomingMessage, queueSize),
		messageRateLimiter: createRateLimiterIfNeeded(config, id),
		queueHighWaterMark: queueSize,
		stopCh:             make(chan struct{}),
	}
	session.tunnelChecker = newTunnelChecker(session.InboundPool, session.OutboundPool)
	return session, nil
}

// extractPrivateKeys extracts signing/encryption keys and optional identity padding from variadic args.
func extractPrivateKeys(privKeys []interface{}) (types.SigningPrivateKey, types.PrivateEncryptionKey, []byte) {
	var sigPriv types.SigningPrivateKey
	var encPriv types.PrivateEncryptionKey
	var identityPadding []byte
	if len(privKeys) >= minPrivateKeysForSession {
		if sp, ok := privKeys[0].(types.SigningPrivateKey); ok {
			sigPriv = sp
		}
		if ep, ok := privKeys[1].(types.PrivateEncryptionKey); ok {
			encPriv = ep
		}
	}
	if len(privKeys) >= privateKeysWithIdentityPadding {
		if pad, ok := privKeys[2].([]byte); ok {
			identityPadding = pad
		}
	}
	return sigPriv, encPriv, identityPadding
}

// ensureValidConfig returns the provided config or a default config if nil.
func ensureValidConfig(config *SessionConfig) *SessionConfig {
	if config == nil {
		return DefaultSessionConfig()
	}
	return config
}

// prepareDestinationAndKeys generates or reconstructs a DestinationKeyStore for the session.
//
// When signingPrivKey and encryptionPrivKey are both non-nil, the keystore is built
// from the provided private keys, preserving the client's persistent identity.
// If identityPadding is also provided, the exact same destination hash is produced,
// giving the client a stable .b32.i2p address across sessions.
//
// When a destination is supplied without private keys, the session is
// client-managed: the router holds only the client's public identity. This is
// the normal case for a conforming I2CP client, which signs the Session Config
// with its own signing private key (verified by the router using the public key
// embedded in the Destination) and never transmits private keys in CreateSession.
// The client publishes its LeaseSet2 itself via CreateLeaseSet2.
//
// When no destination and no keys are supplied, a fresh DestinationKeyStore
// with new keys and a new destination is generated (router-managed identity).
func prepareDestinationAndKeys(dest *destination.Destination, sigPriv types.SigningPrivateKey, encPriv types.PrivateEncryptionKey, identityPadding ...[]byte) (*keys.DestinationKeyStore, *destination.Destination, error) {
	// Case 1: Client provided private keys — reconstruct their identity
	if sigPriv != nil && encPriv != nil {
		log.WithFields(logger.Fields{
			"at":     "prepareDestinationAndKeys",
			"reason": "client_provided_private_keys",
		}).Info("Using client-provided private keys to preserve persistent identity")

		keyStore, err := keys.NewDestinationKeyStoreFromKeys(sigPriv, encPriv, identityPadding...)
		if err != nil {
			return nil, nil, oops.Errorf("failed to create keystore from client keys: %w", err)
		}
		return keyStore, keyStore.Destination(), nil
	}

	// Case 2: Client provided only a destination (no private keys) — the
	// standard conforming client. Keep the client's identity verbatim; the
	// router holds no private keys for it.
	if dest != nil {
		log.WithFields(logger.Fields{
			"at":     "prepareDestinationAndKeys",
			"reason": "client_managed_identity",
		}).Debug("Client destination supplied without private keys - public-only session")

		keyStore, err := keys.NewClientManagedKeyStore(dest)
		if err != nil {
			return nil, nil, oops.Errorf("failed to accept client destination: %w", err)
		}
		return keyStore, dest, nil
	}

	// Case 3: No destination and no keys — generate everything fresh
	keyStore, err := keys.NewDestinationKeyStore()
	if err != nil {
		return nil, nil, oops.Errorf("failed to generate keys: %w", err)
	}

	return keyStore, keyStore.Destination(), nil
}

// createIsolatedNetDB creates an isolated in-memory StdNetDB for a client session.
// The database is ephemeral and not persisted to disk to prevent client linkability.
func createIsolatedNetDB() *netdb.ClientNetDB {
	stdDB := netdb.NewStdNetDB("")
	clientNetDB := netdb.NewClientNetDB(stdDB)
	log.WithFields(logger.Fields{
		"at":     "createIsolatedNetDB",
		"reason": "ephemeral_session_storage",
	}).Debug("created ephemeral in-memory NetDB for client session")
	return clientNetDB
}

// determineQueueSize calculates the message queue size from config or returns default.
const maxQueueSize = 10000

func determineQueueSize(config *SessionConfig) int {
	queueSize := config.MessageQueueSize
	if queueSize <= 0 {
		return defaultMessageQueueSize
	}
	if queueSize > maxQueueSize {
		return maxQueueSize
	}
	return queueSize
}

// createRateLimiterIfNeeded creates a rate limiter if rate limiting is enabled in config.
// Returns nil if rate limiting is disabled (MessageRateLimit <= 0).
func createRateLimiterIfNeeded(config *SessionConfig, sessionID uint16) *simpleRateLimiter {
	if config.MessageRateLimit <= 0 {
		return nil
	}

	burstSize := config.MessageRateBurstSize
	if burstSize <= 0 {
		burstSize = config.MessageRateLimit * rateLimiterBurstMultiplier
	}

	rateLimiter := newSimpleRateLimiter(config.MessageRateLimit, burstSize)
	log.WithFields(logger.Fields{
		"at":        "i2cp.createRateLimiterIfNeeded",
		"sessionID": sessionID,
		"rate":      config.MessageRateLimit,
		"burst":     burstSize,
	}).Debug("created_rate_limiter_for_session")

	return rateLimiter
}

// ID returns the session ID
func (s *Session) ID() uint16 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.id
}

// Destination returns the session's destination
func (s *Session) Destination() *destination.Destination {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.destination
}

// Config returns the session configuration
func (s *Session) Config() *SessionConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.config
}

// MessageReliability returns the configured i2cp.messageReliability value
// ("BestEffort", "Guaranteed" or "None"). It is read under the session lock so
// that a concurrent Reconfigure cannot tear the value observed here.
func (s *Session) MessageReliability() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.config == nil {
		return MessageReliabilityBestEffort
	}
	if s.config.MessageReliability == "" {
		return MessageReliabilityBestEffort
	}
	return s.config.MessageReliability
}

// IsActive returns whether the session is active
func (s *Session) IsActive() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.active
}

// IsClientManaged reports whether the session's identity is owned by the client
// (a conforming I2CP client supplied a Destination but no private keys, so the
// router holds only public material). For such a session the router cannot sign
// a LeaseSet2; the client publishes its own via CreateLeaseSet2.
func (s *Session) IsClientManaged() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keys == nil || s.keys.SigningPrivateKey() == nil
}

// CreatedAt returns when the session was created
func (s *Session) CreatedAt() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.createdAt
}

// LastActivity returns when the session was last active
func (s *Session) LastActivity() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastActivity
}

// updateActivity updates the session's last activity timestamp
func (s *Session) updateActivity() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastActivity = time.Now()
}

// SetInboundPool sets the inbound tunnel pool for this session
func (s *Session) SetInboundPool(pool *tunnel.Pool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inboundPool = pool
	log.WithFields(logger.Fields{
		"at":        "i2cp.Session.SetInboundPool",
		"sessionID": s.id,
		"poolSet":   pool != nil,
	}).Debug("inbound_tunnel_pool_set")
}

// SetOutboundPool sets the outbound tunnel pool for this session
func (s *Session) SetOutboundPool(pool *tunnel.Pool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outboundPool = pool
	log.WithFields(logger.Fields{
		"at":        "i2cp.Session.SetOutboundPool",
		"sessionID": s.id,
		"poolSet":   pool != nil,
	}).Debug("outbound_tunnel_pool_set")
}

// StopTunnelPools stops both inbound and outbound tunnel pools gracefully.
// This is called before rebuilding pools during reconfiguration.
func (s *Session) StopTunnelPools() {
	s.mu.Lock()
	pools := []*tunnel.Pool{s.inboundPool, s.outboundPool}
	s.inboundPool, s.outboundPool = nil, nil
	s.mu.Unlock()

	// Stop waits for tunnel builds in progress, which can take a while. Neither
	// the session nor the other pool should wait for that.
	var wg sync.WaitGroup
	for _, pool := range pools {
		if pool != nil {
			wg.Go(pool.Stop)
		}
	}
	wg.Wait()
	log.WithFields(logger.Fields{
		"at":        "i2cp.Session.StopTunnelPools",
		"sessionID": s.id,
	}).Debug("tunnel_pools_stopped")
}

// SetLeaseSetPublisher configures the publisher for distributing LeaseSets to the network.
// This should be called during session initialization before starting LeaseSet maintenance.
// The publisher is responsible for storing LeaseSets in the local NetDB and distributing
// them to floodfill routers on the I2P network.
func (s *Session) SetLeaseSetPublisher(publisher LeaseSetPublisher) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publisher = publisher
}

// SetProtocolVersion stores the client's I2CP protocol version from GetDate message.
// This is called when the client sends GetDate with its version string.
func (s *Session) SetProtocolVersion(version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.protocolVersion = version
}

// ProtocolVersion returns the client's I2CP protocol version.
// Returns empty string if not yet set via GetDate exchange.
func (s *Session) ProtocolVersion() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.protocolVersion
}

// InboundPool returns the inbound tunnel pool
func (s *Session) InboundPool() *tunnel.Pool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.inboundPool
}

// OutboundPool returns the outbound tunnel pool
func (s *Session) OutboundPool() *tunnel.Pool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.outboundPool
}

// QueueIncomingMessage queues a message for delivery to the client
// Returns an error if the session is not active or the queue is full
func (s *Session) QueueIncomingMessage(payload []byte) error {
	if err := s.checkSessionActive(); err != nil {
		return err
	}

	if err := s.checkRateLimit(); err != nil {
		return err
	}

	s.updateActivity()
	msg := s.createIncomingMessage(payload)
	return s.enqueueMessageWithMonitoring(msg)
}

// checkSessionActive verifies that the session is currently active.
func (s *Session) checkSessionActive() error {
	s.mu.RLock()
	active := s.active
	s.mu.RUnlock()

	if !active {
		return oops.Errorf("session %d not active", s.id)
	}
	return nil
}

// checkRateLimit applies rate limiting if configured for this session.
func (s *Session) checkRateLimit() error {
	if s.messageRateLimiter != nil && !s.messageRateLimiter.allow() {
		log.WithFields(logger.Fields{
			"at":              "(Session) SendMessage",
			"reason":          "rate_limit_exceeded",
			"sessionID":       s.id,
			"rate_limit_msgs": s.config.MessageRateLimit,
		}).Warn("message rate limit exceeded")
		return oops.Errorf("message rate limit exceeded for session %d", s.id)
	}
	return nil
}

// createIncomingMessage constructs a new IncomingMessage with the given payload.
func (s *Session) createIncomingMessage(payload []byte) *IncomingMessage {
	return &IncomingMessage{
		Payload:   payload,
		Timestamp: time.Now(),
	}
}

// enqueueMessageWithMonitoring attempts to queue the message and monitors queue health.
func (s *Session) enqueueMessageWithMonitoring(msg *IncomingMessage) error {
	select {
	case s.incomingMessages <- msg:
		queueLen := len(s.incomingMessages)
		log.WithFields(logger.Fields{
			"at":          "i2cp.Session.enqueueMessageWithMonitoring",
			"sessionID":   s.id,
			"queueLen":    queueLen,
			"queueCap":    cap(s.incomingMessages),
			"payloadSize": len(msg.Payload),
		}).Debug("message_queued")
		s.checkQueueHighWaterMark()
		return nil
	default:
		return s.handleQueueFull()
	}
}

// checkQueueHighWaterMark logs a warning if the queue is filling up (>80% full).
func (s *Session) checkQueueHighWaterMark() {
	queueLen := len(s.incomingMessages)
	if queueLen > s.queueHighWaterMark*8/10 {
		log.WithFields(logger.Fields{
			"at":        "i2cp.Session.checkQueueHighWaterMark",
			"sessionID": s.id,
			"queue_len": queueLen,
			"queue_cap": cap(s.incomingMessages),
		}).Warn("Incoming message queue filling up")
	}
}

// handleQueueFull logs an error and returns an error when the incoming message queue is full.
func (s *Session) handleQueueFull() error {
	log.WithFields(logger.Fields{
		"at":        "i2cp.Session.handleQueueFull",
		"sessionID": s.id,
		"queue_cap": cap(s.incomingMessages),
	}).Error("Incoming message queue full")
	return oops.Errorf("incoming message queue full for session %d", s.id)
}

// QueueIncomingMessageWithID queues a message for delivery to the client.
// Note: The messageID parameter is currently unused and may be implemented in future versions
// for message tracking and correlation. Currently delegates to QueueIncomingMessage.
func (s *Session) QueueIncomingMessageWithID(messageID uint32, payload []byte) error {
	_ = messageID // unused parameter; may be used in future versions
	return s.QueueIncomingMessage(payload)
}

// ReceiveMessage blocks until a message is available or the session is stopped
// Returns nil, nil if the session is stopped
func (s *Session) ReceiveMessage() (*IncomingMessage, error) {
	select {
	case msg := <-s.incomingMessages:
		s.updateActivity()
		return msg, nil
	case <-s.stopCh:
		return nil, nil
	}
}

// Reconfigure updates the session configuration by merging new values with existing config.
// Only non-zero values from newConfig are applied, preserving existing values for zero fields.
// Note: Tunnel pools need to be recreated separately to apply tunnel configuration changes.
func (s *Session) Reconfigure(newConfig *SessionConfig) error {
	s.mu.Lock()

	if err := validateSessionActive(s.active, s.id); err != nil {
		s.mu.Unlock()
		return err
	}

	// Value copy of config before mutation so logConfigurationChanges sees the diff
	oldConfigCopy := *s.config
	mergeConfigUpdates(s.config, newConfig)
	logConfigurationChanges(s.id, &oldConfigCopy, s.config)

	// H601 FIX: If tunnel-related parameters changed, rebuild tunnel pools
	// to maintain state/config consistency. Must release lock before calling
	// StopTunnelPools (which acquires the same lock) to avoid deadlock.
	needsPoolRebuild := tunnelConfigChanged(&oldConfigCopy, s.config)
	s.mu.Unlock()
	if needsPoolRebuild {
		s.StopTunnelPools()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if needsPoolRebuild {
		// Note: Pool recreation must be triggered by the caller (e.g., session manager)
		// since this method does not have access to tunnel builder infrastructure.
		log.WithFields(logger.Fields{
			"at":        "i2cp.Session.Reconfigure",
			"sessionID": s.id,
		}).Info("tunnel_config_changed_pools_stopped_rebuild_required")
	}

	return nil
}

// validateSessionActive checks if the session is active before reconfiguration.
func validateSessionActive(active bool, sessionID uint16) error {
	if !active {
		return oops.Errorf("cannot reconfigure inactive session %d", sessionID)
	}
	return nil
}

// mergeConfigUpdates merges non-zero values from newConfig into existing config.
func mergeConfigUpdates(existing, newConfig *SessionConfig) {
	mergeTunnelParameters(existing, newConfig)
	mergeMessageParameters(existing, newConfig)
	mergeEncryptionParameters(existing, newConfig)
	mergeMetadataParameters(existing, newConfig)
}

// mergeTunnelParameters updates tunnel-related configuration fields.
// Uses ExplicitlySetFields to allow zero values (zero-hop tunnels).
func mergeTunnelParameters(existing, newConfig *SessionConfig) {
	if isExplicitlySet(newConfig, "InboundTunnelLength") || newConfig.InboundTunnelLength > 0 {
		existing.InboundTunnelLength = newConfig.InboundTunnelLength
	}
	if isExplicitlySet(newConfig, "OutboundTunnelLength") || newConfig.OutboundTunnelLength > 0 {
		existing.OutboundTunnelLength = newConfig.OutboundTunnelLength
	}
	if newConfig.InboundTunnelCount > 0 {
		existing.InboundTunnelCount = newConfig.InboundTunnelCount
	}
	if newConfig.OutboundTunnelCount > 0 {
		existing.OutboundTunnelCount = newConfig.OutboundTunnelCount
	}
	if newConfig.TunnelLifetime > 0 {
		existing.TunnelLifetime = newConfig.TunnelLifetime
	}
}

// isExplicitlySet checks whether a field was explicitly set in the session config.
func isExplicitlySet(config *SessionConfig, field string) bool {
	if config.ExplicitlySetFields == nil {
		return false
	}
	return config.ExplicitlySetFields[field]
}

// mergeMessageParameters updates message-related configuration fields.
func mergeMessageParameters(existing, newConfig *SessionConfig) {
	if newConfig.MessageTimeout > 0 {
		existing.MessageTimeout = newConfig.MessageTimeout
	}
	if newConfig.MessageQueueSize > 0 {
		existing.MessageQueueSize = newConfig.MessageQueueSize
	}
	if newConfig.MessageRateLimit > 0 {
		existing.MessageRateLimit = newConfig.MessageRateLimit
	}
	if newConfig.MessageRateBurstSize > 0 {
		existing.MessageRateBurstSize = newConfig.MessageRateBurstSize
	}
}

// mergeEncryptionParameters updates encryption-related configuration fields.
func mergeEncryptionParameters(existing, newConfig *SessionConfig) {
	if newConfig.LeaseSetExpiration > 0 {
		existing.LeaseSetExpiration = newConfig.LeaseSetExpiration
	}
	// UseEncryptedLeaseSet and BlindingSecret are set explicitly (allow false/nil)
	// Only update if explicitly provided
	if len(newConfig.BlindingSecret) > 0 {
		existing.BlindingSecret = newConfig.BlindingSecret
		existing.UseEncryptedLeaseSet = newConfig.UseEncryptedLeaseSet
	}
}

// mergeMetadataParameters updates metadata-related configuration fields.
func mergeMetadataParameters(existing, newConfig *SessionConfig) {
	if newConfig.Nickname != "" {
		existing.Nickname = newConfig.Nickname
	}
}

// tunnelConfigChanged checks whether tunnel-related configuration fields changed.
func tunnelConfigChanged(old, new *SessionConfig) bool {
	return old.InboundTunnelLength != new.InboundTunnelLength ||
		old.OutboundTunnelLength != new.OutboundTunnelLength ||
		old.InboundTunnelCount != new.InboundTunnelCount ||
		old.OutboundTunnelCount != new.OutboundTunnelCount ||
		old.TunnelLifetime != new.TunnelLifetime ||
		old.InboundLengthVariance != new.InboundLengthVariance ||
		old.OutboundLengthVariance != new.OutboundLengthVariance ||
		old.InboundBackupQuantity != new.InboundBackupQuantity ||
		old.OutboundBackupQuantity != new.OutboundBackupQuantity
}

// logConfigurationChanges logs the before and after state of tunnel configuration.
func logConfigurationChanges(sessionID uint16, oldConfig, newConfig *SessionConfig) {
	log.WithFields(logger.Fields{
		"at":                      "i2cp.Session.Reconfigure",
		"sessionID":               sessionID,
		"oldInboundTunnelLength":  oldConfig.InboundTunnelLength,
		"newInboundTunnelLength":  newConfig.InboundTunnelLength,
		"oldOutboundTunnelLength": oldConfig.OutboundTunnelLength,
		"newOutboundTunnelLength": newConfig.OutboundTunnelLength,
		"oldInboundTunnelCount":   oldConfig.InboundTunnelCount,
		"newInboundTunnelCount":   newConfig.InboundTunnelCount,
		"oldOutboundTunnelCount":  oldConfig.OutboundTunnelCount,
		"newOutboundTunnelCount":  newConfig.OutboundTunnelCount,
	}).Info("session_reconfigured")
}

// CreateLeaseSet generates a new LeaseSet2 for this session using active inbound tunnels.
// The LeaseSet2 contains leases from the inbound tunnel pool and is signed by the session's
// destination private signing key. Uses modern X25519 encryption keys. This method requires:
// - The session is active
// - The session has private keys (generated during session creation)
// - The inbound tunnel pool is set and contains at least one active tunnel
//
// Returns the serialized LeaseSet2 ready for publishing to the network database.
// The LeaseSet is also cached in the session for maintenance purposes.
func (s *Session) CreateLeaseSet() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.validateSessionState(); err != nil {
		return nil, err
	}

	tunnels, err := s.collectActiveTunnels()
	if err != nil {
		return nil, err
	}

	leases, err := s.buildLeasesFromTunnels(tunnels)
	if err != nil {
		return nil, err
	}

	encKey, err := s.prepareEncryptionKey()
	if err != nil {
		return nil, err
	}

	leaseSetBytes, err := s.assembleLeaseSet(leases, encKey)
	if err != nil {
		return nil, err
	}

	s.currentLeaseSet = leaseSetBytes
	s.leaseSetPublishedAt = time.Now()

	return leaseSetBytes, nil
}

// validateSessionState checks if the session is in a valid state for LeaseSet creation.
// Returns an error if the session is inactive or missing required components.
func (s *Session) validateSessionState() error {
	if !s.active {
		return oops.Errorf("session %d not active", s.id)
	}

	// A client-managed session holds only the client's public identity: the
	// router has no signing private key, so it cannot build a LeaseSet2. The
	// client publishes its own via CreateLeaseSet2. Refuse router-side
	// generation explicitly rather than dereferencing a nil signing key.
	// This is checked first because it is fundamental to the identity model,
	// independent of tunnel-pool state.
	if s.keys == nil || s.keys.SigningPrivateKey() == nil {
		return oops.Errorf("session %d is client-managed: router holds no signing key, client must publish LeaseSet2 via CreateLeaseSet2", s.id)
	}

	if s.inboundPool == nil {
		return oops.Errorf("session %d has no inbound tunnel pool", s.id)
	}

	if s.destination == nil {
		return oops.Errorf("session %d has no destination", s.id)
	}

	return nil
}

// collectActiveTunnels retrieves active tunnels from the inbound pool.
// Returns an error if no active tunnels are available.
func (s *Session) collectActiveTunnels() ([]*tunnel.TunnelState, error) {
	tunnels := s.inboundPool.GetActiveTunnels()
	if len(tunnels) == 0 {
		return nil, oops.Errorf("session %d has no active inbound tunnels", s.id)
	}
	return tunnels, nil
}

// buildLeasesFromTunnels creates Lease2 structures from active tunnel data.
// Each lease represents an inbound tunnel endpoint that can receive messages.
// Returns an error if no valid leases can be created from the provided tunnels.
func (s *Session) buildLeasesFromTunnels(tunnels []*tunnel.TunnelState) ([]lease.Lease2, error) {
	leases := make([]lease.Lease2, 0, len(tunnels))
	skippedCount := 0

	for _, tun := range tunnels {
		if tun == nil || tun.State != tunnel.TunnelReady {
			skippedCount++
			continue
		}

		if len(tun.Hops) == 0 {
			skippedCount++
			continue
		}

		l, err := s.createLeaseFromTunnel(tun)
		if err != nil {
			// Skip tunnels that would expire too soon instead of failing entirely
			// This can happen with old tunnels or very short tunnel lifetimes
			log.WithFields(logger.Fields{
				"at":        "i2cp.Session.buildLeasesFromTunnels",
				"sessionID": s.id,
				"tunnelID":  tun.ID,
				"error":     err.Error(),
			}).Debug("skipping_tunnel_lease_creation")
			skippedCount++
			continue
		}

		leases = append(leases, *l)
	}

	log.WithFields(logger.Fields{
		"at":           "i2cp.Session.buildLeasesFromTunnels",
		"sessionID":    s.id,
		"totalTunnels": len(tunnels),
		"validLeases":  len(leases),
		"skipped":      skippedCount,
	}).Debug("built_leases_from_tunnels")

	if len(leases) == 0 {
		return nil, oops.Errorf("session %d has no valid leases to publish", s.id)
	}

	return leases, nil
}

// createLeaseFromTunnel constructs a single Lease2 from tunnel metadata.
// Extracts the gateway router hash, tunnel ID, and calculates expiration time.
func (s *Session) createLeaseFromTunnel(tun *tunnel.TunnelState) (*lease.Lease2, error) {
	gatewayBytes := tun.Hops[0]

	var gateway data.Hash
	copy(gateway[:], gatewayBytes[:])

	tunnelID := uint32(tun.ID)
	expiration := tun.CreatedAt.Add(s.config.TunnelLifetime)

	// Validate lease expiration: must have meaningful time remaining
	// Use smaller of 30 seconds or 10% of tunnel lifetime to handle both
	// production (10 minute tunnels) and test scenarios (short tunnels)
	minValidity := leaseValidityMinFloor
	proportionalMin := s.config.TunnelLifetime / leaseValidityLifetimeDivisor
	if proportionalMin < minValidity {
		minValidity = proportionalMin
	}

	timeUntilExpiration := time.Until(expiration)
	if timeUntilExpiration < minValidity {
		return nil, oops.Errorf("lease would expire too soon (%v remaining, min %v required)",
			timeUntilExpiration.Round(time.Second), minValidity)
	}

	return lease.NewLease2(gateway, tunnelID, expiration)
}

// prepareEncryptionKey creates the EncryptionKey structure for LeaseSet2.
// Uses X25519 public key from the session's key store.
func (s *Session) prepareEncryptionKey() (lease_set2.EncryptionKey, error) {
	encryptionPublicKey, err := s.keys.EncryptionPublicKey()
	if err != nil {
		return lease_set2.EncryptionKey{}, oops.Errorf("failed to get encryption public key: %w", err)
	}

	return lease_set2.EncryptionKey{
		KeyType: key_certificate.KEYCERT_CRYPTO_X25519,
		KeyLen:  x25519KeySize,
		KeyData: encryptionPublicKey.Bytes(),
	}, nil
}

// stdlibSigningKey converts the session's SigningPrivateKey (which may be a
// go-i2p/crypto/ed25519.Ed25519PrivateKey) to a stdlib crypto/ed25519.PrivateKey.
// This is needed because common's ExtractEd25519PrivateKey type-switches on the
// stdlib type and doesn't recognise the crypto package's named wrapper type.
func (s *Session) stdlibSigningKey() (ed25519.PrivateKey, error) {
	key := s.keys.SigningPrivateKey()
	// Direct type assertion for Ed25519PrivateKey (underlying type is ed25519.PrivateKey)
	if k, ok := key.(*ed25519i2p.Ed25519PrivateKey); ok {
		return ed25519.PrivateKey(*k), nil
	}
	// Try interface with Bytes() as fallback
	if kb, ok := key.(interface{ Bytes() []byte }); ok {
		return ed25519.PrivateKey(kb.Bytes()), nil
	}
	return nil, oops.Errorf("cannot convert signing key of type %T to ed25519.PrivateKey", key)
}

// assembleLeaseSet constructs and serializes the final LeaseSet2 structure.
// Combines destination, leases, and encryption key into a signed LeaseSet2.
func (s *Session) assembleLeaseSet(leases []lease.Lease2, encKey lease_set2.EncryptionKey) ([]byte, error) {
	dest := *s.destination
	signingPrivateKey, err := s.stdlibSigningKey()
	if err != nil {
		return nil, oops.Errorf("failed to get signing key: %w", err)
	}

	published := uint32(time.Now().Unix())
	expiresOffset := uint16(s.config.TunnelLifetime.Seconds())

	ls2, err := lease_set2.NewLeaseSet2(
		dest,
		published,
		expiresOffset,
		0,
		nil,
		data.Mapping{},
		[]lease_set2.EncryptionKey{encKey},
		leases,
		signingPrivateKey,
	)
	if err != nil {
		return nil, oops.Errorf("failed to create LeaseSet2: %w", err)
	}

	leaseSetBytes, err := ls2.Bytes()
	if err != nil {
		return nil, oops.Errorf("failed to serialize LeaseSet2: %w", err)
	}

	return leaseSetBytes, nil
}

// CreateEncryptedLeaseSet generates an EncryptedLeaseSet from the session's active tunnels.
//
// EncryptedLeaseSet provides enhanced privacy by:
// - Blinding the destination (changes daily based on UTC date)
// - Encrypting the inner LeaseSet2 data
// - Using a cookie-based authentication scheme
//
// This method will:
// 1. Validate the destination supports EncryptedLeaseSet (Ed25519 only)
// 2. Derive/update the blinded destination (rotates daily at UTC midnight)
// 3. Collect active inbound tunnels
// 4. Build leases from tunnels
// 5. Create inner LeaseSet2
// 6. Encrypt inner LeaseSet2
// 7. Sign EncryptedLeaseSet with blinded signing key
//
// Returns serialized EncryptedLeaseSet bytes or error.
func (s *Session) CreateEncryptedLeaseSet() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.prepareEncryptedLeaseSetContext(); err != nil {
		return nil, err
	}

	leases, err := s.gatherActiveLeasesForEncryption()
	if err != nil {
		return nil, err
	}

	// One timestamp for the whole structure. A reader derives the inner-layer
	// keys from the EncryptedLeaseSet's published field, so encrypting under a
	// different second than the one recorded would produce a record nobody can
	// decrypt. Taking time.Now() once avoids a second boundary mid-flow.
	published := uint32(time.Now().Unix())

	encryptedData, cookie, err := s.buildEncryptedLeaseSetData(leases, published)
	if err != nil {
		return nil, err
	}

	return s.finalizeEncryptedLeaseSet(cookie, encryptedData, published)
}

// prepareEncryptedLeaseSetContext validates and prepares the session for EncryptedLeaseSet creation.
// This includes validating Ed25519 support and ensuring the blinded destination is current.
func (s *Session) prepareEncryptedLeaseSetContext() error {
	if err := s.validateEncryptedLeaseSetSupport(); err != nil {
		return err
	}

	return s.updateBlindedDestination()
}

// gatherActiveLeasesForEncryption collects and prepares active leases from the inbound tunnel pool.
// Returns lease structures ready for inclusion in the encrypted LeaseSet.
func (s *Session) gatherActiveLeasesForEncryption() ([]lease.Lease2, error) {
	tunnels, err := s.collectActiveTunnels()
	if err != nil {
		return nil, err
	}

	return s.buildLeasesFromTunnels(tunnels)
}

// buildEncryptedLeaseSetData creates and encrypts the inner LeaseSet2 data.
// Returns the encrypted data and the cookie used for encryption.
//
// published is the timestamp both the inner LeaseSet2 and the enclosing
// EncryptedLeaseSet are stamped with, and the value the inner encryption keys
// are derived from.
func (s *Session) buildEncryptedLeaseSetData(leases []lease.Lease2, published uint32) ([]byte, [32]byte, error) {
	innerLS2, err := s.createInnerLeaseSet2(leases, published)
	if err != nil {
		return nil, [32]byte{}, err
	}

	cookie, err := s.generateEncryptionCookie()
	if err != nil {
		return nil, [32]byte{}, err
	}

	encryptedData, err := s.encryptInnerLeaseSet(innerLS2, cookie, published)
	if err != nil {
		return nil, [32]byte{}, err
	}

	return encryptedData, cookie, nil
}

// finalizeEncryptedLeaseSet assembles and serializes the final EncryptedLeaseSet structure.
// Takes the encryption cookie and encrypted inner data, creates the EncryptedLeaseSet,
// and returns the serialized bytes ready for network publication.
func (s *Session) finalizeEncryptedLeaseSet(cookie [32]byte, encryptedData []byte, published uint32) ([]byte, error) {
	els, err := s.assembleEncryptedLeaseSet(cookie, encryptedData, published)
	if err != nil {
		return nil, err
	}

	elsBytes, err := els.Bytes()
	if err != nil {
		return nil, oops.Errorf("failed to serialize EncryptedLeaseSet: %w", err)
	}

	return elsBytes, nil
}

// SetEncryptedLeaseSetClientAuth restricts who may decrypt this session's
// EncryptedLeaseSet, implementing the spec's per-client authorization.
//
// By default an EncryptedLeaseSet is readable by anybody who knows the
// destination: the blinded record is public, and only the inner LeaseSet2 is
// encrypted, under a subcredential derived from the destination's signing public
// key. Per-client authorization goes further and encrypts a per-publication
// authCookie to each authorized client, so that only those clients can derive the
// Layer 2 key and read the leases at all.
//
// cfg.AuthType selects the scheme:
//   - ENCRYPTED_LEASESET_AUTH_TYPE_DH:  cfg.DHClientPublicKeys  (each client's cpk_i)
//   - ENCRYPTED_LEASESET_AUTH_TYPE_PSK: cfg.PSKClientKeys       (each client's psk_i)
//   - ENCRYPTED_LEASESET_AUTH_TYPE_NONE (or a nil cfg): back to the default,
//     readable by anyone who knows the destination.
//
// The key material arrives out-of-band. The spec is explicit that each client's
// key "each client generates and sends to the server via a secure out-of-band
// mechanism" (encryptedleaseset.rst §Per-client authorization), and I2CP defines
// no option or message to carry it to the server; BlindingInfo (type 42) is the
// reverse direction, a client telling the router about a *peer*. So this is set
// programmatically by the host application, the same way clientEncryptionKeys are
// supplied for CreateLeaseSet2.
//
// The list is validated and copied; it applies to the next LeaseSet regeneration.
// ReconfigureSession does not carry this setting, so it survives reconfiguration.
func (s *Session) SetEncryptedLeaseSetClientAuth(cfg *encrypted_leaseset.ClientAuthConfig) error {
	if cfg == nil || cfg.AuthType == encrypted_leaseset.ENCRYPTED_LEASESET_AUTH_TYPE_NONE {
		s.mu.Lock()
		s.encLSClientAuth = nil
		s.mu.Unlock()
		return nil
	}

	// Copy so a caller mutating its own slices afterwards cannot change what the
	// router publishes, and validate the copy with the same rules common applies
	// at encryption time.
	copied := &encrypted_leaseset.ClientAuthConfig{
		AuthType:           cfg.AuthType,
		DHClientPublicKeys: copyKeyList(cfg.DHClientPublicKeys),
		PSKClientKeys:      copyKeyList(cfg.PSKClientKeys),
	}
	if err := encrypted_leaseset.ValidateClientAuthConfig(copied); err != nil {
		return oops.Wrapf(err, "invalid EncryptedLeaseSet per-client authorization")
	}

	s.mu.Lock()
	s.encLSClientAuth = copied
	s.mu.Unlock()

	log.WithFields(logger.Fields{
		"at":        "i2cp.Session.SetEncryptedLeaseSetClientAuth",
		"sessionID": s.id,
		"authType":  copied.AuthType,
		"clients":   len(copied.DHClientPublicKeys) + len(copied.PSKClientKeys),
	}).Info("encrypted_leaseset_client_auth_configured")

	return nil
}

// EncryptedLeaseSetClientAuth returns a copy of the per-client authorization in
// effect for this session's EncryptedLeaseSet, or nil when the LeaseSet is
// readable by anyone who knows the destination.
func (s *Session) EncryptedLeaseSetClientAuth() *encrypted_leaseset.ClientAuthConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.encLSClientAuth == nil {
		return nil
	}
	return &encrypted_leaseset.ClientAuthConfig{
		AuthType:           s.encLSClientAuth.AuthType,
		DHClientPublicKeys: copyKeyList(s.encLSClientAuth.DHClientPublicKeys),
		PSKClientKeys:      copyKeyList(s.encLSClientAuth.PSKClientKeys),
	}
}

// copyKeyList deep-copies a list of fixed-size keys.
func copyKeyList(in [][]byte) [][]byte {
	if in == nil {
		return nil
	}
	out := make([][]byte, len(in))
	for i, k := range in {
		out[i] = make([]byte, len(k))
		copy(out[i], k)
	}
	return out
}

// validateEncryptedLeaseSetSupport ensures the destination supports EncryptedLeaseSet.
// Only Ed25519 (type 7) signatures are supported for destination blinding.
func (s *Session) validateEncryptedLeaseSetSupport() error {
	sigType := s.destination.KeyCertificate.SigningPublicKeyType()
	if sigType != key_certificate.KEYCERT_SIGN_ED25519 {
		return oops.Errorf("EncryptedLeaseSet requires Ed25519 signature type (type 7), got type %d", sigType)
	}
	return nil
}

// updateBlindedDestination derives or updates the blinded destination and its
// matching blinded signing private key.
// The blinded destination rotates daily at UTC midnight to prevent correlation.
//
// Both are derived in one call so the key pair cannot come from different
// alphas. The scalar is what signs the EncryptedLeaseSet (see
// assembleEncryptedLeaseSet); keeping it alongside the blinded destination is
// what makes the published record unlinkable from the destination.
func (s *Session) updateBlindedDestination() error {
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)

	// Check if we need to derive a new blinded destination
	// (first time, or date has changed since last blinding)
	if s.blindedDestination == nil || !s.lastBlindingDate.Equal(today) {
		// Ensure we have a blinding secret
		if err := s.ensureBlindingSecret(); err != nil {
			return err
		}

		signingKey, err := s.stdlibSigningKey()
		if err != nil {
			return oops.Errorf("failed to get signing key for blinding: %w", err)
		}

		// Derive blinded destination for today, with the blinded private key
		// that corresponds to it.
		blindedDest, blindedSigningKey, err := encrypted_leaseset.CreateBlindedDestinationWithPrivateKey(
			*s.destination,
			signingKey,
			s.blindingSecret,
			today,
		)
		if err != nil {
			return oops.Errorf("failed to create blinded destination: %w", err)
		}

		s.blindedDestination = &blindedDest
		s.blindedSigningKey = blindedSigningKey
		s.lastBlindingDate = today

		log.WithFields(logger.Fields{
			"at":        "i2cp.Session.updateBlindedDestination",
			"sessionID": s.id,
			"date":      today.Format("2006-01-02"),
		}).Debug("updated_blinded_destination")
	}

	return nil
}

// ensureBlindingSecret ensures a blinding secret exists.
// If configured, uses the provided secret; otherwise generates a random one.
func (s *Session) ensureBlindingSecret() error {
	if s.blindingSecret != nil {
		return nil // Already have a secret
	}

	// Use configured secret if provided
	if len(s.config.BlindingSecret) > 0 {
		s.blindingSecret = s.config.BlindingSecret
		return nil
	}

	// Generate random 32-byte secret
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return oops.Errorf("failed to generate random blinding secret: %w", err)
	}

	s.blindingSecret = secret
	log.WithFields(logger.Fields{
		"at":        "i2cp.Session.ensureBlindingSecret",
		"sessionID": s.id,
	}).Debug("generated_random_blinding_secret")

	return nil
}

// createInnerLeaseSet2 creates the inner LeaseSet2 that will be encrypted.
//
// published is supplied by the caller so the inner LeaseSet2 and the enclosing
// EncryptedLeaseSet carry the same timestamp; the spec expects the inner
// timestamp and expiration to match the top level.
//
// The inner LeaseSet2 is signed with the destination's own key, which is correct
// here: it is encrypted, and only parties that already know the destination can
// derive the subcredential to read it. The spec calls this "the unblinded
// leaseset ... signed by the unblinded ... signing private key as usual".
func (s *Session) createInnerLeaseSet2(leases []lease.Lease2, published uint32) (*lease_set2.LeaseSet2, error) {
	// Prepare encryption key
	encKey, err := s.prepareEncryptionKey()
	if err != nil {
		return nil, err
	}

	// Get signing private key from keystore, converting to stdlib ed25519.PrivateKey
	// for compatibility with common's ExtractEd25519PrivateKey type switch.
	signingPrivateKey, err := s.stdlibSigningKey()
	if err != nil {
		return nil, oops.Errorf("failed to get signing key: %w", err)
	}

	// Create LeaseSet2 (this will be the inner encrypted content)
	ls2, err := lease_set2.NewLeaseSet2(
		*s.destination,
		published,
		s.config.LeaseSetExpiration,
		0,   // flags
		nil, // no offline signature for inner LeaseSet2
		data.Mapping{},
		[]lease_set2.EncryptionKey{encKey},
		leases,
		signingPrivateKey,
	)
	if err != nil {
		return nil, oops.Errorf("failed to create inner LeaseSet2: %w", err)
	}

	return &ls2, nil
}

// generateEncryptionCookie generates a random 32-byte cookie for encryption.
func (s *Session) generateEncryptionCookie() ([32]byte, error) {
	var cookie [32]byte
	if _, err := rand.Read(cookie[:]); err != nil {
		return [32]byte{}, oops.Errorf("failed to generate encryption cookie: %w", err)
	}
	return cookie, nil
}

// encryptInnerLeaseSet encrypts the inner LeaseSet2 data.
//
// published must be the same timestamp the EncryptedLeaseSet is stamped with:
// the inner-layer keys are derived from it, and a reader recovers them from the
// published field of the structure it fetched.
func (s *Session) encryptInnerLeaseSet(ls2 *lease_set2.LeaseSet2, cookie [32]byte, published uint32) ([]byte, error) {
	// Get the unblinded destination's signing public key
	destSigningPubKey, err := s.destination.SigningPublicKey()
	if err != nil {
		return nil, oops.Errorf("failed to get destination signing public key: %w", err)
	}

	// Get the blinded destination's signing public key
	blindedSigningPubKey, err := s.blindedDestination.SigningPublicKey()
	if err != nil {
		return nil, oops.Errorf("failed to get blinded signing public key: %w", err)
	}

	// Derive subcredential per I2P spec (encryptedleaseset.rst §473-499):
	//   keydata       = A || stA || stA'
	//   credential    = SHA-256("credential" || keydata)
	//   subcredential = SHA-256("subcredential" || credential || blindedPubKey)
	subcredential := encrypted_leaseset.DeriveSubcredential(
		destSigningPubKey.Bytes(),
		uint16(s.destination.KeyCertificate.SigningPublicKeyType()),
		blindedSigningPubKey.Bytes(),
		uint16(s.blindedDestination.KeyCertificate.SigningPublicKeyType()),
	)

	// Encrypt inner LeaseSet2. With per-client authorization configured, the
	// Layer 1 flag marks the record per-client and the Layer 2 key is derived
	// from a fresh authCookie that is separately encrypted to each authorized
	// client, so only those clients can read the leases. A nil cfg is auth type
	// 0: readable by anyone who knows the destination.
	//
	// s.mu is already held by CreateEncryptedLeaseSet, so read the field
	// directly rather than through the locking accessor.
	authCfg := s.encLSClientAuth
	if authCfg != nil && authCfg.AuthType == encrypted_leaseset.ENCRYPTED_LEASESET_AUTH_TYPE_NONE {
		authCfg = nil
	}

	// A nil cfg takes the same path: common's buildLayer1AuthSection maps nil to
	// auth type 0, an empty auth block and a zero-length authCookie.
	encryptedData, err := encrypted_leaseset.EncryptInnerLeaseSet2WithAuth(ls2, subcredential, published, authCfg)
	if err != nil {
		return nil, oops.Errorf("failed to encrypt inner LeaseSet2: %w", err)
	}

	return encryptedData, nil
}

// assembleEncryptedLeaseSet assembles and signs the final EncryptedLeaseSet.
//
// Two properties make an EncryptedLeaseSet anonymous, and both are decided here:
//
//   - The cleartext blinded_public_key field carries the blinded SIGNING key A'.
//     KeysAndCert.PublicKey() returns the *receiving* (X25519) key, which the
//     blinded destination carries unchanged from the destination, so using it
//     here would publish the destination's own encryption key in cleartext.
//   - The outer signature is made with the blinded scalar a' at type 11
//     (Red25519/RedDSA). Signing with the destination's long-term key produces a
//     structure that fails verification against its own blinded key at a
//     spec-following floodfill and that any netdb reader can link back to the
//     destination.
//
// Spec: https://geti2p.net/spec/encryptedleaseset sections "Blinding
// Calculations" and "Signing".
func (s *Session) assembleEncryptedLeaseSet(cookie [32]byte, encryptedInnerData []byte, publishedTime uint32) (*encrypted_leaseset.EncryptedLeaseSet, error) {
	if s.blindedDestination == nil {
		return nil, oops.Errorf("session %d has no blinded destination: createEncryptedLeaseSet requires updateBlindedDestination", s.id)
	}

	// The blinded private key a' produced alongside the blinded destination in
	// updateBlindedDestination. common's constructor rejects a signing key that
	// does not correspond to the blinded public key being published, so a
	// missing or mismatched scalar fails here instead of silently publishing a
	// deanonymizing structure.
	if len(s.blindedSigningKey) == 0 {
		return nil, oops.Errorf("session %d has no blinded signing key", s.id)
	}

	// Create EncryptedLeaseSet
	// Note: Blinding is implicit from providing a blinded public key;
	// the new API only allows bit 0 (offline) and bit 1 (unpublished).
	var elsFlags uint16 = 0

	// The blinded destination's SIGNING public key (A', type 11) is the identity
	// this structure publishes, and the same value the NetDB lookup hash is
	// derived from. Not PublicKey(), which is the encryption key.
	blindedPubKey, err := s.blindedDestination.SigningPublicKey()
	if err != nil {
		return nil, oops.Errorf("failed to get blinded signing public key: %w", err)
	}
	blindedPubKeyBytes := blindedPubKey.Bytes()

	// Always RedDSA (11) for a blinded key; the blinded key certificate declares
	// it so this reads back the right value rather than hardcoding it.
	sigType := uint16(s.blindedDestination.KeyCertificate.SigningPublicKeyType())

	els, err := encrypted_leaseset.NewEncryptedLeaseSet(
		sigType,
		blindedPubKeyBytes,
		publishedTime,
		s.config.LeaseSetExpiration,
		elsFlags,
		nil, // no offline signature
		encryptedInnerData,
		s.blindedSigningKey,
	)
	if err != nil {
		return nil, oops.Errorf("failed to create EncryptedLeaseSet: %w", err)
	}

	log.WithFields(logger.Fields{
		"at":             "i2cp.Session.assembleEncryptedLeaseSet",
		"sessionID":      s.id,
		"published":      publishedTime,
		"expires_offset": s.config.LeaseSetExpiration,
		"inner_length":   len(encryptedInnerData),
	}).Debug("created_encrypted_leaseset")

	return els, nil
}

// Stop gracefully stops the session and cleans up resources
func (s *Session) Stop() {
	s.stopOnce.Do(func() {
		log.WithFields(logger.Fields{
			"at":        "i2cp.Session.Stop",
			"sessionID": s.id,
			"uptime":    time.Since(s.createdAt),
		}).Info("stopping_session")

		// Stop tunnel pools before closing the stop channel to ensure
		// maintenance goroutines don't leak.
		s.StopTunnelPools()

		s.mu.Lock()
		s.active = false
		queuedMessages := len(s.incomingMessages)
		s.mu.Unlock()

		close(s.stopCh)

		// Wait for maintenance goroutine to exit
		s.maintWg.Wait()

		s.closeGarlicSessions()
		if s.clientNetDB != nil {
			s.clientNetDB.Stop()
		}

		// Drain incoming message queue. Bound the drain by the channel
		// capacity so a producer racing with Stop (which observed
		// s.active == true before we cleared it) cannot make this loop
		// run indefinitely. Note: discarded is a best-effort count; a
		// late producer may still enqueue a message that is collected
		// by GC rather than this drain.
		discarded := 0
		drainBudget := cap(s.incomingMessages)
	drain:
		for i := 0; i <= drainBudget; i++ {
			select {
			case <-s.incomingMessages:
				discarded++
			default:
				break drain
			}
		}
		log.WithFields(logger.Fields{
			"at":                "i2cp.Session.Stop",
			"sessionID":         s.id,
			"queuedMessages":    queuedMessages,
			"discardedMessages": discarded,
		}).Info("session_stopped")
	})
}
