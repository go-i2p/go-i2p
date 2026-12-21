package tunnel

import (
	"bytes"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/crypto/tunnel"
	"github.com/go-i2p/logger"
)

// Participant represents an intermediate hop in an I2P tunnel.
// It receives encrypted tunnel messages, adds its own layer,
// and forwards them to the next hop.
//
// Design decisions:
// - Simple relay logic: encrypt and forward
// - Uses crypto/tunnel with ECIES-X25519-AEAD (ChaCha20/Poly1305)
// - Uses ECIES-X25519-AEAD (ChaCha20/Poly1305) for tunnel layer encryption
// - No message inspection (maintains tunnel privacy)
// - Stateless processing for better performance
// - Tracks creation time and expiration (tunnels typically last 10 minutes)
// - Tracks last activity to detect idle tunnels (protection against resource exhaustion attacks)
// - Thread-safe: lastActivity uses atomic operations with 5-second granularity
// - Stores next hop routing info (router identity and tunnel ID) for forwarding
type Participant struct {
	// tunnelID is this participant's tunnel ID (not used for processing,
	// but kept for logging and debugging)
	tunnelID TunnelID

	// encryption adds this hop's layer
	encryption tunnel.TunnelEncryptor

	// createdAt tracks when this participant tunnel was created
	createdAt time.Time

	// lifetime is how long this participant tunnel is valid (nanoseconds)
	// Typically 10 minutes for I2P tunnels
	// Uses atomic operations for thread-safe access
	lifetime atomic.Int64

	// lastActivity tracks when data was last processed through this tunnel (UnixNano)
	// Used to detect idle tunnels that may be part of a resource exhaustion attack
	// Uses atomic operations with 5-second granularity to reduce syscall overhead
	lastActivity atomic.Int64

	// idleTimeout is how long a tunnel can be idle before being dropped (nanoseconds)
	// Default is 2 minutes to mitigate attackers requesting excessive tunnels
	// Uses atomic operations for thread-safe access
	idleTimeout atomic.Int64

	// nextHopIdent is the router identity (hash) of the next hop for routing
	// May be nil if forwarding to an endpoint (tunnel ID 0)
	nextHopIdent common.Hash

	// nextHopTunnel is the tunnel ID at the next hop for routing (0 = direct to router)
	nextHopTunnel TunnelID

	// prevHopIdent is the router identity of the previous hop, learned from the
	// build record (the source that built this tunnel through us). When pinned,
	// a transit relay rejects tunnel records that arrive from any other peer:
	// the previous hop is the only router that holds the layer key and may feed
	// this tunnel. Without pinning, any peer that learns the tunnel ID can inject
	// records. Guarded by prevHopMu; zero value means "not pinned" (accept any
	// source), so a participant built without source attribution is unchanged.
	prevHopIdent  common.Hash
	prevHopPinned bool
	prevHopMu     sync.RWMutex

	// ivHistory is the per-tunnel IV-bloom (duplicate-delivery suppression)
	// mandated by the I2P Tunnel-Implementation spec, Participant Processing.
	// A 256-entry table indexed by the first IV byte; each slot holds the last
	// 16-byte IV seen in that bucket. A record whose IV equals the stored IV for
	// its bucket is a duplicate and is dropped. For random IVs this is exact;
	// it degrades to a probabilistic bloom (may miss a duplicate whose bucket
	// was overwritten) — acceptable for a DoS mitigation. Without it, a previous
	// hop can replay the same record indefinitely and every downstream hop
	// re-processes it (the duplicate-delivery DoS primitive).
	//
	// Guarded by ivHistoryMu: a participant can process records concurrently.
	ivHistory   [256][TunnelIVSize]byte
	ivHistoryMu sync.Mutex
	// ivHistorySeeded tracks whether each bucket holds a real IV (vs the zero
	// value), so an all-zero IV on the wire is not falsely rejected on first use.
	ivHistorySeeded [256]bool
	// duplicateIVs counts records dropped by the IV-bloom, for observability.
	duplicateIVs atomic.Uint64

	// failed marks a transit tunnel whose forwarding has definitively failed —
	// e.g. its next-hop RouterInfo can no longer be resolved. Once set, the
	// relay drops subsequent records for this tunnel silently (rather than
	// re-attempting and logging an error per packet) and treats the tunnel as
	// expired so the manager's cleanup loop tears it down. This bounds a
	// persistent next-hop failure to a single logged error per tunnel instead
	// of one per arriving record.
	failed atomic.Bool

	// gateway is set when this hop is the tunnel's inbound gateway, and
	// endpoint when it is the outbound endpoint. Both are nil in between.
	gateway  *Gateway
	endpoint *Endpoint
}

var (
	// ErrNilParticipantDecryption is returned when participant decryption is nil.
	ErrNilParticipantDecryption = errors.New("participant decryption cannot be nil")

	// ErrInvalidParticipantData is returned when tunnel data is malformed
	ErrInvalidParticipantData = errors.New("invalid participant tunnel data")

	// ErrDuplicateTunnelRecord is returned when a transit record's IV was
	// already seen on this tunnel (IV-bloom duplicate-delivery suppression).
	// The caller should drop the record silently; it is not a protocol error.
	ErrDuplicateTunnelRecord = errors.New("duplicate tunnel record (IV-bloom)")

	// ErrWrongPrevHop is returned when a transit record arrives from a peer other
	// than the tunnel's pinned previous hop (previous-hop pinning). The caller
	// should drop the record; only the previous hop holds the layer key.
	ErrWrongPrevHop = errors.New("transit record from wrong previous hop")

	// ErrNotGateway is returned when wrapping messages at a hop that is not an
	// inbound gateway.
	ErrNotGateway = errors.New("participant is not an inbound gateway")

	// ErrNotEndpoint is returned when delivering messages at a hop that is not an
	// outbound endpoint.
	ErrNotEndpoint = errors.New("participant is not an outbound endpoint")
)

// isDuplicateIV implements the per-tunnel IV-bloom: a 256-entry table indexed by
// the first IV byte, each slot holding the last full IV seen in that bucket. It
// returns true (and does not record) when the IV matches the stored IV for its
// bucket — a duplicate. Otherwise it records the IV and returns false. For random
// IVs this is exact; for adversarial IVs it degrades to a probabilistic bloom
// (a duplicate whose bucket was overwritten by a different IV is missed), which
// is acceptable for a DoS mitigation and matches the spec's "bloom" wording.
//
// Thread-safe: a participant can process records from concurrent readers.
func (p *Participant) isDuplicateIV(iv []byte) bool {
	if len(iv) != TunnelIVSize {
		return false
	}
	bucket := iv[0]

	p.ivHistoryMu.Lock()
	defer p.ivHistoryMu.Unlock()

	if p.ivHistorySeeded[bucket] && bytes.Equal(p.ivHistory[bucket][:], iv) {
		p.duplicateIVs.Add(1)
		return true
	}
	copy(p.ivHistory[bucket][:], iv)
	p.ivHistorySeeded[bucket] = true
	return false
}

// DuplicateIVCount returns how many records this participant has dropped via the
// IV-bloom. Exposed for observability and tests.
func (p *Participant) DuplicateIVCount() uint64 {
	return p.duplicateIVs.Load()
}

// PinPrevHop records the previous-hop router identity learned from the build
// record (the router that built this tunnel through us). Once pinned,
// VerifySource rejects transit records arriving from any other peer. A zero
// hash leaves the participant unpinned (any source accepted), preserving prior
// behavior when source attribution is unavailable.
func (p *Participant) PinPrevHop(prevHop common.Hash) {
	if prevHop == (common.Hash{}) {
		return
	}
	p.prevHopMu.Lock()
	defer p.prevHopMu.Unlock()
	p.prevHopIdent = prevHop
	p.prevHopPinned = true
}

// VerifySource enforces previous-hop pinning: when the participant is pinned, a
// transit record must arrive from the pinned previous hop — the only router that
// holds the layer key and may legitimately feed this tunnel. Returns
// ErrWrongPrevHop when a non-zero source disagrees with the pinned identity.
// Unpinned participants and a zero (unknown) source are accepted, so this is a
// strict tightening only where the build record supplied a prev-hop identity.
func (p *Participant) VerifySource(source common.Hash) error {
	p.prevHopMu.RLock()
	pinned := p.prevHopPinned
	pinnedIdent := p.prevHopIdent
	p.prevHopMu.RUnlock()

	if !pinned || source == (common.Hash{}) {
		return nil
	}
	if source != pinnedIdent {
		return ErrWrongPrevHop
	}
	return nil
}

// DefaultIdleTimeout is the default duration after which an idle tunnel is dropped.
// This helps mitigate resource exhaustion attacks where attackers request
// excessive tunnels but send no data through them.
const DefaultIdleTimeout = 2 * time.Minute

// activityTimestampGranularitySec is the granularity for lastActivity timestamp updates (in seconds).
// Timestamps are only updated if at least this many seconds have passed since the last update.
// This reduces time.Now() syscall overhead from 50+/sec to <1/sec per tunnel.
// Can be overridden in tests to 0 for immediate updates.
var activityTimestampGranularitySec int64 = 5

// NewParticipant creates a new tunnel participant.
//
// Parameters:
// - tunnelID: the tunnel ID for this participant hop
// - encryption: the tunnel encryption object holding this hop's layer
//
// Returns an error if encryption is nil.
//
// The participant is created with a default lifetime of 10 minutes (standard I2P tunnel lifetime)
// and an idle timeout of 2 minutes to protect against resource exhaustion attacks.
func NewParticipant(tunnelID TunnelID, encryption tunnel.TunnelEncryptor) (*Participant, error) {
	if encryption == nil {
		return nil, ErrNilParticipantDecryption
	}

	now := time.Now()
	p := &Participant{
		tunnelID:   tunnelID,
		encryption: encryption,
		createdAt:  now,
	}
	// Initialize atomic fields
	p.lifetime.Store(int64(defaultParticipantLifetime))
	// Initialize lastActivity atomically to creation time (UnixNano)
	p.lastActivity.Store(now.UnixNano())
	// Initialize idleTimeout atomically (nanoseconds)
	p.idleTimeout.Store(int64(DefaultIdleTimeout))

	log.WithFields(logger.Fields{
		"at":           "NewParticipant",
		"reason":       "relay_tunnel_created",
		"tunnel_id":    tunnelID,
		"idle_timeout": DefaultIdleTimeout,
	}).Debug("created tunnel participant")
	return p, nil
}

// NewParticipantWithNextHop creates a new tunnel participant with next hop routing information.
// This is used during tunnel build when we accept a transit tunnel and need to store
// where to forward messages to.
//
// Parameters:
// - tunnelID: the tunnel ID for this participant hop
// - encryption: the tunnel encryption object holding this hop's layer
// - nextHopIdent: the router hash of the next hop (may be empty if endpoint)
// - nextHopTunnel: the tunnel ID at the next hop (0 if direct to router)
//
// Returns an error if encryption is nil.
func NewParticipantWithNextHop(tunnelID TunnelID, encryption tunnel.TunnelEncryptor, nextHopIdent common.Hash, nextHopTunnel TunnelID) (*Participant, error) {
	p, err := NewParticipant(tunnelID, encryption)
	if err != nil {
		return nil, err
	}
	p.nextHopIdent = nextHopIdent
	p.nextHopTunnel = nextHopTunnel
	return p, nil
}

// NextHopIdent returns the router identity of the next hop for routing.
// When this router relays a build request onward, it addresses the next
// hop in the tunnel chain by this identity hash.
func (p *Participant) NextHopIdent() common.Hash {
	return p.nextHopIdent
}

// NextHopTunnel returns the tunnel ID at the next hop for routing.
// The participant stores the tunnel ID the requester expects at the next
// hop so it can verify and forward the build request correctly.
func (p *Participant) NextHopTunnel() TunnelID {
	return p.nextHopTunnel
}

// Process handles an incoming encrypted tunnel message.
//
// This function implements the core participant functionality:
// 1. Validate the tunnel message format
// 2. Add this hop's encryption layer
// 3. Extract the next hop tunnel ID
// 4. Return the message ready for forwarding
//
// Parameters:
// - encryptedData: the 1028-byte encrypted tunnel message
//
// Returns:
// - nextHopID: the tunnel ID for the next hop
// - processedData: the message with this hop's layer added
// - error: any processing error
//
// Design notes:
//   - This is a stateless operation - no state is maintained between messages
//   - The participant doesn't inspect message contents (privacy by design)
//   - The tunnel ID in the message header specifies the next hop, not this hop
//   - All 1028 bytes are returned
//   - Every hop encrypts, in both directions. The tunnel's creator is the one that
//     decrypts: in advance for outbound tunnels, on receipt for inbound ones.
func (p *Participant) Process(encryptedData []byte) (nextHopID TunnelID, processedData []byte, err error) {
	p.touch()

	// Validate input size
	if len(encryptedData) != TunnelMessageSize {
		log.WithFields(logger.Fields{
			"at":           "(Participant) Process",
			"reason":       "invalid_message_size",
			"size":         len(encryptedData),
			"expected_min": TunnelMessageSize,
		}).Error("invalid tunnel message size")
		return 0, nil, ErrInvalidParticipantData
	}

	processed, err := p.encryption.Encrypt(encryptedData)
	if err != nil {
		log.WithFields(logger.Fields{
			"at":     "(Participant) Process",
			"reason": "encryption_failed",
			"error":  err.Error(),
		}).Error("failed to encrypt tunnel layer")
		return 0, nil, err
	}

	// Validate processed size
	if len(processed) < TunnelIDSize {
		log.WithFields(logger.Fields{
			"at":           "(Participant) Process",
			"reason":       "truncated_data",
			"size":         len(processed),
			"expected_min": TunnelIDSize,
		}).Error("processed data too small for tunnel ID")
		return 0, nil, ErrInvalidParticipantData
	}

	// IV-bloom duplicate-delivery suppression (I2P Tunnel-Implementation spec,
	// Participant Processing). The processed record carries the 16-byte IV at
	// bytes 4..19. A record whose IV was already seen on this tunnel is a
	// duplicate and is dropped before forwarding, so a previous hop cannot
	// replay one record indefinitely and make every downstream hop re-process it.
	if len(processed) >= TunnelIDSize+TunnelIVSize {
		iv := processed[TunnelIDSize : TunnelIDSize+TunnelIVSize]
		if p.isDuplicateIV(iv) {
			log.WithFields(logger.Fields{
				"at":        "(Participant) Process",
				"reason":    "duplicate_iv",
				"tunnel_id": p.tunnelID,
			}).Debug("dropped duplicate tunnel record (IV-bloom)")
			return 0, nil, ErrDuplicateTunnelRecord
		}
	}

	// Use the next hop tunnel ID from the build record, not from the payload.
	// Per I2P Tunnel Message spec, the cleartext 4-byte ID in a transit message is
	// the ID of the next hop, and the participant learned that value from its own
	// build record, so the build record is the authoritative source. The processed
	// record does carry the same ID at bytes 0..3 as unauthenticated framing, but
	// trusting it would let a previous hop redirect the message by rewriting a
	// cleartext field.
	nextHopID = p.nextHopTunnel

	log.WithFields(map[string]interface{}{
		"tunnel_id":   p.tunnelID,
		"next_hop_id": nextHopID,
	}).Debug("Participant processed tunnel message")

	return nextHopID, processed, nil
}

// touch updates the last activity timestamp to track tunnel usage.
// It only updates if >= activityTimestampGranularitySec seconds have passed.
func (p *Participant) touch() {
	nowNano := time.Now().UnixNano()
	lastNano := p.lastActivity.Load()
	if (nowNano-lastNano)/1e9 >= activityTimestampGranularitySec {
		// Use CompareAndSwap to handle concurrent updates without mutex
		p.lastActivity.CompareAndSwap(lastNano, nowNano)
	}
}

// IsGateway reports whether this hop is the tunnel's inbound gateway.
func (p *Participant) IsGateway() bool {
	return p.gateway != nil
}

// IsEndpoint reports whether this hop is the tunnel's outbound endpoint.
func (p *Participant) IsEndpoint() bool {
	return p.endpoint != nil
}

// Wrap splits an I2NP message into encrypted tunnel messages for the next hop.
// Only valid for an inbound gateway.
func (p *Participant) Wrap(msgBytes []byte) ([][]byte, error) {
	if p.gateway == nil {
		return nil, ErrNotGateway
	}
	p.touch()
	records, err := p.gateway.SendWithDelivery(msgBytes, LocalDelivery())
	if err != nil {
		return nil, err
	}
	for i := range records {
		if records[i], err = p.encryption.Encrypt(records[i]); err != nil {
			return nil, err
		}
	}
	return records, nil
}

// Deliver unpacks a processed tunnel message and hands on the messages in it.
// Only valid for an outbound endpoint.
func (p *Participant) Deliver(processed []byte) error {
	if p.endpoint == nil {
		return ErrNotEndpoint
	}
	return p.endpoint.Receive(processed)
}

// stop releases the endpoint's background cleanup, if there is one.
func (p *Participant) stop() {
	if p.endpoint != nil {
		p.endpoint.Stop()
	}
}

// TunnelID returns this participant's tunnel ID.
// This is the receive tunnel ID the participant uses to accept messages
// from the previous hop in the chain.
func (p *Participant) TunnelID() TunnelID {
	return p.tunnelID
}

// IsExpired checks if this participant tunnel has expired.
// Returns true if the current time is past createdAt + lifetime.
//
// Parameters:
// - now: the current time to check against
// Returns true if the current time is past createdAt + lifetime.
//
// This is used by the tunnel manager to clean up expired participants.
// Thread-safe: uses atomic load for lifetime.
func (p *Participant) IsExpired(now time.Time) bool {
	// A failed transit tunnel is treated as expired so the manager's cleanup
	// loop tears it down promptly; there is no point keeping a tunnel that can
	// no longer forward.
	if p.failed.Load() {
		return true
	}
	lifetime := time.Duration(p.lifetime.Load())
	expirationTime := p.createdAt.Add(lifetime)
	return now.After(expirationTime)
}

// MarkFailed records that this transit tunnel can no longer forward (e.g. its
// next-hop RouterInfo is unresolvable). The relay uses this to drop subsequent
// records silently and to let the manager expire the tunnel, so a persistent
// failure is logged once rather than per packet. Idempotent and thread-safe.
func (p *Participant) MarkFailed() {
	p.failed.Store(true)
}

// IsFailed reports whether this transit tunnel has been marked failed. When
// true, the relay should drop incoming records for this tunnel without
// re-attempting forwarding or logging an error.
func (p *Participant) IsFailed() bool {
	return p.failed.Load()
}

// SetLifetime updates the lifetime for this participant tunnel.
// This allows customization beyond the default 10 minutes if needed.
// Thread-safe: uses atomic store.
func (p *Participant) SetLifetime(lifetime time.Duration) {
	p.lifetime.Store(int64(lifetime))
}

// CreatedAt returns when this participant tunnel was created.
// The manager uses this to enforce the tunnel lifetime and expire stale
// participants.
func (p *Participant) CreatedAt() time.Time {
	return p.createdAt
}

// LastActivity returns when data was last processed through this tunnel.
// Thread-safe: uses atomic load with 5-second granularity.
func (p *Participant) LastActivity() time.Time {
	return time.Unix(0, p.lastActivity.Load())
}

// IsIdle checks if this participant tunnel has been idle for too long.
// Returns true if no data has been processed within the idle timeout period.
// This helps detect tunnels that may be part of a resource exhaustion attack
// where attackers request excessive tunnels but send no data through them.
// Thread-safe: uses atomic load with 5-second granularity.
//
// Parameters:
// - now: the current time to check against
//
// This is used by the tunnel manager to clean up idle participants.
func (p *Participant) IsIdle(now time.Time) bool {
	lastActivity := time.Unix(0, p.lastActivity.Load())
	idleTimeout := time.Duration(p.idleTimeout.Load())
	return now.Sub(lastActivity) > idleTimeout
}

// SetIdleTimeout updates the idle timeout for this participant tunnel.
// This allows customization beyond the default 2 minutes if needed.
// Thread-safe: uses atomic store.
func (p *Participant) SetIdleTimeout(timeout time.Duration) {
	p.idleTimeout.Store(int64(timeout))
}
