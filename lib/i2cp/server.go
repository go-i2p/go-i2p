package i2cp

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/destination"
	"github.com/go-i2p/common/encrypted_leaseset"
	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/go-i2p/go-i2p/lib/naming"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
	"golang.org/x/time/rate"
)

// errClientDisconnected is a sentinel error returned by handleDisconnect to
// signal that the client has gracefully disconnected and the connection loop
// should terminate without logging a spurious read-error.
var errClientDisconnected = errors.New("client disconnected")

// errUnsupportedMessageType is returned when a client sends a message type this
// router does not implement.
//
// i2cp.rst:228-229: "Clients and routers should not send messages that are
// unsupported by the other side, as they generally disconnect the session upon
// reception of an unsupported message." The connection loop treats this sentinel
// as terminal, so the socket is closed instead of the message being logged and
// skipped.
var errUnsupportedMessageType = errors.New("unsupported message type")

// errCloseAfterResponse asks the connection loop to write the response the
// handler returned and then close the socket. DestroySession uses it: per
// i2cp.rst:802-804 the router never replies SessionStatus(Destroyed), it sends
// a DisconnectMessage when no sessions are left on the connection, and per
// i2cp.rst:828-829 "The socket will be closed shortly."
var errCloseAfterResponse = errors.New("close connection after response")

// shouldCloseConnection reports whether a handler error is terminal for the
// client connection. errClientDisconnected is the graceful client-initiated
// close; errUnsupportedMessageType is the router-side close mandated by
// i2cp.rst:228-229 for a message type the router does not support.
func shouldCloseConnection(err error) bool {
	return errors.Is(err, errClientDisconnected) ||
		errors.Is(err, errUnsupportedMessageType) ||
		errors.Is(err, errCloseAfterResponse)
}

// HostnameResolver resolves .i2p hostnames to their binary Destination representation.
// Implementations may use an address book file, naming service, or subscription list.
type HostnameResolver interface {
	// ResolveHostname resolves an I2P hostname (e.g., "forum.i2p") to the raw
	// Destination bytes. Returns the destination bytes and nil on success,
	// or nil and an error if the hostname cannot be resolved.
	ResolveHostname(hostname string) ([]byte, error)
}

// ServerConfig holds configuration for the I2CP server
type ServerConfig struct {
	// Address to listen on (e.g., "localhost:7654" or "/tmp/i2cp.sock" for Unix socket)
	ListenAddr string

	// Network type: "tcp" or "unix"
	Network string

	// Maximum number of concurrent sessions
	MaxSessions int

	// ReadTimeout is the maximum duration for reading requests from clients.
	// It bounds the idle gap between messages (the header wait), not the
	// bytes of a single message. The per-message byte read is bounded
	// separately by MessageReadTimeout (30s) to prevent slow-send attacks.
	//
	// Zero means no idle timeout is enforced (idle clients are never
	// disconnected for inactivity). Default: 0 (disabled).
	//
	// To enable idle enforcement, set a value large enough that a legitimate
	// client cannot trigger it while idle between messages — for example
	// 5 minutes. A value as low as the previous 60-second default would kill
	// normal long-lived I2CP client connections that sit idle after the
	// GetDate/SetDate exchange.
	ReadTimeout time.Duration

	// WriteTimeout is the maximum duration for a single write to a client
	// connection. A positive value is honored exactly (GI-I2CP-008). Zero or
	// negative means "unset", in which case a bounded 5-minute fallback
	// (minimumWriteTimeout) is used so a stalled client cannot block a writer
	// indefinitely while holding the per-connection write mutex.
	// Default: 30 seconds
	WriteTimeout time.Duration

	// SessionTimeout is how long idle sessions stay alive before being closed
	// Zero means no timeout (sessions persist until explicit disconnect). Default: 0
	SessionTimeout time.Duration

	// LeaseSet publisher for distributing LeaseSets to the network (optional)
	// If nil, sessions will function but won't publish to the network
	LeaseSetPublisher LeaseSetPublisher

	// AllowInsecureCleartextAuth acknowledges unsafe operation when binding
	// authenticated I2CP over non-loopback cleartext TCP.
	AllowInsecureCleartextAuth bool
}

// DefaultServerConfig returns a ServerConfig with sensible defaults.
// This function delegates to config.DefaultI2CPConfig for consistency,
// ensuring a single source of truth for I2CP defaults.
func DefaultServerConfig() *ServerConfig {
	return &ServerConfig{
		ListenAddr:                 config.DefaultI2CPConfig.Address,
		Network:                    config.DefaultI2CPConfig.Network,
		MaxSessions:                config.DefaultI2CPConfig.MaxSessions,
		ReadTimeout:                defaultServerReadTimeout,
		WriteTimeout:               defaultServerWriteTimeout,
		SessionTimeout:             defaultServerSessionTimeout,
		AllowInsecureCleartextAuth: config.DefaultI2CPConfig.AllowInsecureCleartextAuth,
	}
}

// connectionState tracks per-connection rate limiting and authentication state
type connectionState struct {
	conn              net.Conn
	lastResetTime     time.Time // L-NEW-4: tracks when counters were last zeroed (wall-clock epoch)
	messageCount      int
	bytesRead         uint64
	hostLookupLimiter *rate.Limiter
	authenticated     atomic.Bool // true if this connection has been authenticated (or auth not required)
}

// Server is an I2CP protocol server that accepts client connections
type Server struct {
	config  *ServerConfig
	manager *SessionManager

	listener net.Listener

	// Message routing
	messageRouter *MessageRouter

	// Destination resolution
	destinationResolver interface {
		ResolveDestination(destHash common.Hash) ([32]byte, error)
	}

	// NetDB access for HostLookup queries
	netdb interface {
		GetLeaseSetBytes(hash common.Hash) ([]byte, error)
	}

	// HostnameResolver resolves .i2p hostnames to Destination bytes.
	// If nil, hostname lookups return HostReplyFailure (not implemented).
	// Implementations may use an address book, naming service, or subscription list.
	hostnameResolver HostnameResolver

	// BandwidthLimitsProvider supplies configured bandwidth limits (bytes/sec).
	// If nil, the server falls back to a conservative default.
	bandwidthProvider interface {
		GetBandwidthLimits() (inbound, outbound uint32)
	}

	// Optional authentication for I2CP connections.
	// When set, clients must provide valid credentials via GetDate options
	// before session-mutating operations (CreateSession, etc.) are allowed.
	authenticator Authenticator

	// Tunnel infrastructure for session tunnel pool initialization
	tunnelBuilder tunnel.BuilderInterface
	peerSelector  tunnel.PeerSelector
	routerHash    common.Hash
	hasRouterHash bool

	// Connection tracking for message delivery
	mu           sync.RWMutex
	running      bool
	sessionConns map[uint16]net.Conn // Session ID -> active connection

	// Per-connection write serialization to prevent concurrent writes
	// from corrupting the I2CP wire stream
	connWriteMu map[uint16]*sync.Mutex // Session ID -> write mutex

	// Connection-level rate limiting to prevent abuse before session creation
	connMutex  sync.RWMutex
	connStates map[net.Conn]*connectionState

	// Active TCP connection counter (separate from session count).
	// Prevents resource exhaustion from unauthenticated TCP connections
	// that haven't created sessions yet.
	activeConnCount atomic.Int32

	// LeaseSet publishing
	leaseSetPublisher LeaseSetPublisher

	// blindingAdvice records BlindingInfo (type 42) messages received per
	// session, keyed by the blinded peer destination hash. BlindingInfo is the
	// client's advice that a destination it will send to is blinded ("b33"),
	// together with the optional per-client decryption key and lookup password
	// the client holds. The router stores it so blinded-destination resolution
	// can use the secret/private key without the client re-sending it.
	blindingAdvice map[common.Hash]*BlindingInfoPayload

	// Message ID generation for status tracking
	nextMessageID atomic.Uint32

	// sessionTunnelWaitTimeouts counts sessions whose tunnel monitor gave up
	// after the 2-minute wait without the pools becoming ready. Named after the
	// metric the issue asked for (i2cp.session.tunnel_wait_timeout). Monotonic
	// for the life of the server; see [Server.GetSessionTunnelWaitTimeouts].
	sessionTunnelWaitTimeouts atomic.Uint64

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// GetSessionManager returns the underlying SessionManager.
// This is used by the Router to wire InboundMessageHandler for tunnel-to-session delivery.
func (s *Server) GetSessionManager() *SessionManager {
	return s.manager
}

// isLoopbackAddr checks if the given address is a loopback address.
// Helper to detect non-loopback I2CP deployments for config warning.
// Returns true for Unix sockets (always local), "localhost", "127.0.0.1", "::1", etc.
func isLoopbackAddr(addr, network string) bool {
	// Unix sockets are always local
	if network == "unix" {
		return true
	}

	// Parse TCP address
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// Handle addr without port (e.g., "localhost" instead of "localhost:7654")
		host = addr
	}

	// Check common loopback names
	if host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "" {
		return true
	}

	// Check if parsed IP is loopback
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return true
	}

	return false
}

// firstMessageID keeps message IDs apart from the nonces of clients, which mostly
// count from 1. Older versions of go-streaming take one for the other, and then
// don't resend a lost packet.
const firstMessageID = 1 << 30

// NewServer creates a new I2CP server
func NewServer(config *ServerConfig) (*Server, error) {
	if config == nil {
		config = DefaultServerConfig()
	}

	log.WithFields(logger.Fields{
		"at":          "i2cp.NewServer",
		"network":     config.Network,
		"listenAddr":  config.ListenAddr,
		"maxSessions": config.MaxSessions,
	}).Info("creating_i2cp_server")

	// Warn if I2CP is bound to a non-loopback address
	// Message IDs are sequential and predictable; this is acceptable
	// for local interface (default), but should be flagged for non-loopback deployment.
	if !isLoopbackAddr(config.ListenAddr, config.Network) {
		log.WithFields(logger.Fields{
			"at":       "i2cp.NewServer",
			"network":  config.Network,
			"address":  config.ListenAddr,
			"severity": "INFO",
			"note":     "I2CP message delivery IDs are sequential and predictable; safe only for local clients",
		}).Warn("i2cp_listening_on_non_loopback_address")
	}

	ctx, cancel := context.WithCancel(context.Background())

	// Initialize default hostname resolver using embedded hosts.txt.
	// This provides out-of-box hostname resolution for common .i2p addresses.
	// Callers can override via SetHostnameResolver() if a different resolver is needed.
	var hostnameResolver HostnameResolver
	if resolver, err := naming.NewHostsTxtResolver(); err == nil {
		hostnameResolver = resolver
		log.WithFields(logger.Fields{
			"at":    "i2cp.NewServer",
			"hosts": resolver.Size(),
		}).Debug("default_hostname_resolver_initialized")
	} else {
		log.WithFields(logger.Fields{
			"at":    "i2cp.NewServer",
			"error": err.Error(),
		}).Warn("failed_to_initialize_default_hostname_resolver")
	}

	server := &Server{
		config:            config,
		manager:           NewSessionManager(),
		sessionConns:      make(map[uint16]net.Conn),
		connWriteMu:       make(map[uint16]*sync.Mutex),
		connStates:        make(map[net.Conn]*connectionState),
		blindingAdvice:    make(map[common.Hash]*BlindingInfoPayload),
		leaseSetPublisher: config.LeaseSetPublisher,
		hostnameResolver:  hostnameResolver,
		ctx:               ctx,
		cancel:            cancel,
	}
	server.nextMessageID.Store(firstMessageID)
	return server, nil
}

// createAndSecureListener opens the network listener and, for Unix sockets,
// applies restrictive file permissions. Returns an error if either step fails.
// Note: On Windows, os.Chmod(path, 0o600) does not enforce POSIX-style
// permission bits; NTFS uses ACLs instead. Unix sockets on Windows (supported
// since Windows 10 1809) will be created with default inherited ACLs from the
// parent directory, which may not provide equivalent protection to POSIX 0o600.
func (s *Server) createAndSecureListener() (net.Listener, error) {
	listener, err := net.Listen(s.config.Network, s.config.ListenAddr)
	if err != nil {
		return nil, oops.Errorf("failed to listen on %s: %w", s.config.ListenAddr, err)
	}
	if s.config.Network == "unix" && s.config.ListenAddr != "" {
		if chmodErr := os.Chmod(s.config.ListenAddr, 0o600); chmodErr != nil {
			_ = listener.Close()
			return nil, oops.Errorf("failed to set Unix socket permissions on %s: %w", s.config.ListenAddr, chmodErr)
		}
	}
	return listener, nil
}

// Start begins listening for I2CP connections
func (s *Server) Start() error {
	if err := s.enforceBindPolicy(); err != nil {
		return err
	}

	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return oops.Errorf("server already running")
	}
	s.running = true
	s.mu.Unlock()

	listener, err := s.createAndSecureListener()
	if err != nil {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
		return err
	}

	s.listener = listener

	log.WithFields(logger.Fields{
		"at":      "i2cp.Server.Start",
		"network": s.config.Network,
		"address": s.config.ListenAddr,
	}).Info("i2cp_server_started")

	// Start accept loop
	s.wg.Add(1)
	go s.acceptLoop()

	s.wg.Add(1)
	go s.overdueReplyLoop()

	// Start session timeout cleanup goroutine if timeout is configured
	if s.config.SessionTimeout > 0 {
		s.wg.Add(1)
		go s.sessionTimeoutCleanup()
	}

	return nil
}

// Stop gracefully stops the server
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	s.mu.Unlock()

	// Cancel context to signal all goroutines
	s.cancel()

	// Close listener
	if s.listener != nil {
		if err := s.listener.Close(); err != nil {
			log.WithError(err).Warn("error_closing_listener")
		}
	}

	// Stop all sessions
	s.manager.StopAll()

	// Wait for all goroutines
	s.wg.Wait()

	log.WithField("at", "i2cp.Server.Stop").Info("i2cp_server_stopped")

	return nil
}

// SetTunnelBuilder sets the tunnel builder for session tunnel pool initialization.
// Must be called before sessions are created. Thread-safe.
func (s *Server) SetTunnelBuilder(builder tunnel.BuilderInterface) {
	s.mu.Lock()
	s.tunnelBuilder = builder
	selector := s.peerSelector
	s.mu.Unlock()

	log.WithFields(logger.Fields{
		"at":     "i2cp.Server.SetTunnelBuilder",
		"reason": "tunnel builder configured",
	}).Debug("tunnel builder set for I2CP server")

	s.backfillSessionTunnelPools(builder, selector)
}

// SetPeerSelector sets the peer selector for session tunnel pool initialization.
// Must be called before sessions are created. Thread-safe.
func (s *Server) SetPeerSelector(selector tunnel.PeerSelector) {
	s.mu.Lock()
	s.peerSelector = selector
	builder := s.tunnelBuilder
	s.mu.Unlock()

	log.WithFields(logger.Fields{
		"at":     "i2cp.Server.SetPeerSelector",
		"reason": "peer selector configured",
	}).Debug("peer selector set for I2CP server")

	s.backfillSessionTunnelPools(builder, selector)
}

// SetRouterHash configures the router identity hash used by session tunnel pools
// when building requests (OurIdentity/ReplyGateway fields).
func (s *Server) SetRouterHash(hash common.Hash) {
	s.mu.Lock()
	s.routerHash = hash
	s.hasRouterHash = true
	s.mu.Unlock()

	for _, session := range s.manager.GetAllSessions() {
		if inbound := session.InboundPool(); inbound != nil {
			inbound.SetRouterHash(hash)
		}
		if outbound := session.OutboundPool(); outbound != nil {
			outbound.SetRouterHash(hash)
		}
	}

	log.WithFields(logger.Fields{
		"at":          "i2cp.Server.SetRouterHash",
		"router_hash": logutil.HashPrefixPlain(hash),
	}).Debug("router hash configured for I2CP session tunnel pools")
}

// SetLeaseSetPublisher configures the LeaseSet publisher for distributing
// client LeaseSets to the network. This should be called after the publisher
// is started to enable I2CP sessions to publish their LeaseSets.
func (s *Server) SetLeaseSetPublisher(publisher LeaseSetPublisher) {
	s.mu.Lock()
	s.leaseSetPublisher = publisher
	s.mu.Unlock()

	log.WithFields(logger.Fields{
		"at": "i2cp.Server.SetLeaseSetPublisher",
	}).Debug("LeaseSet publisher configured for I2CP sessions")
}

func (s *Server) backfillSessionTunnelPools(builder tunnel.BuilderInterface, selector tunnel.PeerSelector) {
	if builder == nil || selector == nil {
		return
	}

	for _, session := range s.manager.GetAllSessions() {
		if session.InboundPool() != nil && session.OutboundPool() != nil {
			continue
		}

		if err := s.initializeSessionTunnelPoolsWithInfrastructure(session, session.Config(), builder, selector); err != nil {
			log.WithFields(logger.Fields{
				"at":        "i2cp.Server.backfillSessionTunnelPools",
				"sessionID": session.ID(),
				"error":     err.Error(),
			}).Warn("failed to backfill session tunnel pools")
			continue
		}

		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.backfillSessionTunnelPools",
			"sessionID": session.ID(),
		}).Info("backfilled session tunnel pools")
	}
}

// recoverFromAcceptPanic recovers from any panic in the accept loop to prevent server crash.

// ErrNoDestinationResolver is returned when a message cannot be routed because
// no destination resolver has been configured on the I2CP server. Without a
// resolver, the server cannot look up the recipient's public key, so encryption
// (and therefore routing) is impossible.
var ErrNoDestinationResolver = errors.New("no destination resolver configured: cannot resolve encryption key")

// resolveDestinationKey looks up the destination's encryption public key from NetDB.
// Returns the X25519 public key needed for ECIES-X25519-AEAD garlic encryption.
// Returns ErrNoDestinationResolver if no resolver has been set via SetDestinationResolver.
func (s *Server) resolveDestinationKey(destHash common.Hash) ([32]byte, error) {
	// Snapshot under the lock: SetDestinationResolver writes the field while
	// holding it, and routing runs on per-message goroutines. Reading it
	// unlocked would race with a reconfigure.
	s.mu.RLock()
	resolver := s.destinationResolver
	s.mu.RUnlock()

	if resolver == nil {
		log.WithField("destination", logutil.HashPrefixPlain(destHash)).
			Error("no_destination_resolver_configured")
		return [32]byte{}, ErrNoDestinationResolver
	}

	pubKey, err := resolver.ResolveDestination(destHash)
	if err != nil {
		return [32]byte{}, oops.Errorf("failed to resolve destination: %w", err)
	}

	log.WithField("destination", logutil.HashPrefixPlain(destHash)).
		Debug("resolved_destination_public_key")
	return pubKey, nil
}

// resolveDestinationKeyForPeer resolves the encryption key of a destination a
// client is sending to, given the full Destination the SendMessage carried.
//
// A cleartext LeaseSet is found from the destination hash alone. A blinded
// EncryptedLeaseSet is not: it is stored under the spec DHT key SHA-256(sig
// type || blinded signing key), the blinded key being derived from the
// destination's public key, its blinding secret and today's UTC date, so the
// unblinded destination is required to locate it at all. That is why this takes
// the destination rather than just the hash.
//
// The blinding secret and per-client private key come from the BlindingInfo
// (type 42) advice the client sent for this peer. Per i2cp.rst, a client that
// will send to a blinded destination which requires a secret or per-client
// authentication "must send a Blinding Info message" - the b33 address only
// flags that they are required, and carries neither.
//
// A LeaseSet the peer sent to this session is used first and needs no lookup.
//
// When the resolver cannot do blinded lookups (it only implements
// ResolveDestination), or no advice is on file, this falls back to the cleartext
// path and the send fails as it did before.
func (s *Server) resolveDestinationKeyForPeer(session *Session, dest *destination.Destination, destHash common.Hash) ([32]byte, error) {
	if key, ok := session.receivedKey(destHash); ok {
		return key, nil
	}

	resolver := s.resolverForBlindedLookup()
	if resolver == nil || dest == nil {
		return s.resolveDestinationKey(destHash)
	}

	advice, hasAdvice := s.blindingAdviceForDestination(dest)
	if !hasAdvice {
		// No advice: the peer is not known to be blinded. Try the cleartext
		// record, which is also what an un-blinded destination looks like.
		return s.resolveDestinationKey(destHash)
	}

	var secret []byte
	if advice.RequiresSecret() {
		secret = []byte(advice.Password)
	}
	cred := clientCredentialFromAdvice(advice)

	pubKey, err := resolver.ResolveDestinationWithCredential(*dest, secret, cred)
	if err != nil {
		log.WithFields(logger.Fields{
			"at":          "i2cp.Server.resolveDestinationKeyForPeer",
			"destination": logutil.HashPrefixPlain(destHash),
			"perClient":   advice.IsPerClient(),
			"secret":      advice.RequiresSecret(),
			"error":       err.Error(),
		}).Debug("blinded_destination_resolution_failed")

		// Fall back to the cleartext lookup: advice may describe a destination
		// that has since published an unblinded LeaseSet.
		return s.resolveDestinationKey(destHash)
	}

	log.WithFields(logger.Fields{
		"at":          "i2cp.Server.resolveDestinationKeyForPeer",
		"destination": logutil.HashPrefixPlain(destHash),
	}).Debug("resolved_blinded_destination_public_key")
	return pubKey, nil
}

// blindedDestinationResolver is the capability this server uses to reach a
// blinded EncryptedLeaseSet. lib/netdb.DestinationResolver implements it; a
// resolver that only implements ResolveDestination is used for cleartext lookups
// only. Kept separate from the required resolver interface so existing
// implementations and test stubs are unaffected.
type blindedDestinationResolver interface {
	ResolveDestinationWithCredential(dest destination.Destination, secret []byte,
		cred *encrypted_leaseset.ClientCredential) ([32]byte, error)
}

// resolverForBlindedLookup returns the configured resolver when it supports
// blinded lookups, or nil when it does not.
func (s *Server) resolverForBlindedLookup() blindedDestinationResolver {
	s.mu.RLock()
	resolver := s.destinationResolver
	s.mu.RUnlock()

	if bdr, ok := resolver.(blindedDestinationResolver); ok {
		return bdr
	}
	return nil
}

// SessionManager returns the server's session manager
func (s *Server) SessionManager() *SessionManager {
	return s.manager
}

// SetMessageRouter sets the message router for outbound message handling.
// This should be called after creating the server and before starting it.
func (s *Server) SetMessageRouter(router *MessageRouter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.messageRouter = router
}

// SetDestinationResolver sets the destination resolver for looking up encryption keys.
// This enables the server to resolve destination hashes to X25519 public keys
// from the NetDB for garlic encryption.
func (s *Server) SetDestinationResolver(resolver interface {
	ResolveDestination(destHash common.Hash) ([32]byte, error)
},
) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.destinationResolver = resolver
}

// SetNetDB sets the NetDB accessor for looking up LeaseSet data.
// This enables HostLookup queries to retrieve full destination information.
func (s *Server) SetNetDB(netdb interface {
	GetLeaseSetBytes(hash common.Hash) ([]byte, error)
},
) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.netdb = netdb
}

// HostnameResolver returns the resolver currently used for hostname-based
// HostLookup queries, or nil if none is set. Exposed so startup wiring can be
// asserted in a test: SetNetDB on the resolver is nil-tolerant, so a dropped
// call degrades silently into every .b32.i2p NAMING LOOKUP answering
// KEY_NOT_FOUND with no netDb lookup attempted.
func (s *Server) HostnameResolver() HostnameResolver {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hostnameResolver
}

// SetHostnameResolver sets the resolver used for hostname-based HostLookup queries.
// When set, hostname lookups (type 1) will delegate to this resolver instead of
// returning an error. If nil, hostname lookups return HostReplyFailure.
func (s *Server) SetHostnameResolver(resolver HostnameResolver) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hostnameResolver = resolver
}

// SetBandwidthProvider sets the provider used by handleGetBandwidthLimits
// to return real configured bandwidth limits instead of hardcoded defaults.
func (s *Server) SetBandwidthProvider(bp interface {
	GetBandwidthLimits() (inbound, outbound uint32)
},
) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bandwidthProvider = bp
}

// IsRunning returns whether the server is currently running
func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

// Addr returns the network address the server is listening on.
// Returns nil if the server is not running or listener is not initialized.
// This is useful for tests that use ephemeral ports (e.g., "127.0.0.1:0").
func (s *Server) Addr() net.Addr {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// deliverMessagesToClient runs in a goroutine to deliver incoming messages to a client.
// This monitors the session's incoming message queue and sends MessagePayload messages
// to the client connection when messages arrive from the I2P network.
// The goroutine exits when:
// - The session is stopped
// - The server is shutting down
// - An error occurs writing to the connection
func (s *Server) deliverMessagesToClient(session *Session, conn net.Conn) {
	defer s.wg.Done()
	defer s.recoverFromDeliveryPanic(session)

	sessionID := session.ID()
	messageCounter := uint32(1)

	s.logDeliveryStarted(sessionID)
	s.runDeliveryLoop(session, sessionID, conn, &messageCounter)
}

// recoverFromDeliveryPanic recovers from panics during message delivery to prevent goroutine leaks.
// Logs panic information for debugging purposes.
func (s *Server) recoverFromDeliveryPanic(session *Session) {
	if r := recover(); r != nil {
		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.deliverMessagesToClient",
			"sessionID": session.ID(),
			"panic":     r,
		}).Error("panic_in_message_delivery_goroutine")
	}
}

// runDeliveryLoop executes the main message delivery loop for a session.
// Message ID counter uses uint32 and will wrap to 1 after reaching max value.
// This allows ~4.2 billion messages before wrap-around. I2CP spec doesn't mandate
// specific overflow behavior, so we use natural uint32 wrapping.
// Clients should handle message IDs as opaque identifiers, not sequence numbers.
func (s *Server) runDeliveryLoop(session *Session, sessionID uint16, conn net.Conn, messageCounter *uint32) {
	for {
		if shouldStopDelivery := s.checkServerShutdown(); shouldStopDelivery {
			return
		}

		incomingMsg, shouldStop := s.receiveIncomingMessage(session, sessionID)
		if shouldStop {
			return
		}

		i2cpMsg, err := s.prepareMessagePayload(sessionID, incomingMsg, messageCounter)
		if err != nil {
			continue
		}

		if shouldStop := s.sendMessageToClient(conn, sessionID, i2cpMsg); shouldStop {
			return
		}

		s.logMessageDelivered(sessionID, *messageCounter-1, len(incomingMsg.Payload))
	}
}

// logDeliveryStarted logs when the message delivery goroutine starts.
func (s *Server) logDeliveryStarted(sessionID uint16) {
	log.WithFields(logger.Fields{
		"at":        "i2cp.Server.deliverMessagesToClient",
		"sessionID": sessionID,
	}).Info("started_message_delivery_goroutine")
}

// checkServerShutdown checks if the server is shutting down.
func (s *Server) checkServerShutdown() bool {
	select {
	case <-s.ctx.Done():
		return true
	default:
		return false
	}
}

// receiveIncomingMessage receives a message from the session queue.
func (s *Server) receiveIncomingMessage(session *Session, sessionID uint16) (*IncomingMessage, bool) {
	incomingMsg, err := session.ReceiveMessage()
	if err != nil {
		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.receiveIncomingMessage",
			"sessionID": sessionID,
			"error":     err,
		}).Error("failed_to_receive_message")
		return nil, true
	}

	if incomingMsg == nil {
		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.receiveIncomingMessage",
			"sessionID": sessionID,
		}).Debug("session_stopped_stopping_delivery")
		return nil, true
	}

	return incomingMsg, false
}

// prepareMessagePayload creates and serializes a MessagePayload message.
func (s *Server) prepareMessagePayload(
	sessionID uint16,
	incomingMsg *IncomingMessage,
	messageCounter *uint32,
) (*Message, error) {
	// Validate payload size: MessagePayloadPayload has 2-byte SessionID + 4-byte MessageID + payload
	// Total must not exceed I2CP MaxPayloadSize constant
	const headerSize = 6 // SessionID(2) + MessageID(4)
	if len(incomingMsg.Payload)+headerSize > MaxPayloadSize {
		log.WithFields(logger.Fields{
			"at":          "i2cp.Server.prepareMessagePayload",
			"sessionID":   sessionID,
			"payloadSize": len(incomingMsg.Payload),
			"maxAllowed":  MaxPayloadSize - headerSize,
		}).Error("incoming_message_payload_too_large")
		return nil, oops.Errorf("message payload too large: %d bytes (max %d bytes)",
			len(incomingMsg.Payload), MaxPayloadSize-headerSize)
	}

	msgPayload := &MessagePayloadPayload{
		SessionID: sessionID,
		MessageID: *messageCounter,
		Payload:   incomingMsg.Payload,
	}

	// Increment counter with explicit wrap-around handling
	// When counter reaches max uint32, wrap to 1 (skip 0 to avoid potential issues)
	*messageCounter++
	if *messageCounter == 0 {
		*messageCounter = 1
	}

	payloadBytes, err := msgPayload.MarshalBinary()
	if err != nil {
		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.prepareMessagePayload",
			"sessionID": sessionID,
			"error":     err,
		}).Error("failed_to_marshal_message_payload")
		return nil, err
	}

	i2cpMsg := &Message{
		Type:      MessageTypeMessagePayload,
		SessionID: sessionID,
		Payload:   payloadBytes,
	}

	return i2cpMsg, nil
}

// sendMessageToClient sends a message to the client connection.
// Uses per-connection write mutex to prevent concurrent write corruption.
// Holds RLock across mutex acquisition to prevent TOCTOU during
// session destruction/recreation with 16-bit ID reuse.
// Re-arms the write deadline before each write (like sendResponse and
// sendStatusToClient) so the absolute write-deadline floor never lapses
// while a session is actively delivering. Without this, the deadline set
// by an earlier response/status write persists on the connection; once it
// expires the next delivery write fails with os.ErrDeadlineExceeded and
// the delivery goroutine dies permanently, silently starving the client.
func (s *Server) sendMessageToClient(conn net.Conn, sessionID uint16, msg *Message) bool {
	s.mu.RLock()
	writeMu := s.connWriteMu[sessionID]
	if writeMu != nil {
		writeMu.Lock()
	}
	s.mu.RUnlock() // Release RLock after acquiring write mutex ()

	s.applyWriteDeadline(conn)

	err := WriteMessage(conn, msg)
	if writeMu != nil {
		writeMu.Unlock()
	}

	if err != nil {
		log.WithFields(logger.Fields{
			"at":        "i2cp.Server.sendMessageToClient",
			"sessionID": sessionID,
			"error":     err,
		}).Error("failed_to_write_message_payload")
		// A delivery write failure means the session can no longer receive
		// messages. The delivery goroutine does not restart, so without this
		// the client would stay attached but permanently deaf. Close the
		// connection so the read loop's Read errors out and triggers the
		// normal coordinated teardown (cleanupSessionConnection ->
		// DestroySession); the client then reconnects instead of silently
		// starving. Double-close from handleConnection's deferred Close is
		// harmless (returns ErrClosed).
		_ = conn.Close()
		return true
	}
	return false
}

// logMessageDelivered logs successful message delivery to client.
func (s *Server) logMessageDelivered(sessionID uint16, messageID uint32, size int) {
	log.WithFields(logger.Fields{
		"at":          "i2cp.Server.deliverMessagesToClient",
		"sessionID":   sessionID,
		"messageID":   messageID,
		"payloadSize": size,
	}).Debug("delivered_message_to_client")
}
