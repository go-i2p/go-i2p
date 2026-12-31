package ssu2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/crypto/types"
	"github.com/go-i2p/go-i2p/lib/nat"
	"github.com/go-i2p/go-i2p/lib/transport"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	ssu2noise "github.com/go-i2p/go-noise/ssu2"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/time/rate"
)

// abandonedRelayTag tracks a relay tag that was allocated but not successfully
// registered, for monitoring and future cleanup.
type abandonedRelayTag struct {
	tag         uint32
	addr        *net.UDPAddr
	allocatedAt time.Time
	reason      string // why registration failed
}

// SSU2Transport implements the SSU2 transport protocol for I2P connections.
// It is the UDP-based transport: it binds a UDP listener, performs Noise key
// exchange with peers, and manages the pool of SSU2 sessions. It satisfies
// transport.Transport so it can be wrapped by a TransportMuxer.
// See [I2P Spec: SSU2](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/ssu2.rst) for the protocol.
// See also [SSU2Session] and [Config].
type SSU2Transport struct {
	listener *ssu2noise.SSU2Listener
	// use atomic.Pointer for thread-safe config swaps (mirrors NTCP2 pattern)
	config   atomic.Pointer[Config]
	identity router_info.RouterInfo
	keystore KeystoreProvider
	handler  *DefaultHandler

	// Session management via shared SessionRegistry (H2 fix: unified NTCP2/SSU2 implementation).
	// See "Session Map Ownership Invariant" comment above for details on state transitions.
	sessionRegistry *transport.SessionRegistry

	identityMu sync.RWMutex

	// Dedicated lock for NAT manager pointers to prevent races
	// between SetIdentity (stopNATManagers/initNATManagers) and callbacks.
	// Protects: peerTestManager, relayManager, introducerRegistry, holePunchCoord, keyRotationManager
	natManagerMu sync.RWMutex

	// NAT traversal managers (initialised after listener starts).
	peerTestManager    *ssu2noise.PeerTestManager
	relayManager       *ssu2noise.RelayManager
	introducerRegistry *ssu2noise.IntroducerRegistry
	holePunchCoord     *ssu2noise.HolePunchCoordinator

	// pendingRelayResponses holds channels waiting for a RelayResponse keyed by nonce.
	// Used by dialViaIntroducer to synchronise with the protocol callback.
	// Values are *pendingRelayResponse; a consumed flag prevents a late delivery
	// from being written to a channel whose reader has already given up.
	pendingRelayResponses sync.Map // map[uint32]*pendingRelayResponse

	// natContexts records the peer identities (Alice's and Charlie's router
	// hashes) this router has legitimately learned for each in-flight peer-test
	// or relay nonce. Needed because the spec requires signatures to be verified
	// against a peer who is not the session partner (see nat_context.go), and
	// because out-of-session messages must be correlated with a transaction we
	// started before anything in them is acted on. Self-initializing and
	// internally locked.
	natContexts natNonceStore

	// NAT state cache with TTL.
	natStateCache *natState

	// Port mapper lifecycle management: handles UPnP/NAT-PMP port mapping with
	// automatic retry and cleanup. Managed by lib/nat.PortMapperManager.
	portMapperManager *nat.PortMapperManager

	// Key management.
	persistentConfig   *PersistentConfig
	keyRotationManager *ssu2noise.KeyRotationManager

	// peerConnNotifier receives connection outcome feedback (optional).
	// Set via SetPeerConnNotifier after construction. Uses atomic.Value for safe concurrent access.
	peerConnNotifier atomic.Value // stores transport.PeerConnNotifier

	// abandonedRelayTags tracks relay tags allocated but not successfully registered.
	// Used for monitoring and future cleanup when a release API becomes available.
	abandonedRelayTagsMu sync.Mutex
	abandonedRelayTags   []abandonedRelayTag

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// NAT manager lifecycle: per-generation context for NAT goroutines and managers.
	// Cancelled and replaced on each SetIdentity to stop old NAT goroutines
	// before starting new ones.
	natCtxMu  sync.Mutex
	natCtx    context.Context
	natCancel context.CancelFunc

	logger *logger.Entry

	// peerTestGlobalLimiter caps total PeerTestRelay emissions per second
	// across all sessions to limit amplification.
	peerTestGlobalLimiter *rate.Limiter

	// startupPeerTestCount tracks how many auto peer-tests have been sent at
	// startup (capped at 3 per D3 spec).
	startupPeerTestCount int32

	// peerTestRepublish is an optional callback invoked when PeerTest
	// observations confirm a new external address. Set after construction.
	peerTestRepublish atomic.Value // stores func()

	// T-1 fix: Single-flight guard prevents concurrent NAT detection runs.
	// Multiple interleaved StartNATDetection calls would overwrite retry state;
	// this flag ensures only one detection sequence runs at a time.
	natDetectionRunning atomic.Bool

	// E-2 fix: Track NAT manager initialization health. Set to true when initNATManagers
	// succeeds, false when it fails. Allows health checks and metrics to expose NAT-degraded mode.
	// When false, NAT traversal features (hole-punching, peer tests, relay) are unavailable.
	natManagersHealthy atomic.Bool

	// Peer test retry state (T-1 fix): tracks consecutive failures and timing
	// for exponential backoff retry of NAT detection. Protected by peerTestRetryMu.
	peerTestRetryMu     sync.Mutex
	peerTestRetryCount  int
	peerTestLastAttempt time.Time
	peerTestCandidates  []router_info.RouterInfo
	peerTestRepublishFn func()
	peerTestRetryTimer  *time.Timer

	// closeOnce ensures Close() is idempotent.
	closeOnce sync.Once
	closeErr  error

	// reachMetrics tracks reachability-related events for monitoring.
	reachMetrics reachabilityMetrics

	// E-4 fix: warnOnce for RouterStoreFunc misconfiguration warning.
	// Ensures warn is emitted only once per transport lifetime when RouterInfo
	// blocks arrive but RouterStoreFunc is nil in non-test builds.
	routerStoreWarnOnce sync.Once

	// pendingConns receives inbound connections whose responder handshake has
	// completed, ready for Accept(). Populated by the background accept loop;
	// closed by Close() once every handshake worker has exited.
	pendingConns chan net.Conn

	// acceptRunOnce guards the background accept loop and pendingConns setup,
	// both created lazily on the first Accept() call.
	acceptRunOnce sync.Once

	// admission bounds the pre-authentication inbound handshake path: how many
	// responder handshakes may run at once transport-wide and per source. See
	// [handshakeAdmission].
	admission *handshakeAdmission
}

// KeystoreProvider provides access to the router's cryptographic keys.
// The transport uses it to load the encryption and signing keys that back the
// Noise static key, so the same identity can be used across transports.
type KeystoreProvider interface {
	GetEncryptionPrivateKey() types.PrivateEncryptionKey
	GetSigningPrivateKey() types.PrivateKey
}

// NewSSU2Transport creates a new SSU2 transport instance.
// It derives the Noise crypto keys from the identity, binds the UDP listener
// (using NAT traversal when a specific port is requested), and initializes key
// management when a working directory is configured.
// See also [Config] and [SSU2Transport].
func NewSSU2Transport(identity router_info.RouterInfo, config *Config, keystore KeystoreProvider) (*SSU2Transport, error) {
	ctx, cancel := context.WithCancel(context.Background())
	l := logger.WithField("component", "ssu2")

	if err := prepareIdentityAndLog(identity, config.ListenerAddress, l); err != nil {
		cancel()
		return nil, err
	}

	ssu2Config, err := setupSSU2Config(identity, keystore, cancel)
	if err != nil {
		return nil, err
	}
	config.SSU2Config = ssu2Config
	// Publish the transport's limits onto the go-noise config BEFORE the
	// listener is created: the listener reads MaxSessions and RequireRetry from
	// the config it is handed, and its built-in MaxSessions (65536) is far above
	// any router's session pool.
	applyListenerLimits(ssu2Config, config)

	t := createSSU2TransportStruct(config, identity, keystore, ctx, cancel, l)

	// Key management must run BEFORE the listener is created. The go-noise
	// listener builds its inbound header protector from config.IntroKey inside
	// NewSSU2Listener, and a SessionRequest's header is obfuscated with the
	// receiver's intro key. initKeyManagement is what loads or generates that
	// key onto the shared config; running it after the listener would leave the
	// protector nil at construction, so the very first inbound SessionRequest
	// could not be deobfuscated and no inbound SSU2 session could ever complete.
	// (SetIdentity rebuilds the protector via UpdateIdentity, which is why a
	// router that happens to call SetIdentity later can mask the defect.)
	if err := conditionallyInitKeyManagement(t, config, ssu2Config, cancel); err != nil {
		t.handler.Close()
		cancel()
		return nil, err
	}

	if err := setupUDPListener(t, config, ssu2Config); err != nil {
		// initKeyManagement already started the rotation checker; nothing else
		// owns the transport now that construction is failing, so stop it here or
		// the goroutine leaks.
		if t.keyRotationManager != nil {
			t.keyRotationManager.Stop()
			t.keyRotationManager = nil
		}
		t.handler.Close()
		cancel()
		return nil, err
	}

	t.wg.Add(1)
	go t.closeIdleSessions()

	l.WithField("address", t.Addr().String()).Info("SSU2 transport initialized")
	return t, nil
}

// prepareIdentityAndLog extracts the identity hash and logs initialization.
func prepareIdentityAndLog(identity router_info.RouterInfo, listenerAddress string, l *logger.Entry) error {
	identHash, err := identity.IdentHash()
	if err != nil {
		return oops.Wrapf(err, "failed to get router identity hash")
	}
	l.WithFields(map[string]interface{}{
		"router_hash":      logutil.HashPrefix(identHash),
		"listener_address": listenerAddress,
	}).Info("Initializing SSU2 transport")
	return nil
}

// setupSSU2Config creates the SSU2Config and initializes crypto keys.
func setupSSU2Config(identity router_info.RouterInfo, keystore KeystoreProvider, cancel context.CancelFunc) (*ssu2noise.SSU2Config, error) {
	ssu2Config, err := createSSU2Config(identity)
	if err != nil {
		cancel()
		return nil, err
	}

	if err := initializeCryptoKeys(ssu2Config, keystore); err != nil {
		cancel()
		return nil, err
	}

	return ssu2Config, nil
}

// createSSU2TransportStruct creates the SSU2Transport struct with default values.
func createSSU2TransportStruct(config *Config, identity router_info.RouterInfo, keystore KeystoreProvider, ctx context.Context, cancel context.CancelFunc, l *logger.Entry) *SSU2Transport {
	t := &SSU2Transport{
		identity:              identity,
		keystore:              keystore,
		handler:               NewDefaultHandler(),
		sessionRegistry:       transport.NewSessionRegistry(l),
		natStateCache:         &natState{},
		peerTestGlobalLimiter: rate.NewLimiter(peerTestGlobalRateLimit, peerTestGlobalBurst),
		admission:             newHandshakeAdmission(),
		// Created up front rather than on the first Accept() so Close() can
		// drain and close it without racing the lazy initialisation.
		pendingConns: make(chan net.Conn, pendingConnsQueueSize),
		ctx:          ctx,
		cancel:       cancel,
		logger:       l,
	}
	// Initialize atomic.Pointer[Config] with Store (mirrors NTCP2)
	t.config.Store(config)
	return t
}

// conditionallyInitKeyManagement initializes key management if WorkingDir is present.
func conditionallyInitKeyManagement(t *SSU2Transport, config *Config, ssu2Config *ssu2noise.SSU2Config, cancel context.CancelFunc) error {
	if config.WorkingDir == "" {
		return nil
	}
	if err := initKeyManagement(t, ssu2Config); err != nil {
		cancel()
		return err
	}
	return nil
}

// networkIDFromRouterInfo extracts the I2P network ID advertised in a
// RouterInfo's "netId" option and returns it as the uint8 SSU2 writes into
// header byte 14 of every long-header message (and requires of inbound ones).
//
// Deriving it from the transport's own identity RouterInfo — rather than
// leaving go-noise's hardcoded default of 2 — is what makes a non-mainline
// network (netId != 2) work: a peer on a different network fails the handshake
// fast, so the wire value must equal the netId we advertise. Returns 0 when the
// option is absent or unparseable, which go-noise treats as "main network (2)".
func networkIDFromRouterInfo(ri router_info.RouterInfo) uint8 {
	options := ri.Options()
	opts, err := options.ToGoMap()
	if err != nil {
		return 0
	}
	raw, ok := opts["netId"]
	if !ok || raw == "" {
		return 0
	}
	n, err := strconv.ParseUint(raw, 10, 8)
	if err != nil {
		return 0
	}
	return uint8(n)
}

// applyNetworkIDFromIdentity sets the SSU2 handshake networkID from the given
// identity RouterInfo's netId, leaving go-noise's default when unset.
func applyNetworkIDFromIdentity(cfg *ssu2noise.SSU2Config, identity router_info.RouterInfo) {
	if cfg == nil {
		return
	}
	if id := networkIDFromRouterInfo(identity); id != 0 {
		cfg.NetworkID = id
	}
}

// createSSU2Config creates an SSU2Config from the router identity.
func createSSU2Config(identity router_info.RouterInfo) (*ssu2noise.SSU2Config, error) {
	identHash, err := identity.IdentHash()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to get router identity hash")
	}
	cfg, err := ssu2noise.NewSSU2Config(identHash, false)
	if err != nil {
		return nil, WrapSSU2Error(err, "creating SSU2 config")
	}
	applyNetworkIDFromIdentity(cfg, identity)
	cfg = cfg.WithRouterInfoValidator(ssu2noise.DefaultRouterInfoValidator)
	return cfg, nil
}

// applyListenerLimits publishes the transport's own limits onto the go-noise
// listener config, which is where they actually take effect.
//
// MaxSessions is the important one. go-noise caps its session map at
// config.MaxSessions, whose built-in value is 65536, while the transport caps
// its session pool at its own MaxSessions (512 by default). Without publishing
// it, the listener happily registers a session for every SessionRequest it sees
// and the transport's pool limit only rejects them after the fact; the router's
// limit is never passed down.
//
// RequireRetry is the listener's source-address gate. Enabled by default
// (ssu2.rst ships Address Validation / Retry on since 0.9.56), it makes the peer
// answer a Retry before anything is reserved, so a spoofed-source SessionRequest
// never reserves a listener session or reaches Accept().
func applyListenerLimits(noiseCfg *ssu2noise.SSU2Config, transportCfg *Config) {
	if noiseCfg == nil || transportCfg == nil {
		return
	}
	noiseCfg.MaxSessions = transportCfg.GetMaxSessions()
	noiseCfg.RequireRetry = transportCfg.RequireRetry
	// Publish the handshake bound too, so the deadline this transport's worker
	// enforces and the budget go-noise applies inside Handshake() are the same
	// number. go-noise copies this config into every session it creates, so the
	// value must be set here, before the listener exists, rather than adjusted on
	// the live config later. Zero leaves go-noise's own default in place, which
	// [Config.GetHandshakeTimeout] mirrors.
	if transportCfg.InboundHandshakeTimeout > 0 {
		noiseCfg.HandshakeTimeout = transportCfg.InboundHandshakeTimeout
	}
}

// initializeCryptoKeys loads the X25519 static key from the keystore.
func initializeCryptoKeys(cfg *ssu2noise.SSU2Config, keystore KeystoreProvider) error {
	if len(cfg.StaticKey) != 0 {
		return nil
	}
	encryptionPrivKey := keystore.GetEncryptionPrivateKey()
	if encryptionPrivKey == nil {
		return WrapSSU2Error(oops.Errorf("encryption private key is nil"), "retrieving encryption key")
	}
	cfg.StaticKey = encryptionPrivKey.Bytes()
	if len(cfg.StaticKey) != staticKeySize {
		return WrapSSU2Error(
			oops.Errorf("invalid static key size: expected 32 bytes, got %d", len(cfg.StaticKey)),
			"loading static key",
		)
	}
	return nil
}

// probeAndBindNATPacket is the OS/NAT-interaction seam behind listenWithOSPort.
// It is a variable so tests can force a NAT failure deterministically instead
// of depending on whether the host happens to have UPnP/NAT-PMP available.
var probeAndBindNATPacket = func(cfg *nat.BindConfig) (*nat.BindResult, error) {
	return nat.ProbeAndBindWithNATTraversal(cfg)
}

// bindNATWithPortPacket is the equivalent seam for the explicit-port bind path.
var bindNATWithPortPacket = func(cfg *nat.BindConfig) (*nat.BindResult, error) {
	return nat.BindWithNATTraversal(cfg)
}

// setupUDPListener creates the UDP listener and wraps it with SSU2.
// NAT traversal is attempted on both the OS-assigned and explicit-port paths so
// the router can publish its external IP:port in the RouterInfo, but a mapping
// failure never prevents the socket from binding (see bindPacketConnWithFallback).
func setupUDPListener(t *SSU2Transport, config *Config, ssu2Config *ssu2noise.SSU2Config) error {
	_, portStr, err := net.SplitHostPort(config.ListenerAddress)
	if err != nil {
		return oops.Wrapf(err, "failed to parse listener address")
	}
	iport, err := strconv.Atoi(portStr)
	if err != nil {
		return oops.Wrapf(err, "failed to convert port to integer")
	}

	udpConn, boundAddr, err := bindPacketConnWithFallback(t, config, iport)
	if err != nil {
		return err
	}
	config.ListenerAddress = boundAddr

	return startSSU2Listener(t, udpConn, ssu2Config)
}

// bindPacketConnWithFallback attempts a NAT-traversed UDP bind for the
// configured port and, if that fails, falls back to a plain packet connection.
// A NAT port mapping improves reachability but is never required to listen, so
// a mapping failure must not stop the transport from binding at all.
//
// iport == 0 means "OS-assigned port" and goes through the probe/rebind path;
// any other value binds that specific port. Both share the same fallback here
// so the two paths cannot drift apart, mirroring ntcp2.bindListenerWithFallback.
func bindPacketConnWithFallback(t *SSU2Transport, config *Config, iport int) (net.PacketConn, string, error) {
	// router.upnp_enabled=false (threaded in as DisablePortMapping) means "do not
	// touch the gateway at all", so skip bind-time NAT discovery/mapping and bind
	// plainly. Previously only the post-bind port mapper honored this flag, so a
	// public bind still ran UPnP/NAT-PMP discovery — which can block ~128s against
	// an unresponsive gateway and leak the traversal goroutine — even when the
	// operator had disabled UPnP. Mirrors ntcp2.bindListenerWithFallback.
	if config.DisablePortMapping {
		return bindPlainUDPConn(config.ListenerAddress, iport)
	}

	if iport == 0 {
		conn, boundAddr, err := listenWithOSPort(config)
		if err == nil {
			return conn, boundAddr, nil
		}
		t.logger.WithError(err).Warn("NAT traversal failed on OS-assigned port, falling back to plain UDP listener")
		return bindPlainUDPConn(config.ListenerAddress, 0)
	}

	cfg := nat.DefaultBindConfig("udp", config.ListenerAddress)
	cfg.RequestedPort = iport
	result, err := bindNATWithPortPacket(cfg)
	if err == nil {
		return result.PacketConn, result.BoundAddress, nil
	}
	t.logger.WithError(err).Warn("NAT traversal failed, falling back to plain UDP listener")
	return bindPlainUDPConn(config.ListenerAddress, iport)
}

// bindPlainUDPConn binds a UDP packet connection without NAT traversal. When
// requestedPort is 0 the OS assigns one. The address is reconstructed from the
// listener host so an explicit port is preserved across the fallback, with
// brackets added for IPv6 hosts.
func bindPlainUDPConn(listenerAddress string, requestedPort int) (net.PacketConn, string, error) {
	listenCfg := net.ListenConfig{}

	host, _, err := net.SplitHostPort(listenerAddress)
	if err != nil {
		if listenerAddress == "" || strings.HasPrefix(listenerAddress, ":") {
			host = ""
		} else {
			return nil, "", oops.Wrapf(err, "failed to parse listener address")
		}
	}

	bindAddr := listenerAddress
	if requestedPort != 0 {
		if host == "" {
			bindAddr = fmt.Sprintf(":%d", requestedPort)
		} else if strings.Contains(host, ":") {
			bindAddr = fmt.Sprintf("[%s]:%d", host, requestedPort)
		} else {
			bindAddr = fmt.Sprintf("%s:%d", host, requestedPort)
		}
	}

	conn, err := listenCfg.ListenPacket(context.Background(), "udp", bindAddr)
	if err != nil {
		return nil, "", oops.Wrapf(err, "failed to create UDP listener on %s", bindAddr)
	}
	return conn, conn.LocalAddr().String(), nil
}

// listenWithOSPort discovers a free UDP port via a temporary OS-assigned binding,
// then re-binds through NAT traversal (UPnP/NAT-PMP with fallback) on that port
// so the resulting connection carries a real external address.
// To handle the TOCTOU race where another process may claim the port between
// probe and rebind, this function retries up to maxPortProbeRetries times.
// Each retry probes a new port and attempts rebind, with jitter between
// attempts to reduce the chance of repeated collisions.
// The function returns the bound address so the caller does not have to
// extract it from the listener.
// Note: On iOS, app sandbox restrictions prevent net.ListenPacket and net.ListenUDP
// on arbitrary ports without the com.apple.developer.networking.multipath entitlement
// or a NEPacketTunnelProvider extension. Attempting to listen will fail with EACCES.
// Pure go-i2p in-app deployment is not supported on iOS App Store builds.
func listenWithOSPort(config *Config) (net.PacketConn, string, error) {
	cfg := nat.DefaultBindConfig("udp", config.ListenerAddress)
	result, err := probeAndBindNATPacket(cfg)
	if err != nil {
		return nil, "", err
	}
	return result.PacketConn, result.BoundAddress, nil
}

// startSSU2Listener creates and starts the SSU2 protocol listener over a UDP connection.
func startSSU2Listener(t *SSU2Transport, udpConn net.PacketConn, ssu2Config *ssu2noise.SSU2Config) error {
	listener, err := ssu2noise.NewSSU2Listener(udpConn, ssu2Config)
	if err != nil {
		_ = udpConn.Close()
		return WrapSSU2Error(err, "creating SSU2 listener")
	}

	if err := listener.Start(); err != nil {
		_ = listener.Close()
		return WrapSSU2Error(err, "starting SSU2 listener")
	}

	t.listener = listener
	if err := initNATManagers(t); err != nil {
		// E-2 fix: Set health status to false when NAT init fails.
		t.natManagersHealthy.Store(false)
		t.logger.WithError(err).Warn("NAT manager initialization failed; NAT features degraded (hole-punching, peer tests, relay unavailable)")
		// Don't fail transport startup, but log the failure and mark degraded mode
	} else {
		// E-2 fix: Set health status to true on successful NAT init.
		t.natManagersHealthy.Store(true)
	}
	return nil
}

// pendingConnsQueueSize is the depth of the queue of inbound connections whose
// responder handshake has completed. It matches the NTCP2 transport's queue so
// the two transports absorb the same burst of simultaneous establishments
// before back-pressure kicks in.
const pendingConnsQueueSize = 64

// inboundQueueSendTimeout bounds how long a finished handshake worker waits to
// hand its connection to Accept(). A consumer that has stopped draining
// Accept() must not pin a session slot and a goroutine indefinitely.
const inboundQueueSendTimeout = 5 * time.Second

// handshakeWatchdogGrace is how long past the handshake deadline the worker waits
// before forcing go-noise's Termination destroy wait to end. It has to be a grace
// rather than zero: a handshake that completes just before the deadline must not
// have its teardown cancelled out from under it. See [SSU2Transport.inboundHandshakeWorker].
const handshakeWatchdogGrace = 250 * time.Millisecond

// Accept returns the next inbound SSU2 connection whose responder handshake has
// completed successfully.
//
// The handshake is NOT performed here. go-noise's listener hands us a connection
// the moment a SessionRequest parses, before the peer has proven anything, and
// completing the XK exchange on it takes as long as the peer takes. Doing that
// inline would let one unauthenticated — and possibly spoofed — SessionRequest
// stall inbound SSU2 for a whole handshake window. Instead a background accept
// loop admits the connection against the pre-authentication budget
// ([handshakeAdmission]), runs the handshake in its own goroutine, and delivers
// only established connections here. See [SSU2Session].
//
// Handshakes that fail, are refused at admission, or arrive when the session
// pool is full are torn down with CloseImmediate rather than Close: Close waits
// the spec's 11-second Termination period, which is pointless for a session that
// was never established and would tie up a handshake worker.
func (t *SSU2Transport) Accept() (net.Conn, error) {
	t.identityMu.RLock()
	listener := t.listener
	t.identityMu.RUnlock()
	if listener == nil {
		return nil, ErrSessionClosed
	}

	t.startInboundAcceptRunner()

	select {
	case conn, ok := <-t.pendingConns:
		if !ok {
			return nil, ErrSessionClosed
		}
		return conn, nil
	case <-t.ctx.Done():
		return nil, ErrSessionClosed
	}
}

// startInboundAcceptRunner starts the background accept loop exactly once. It
// initialises pendingConns and spawns the goroutine that calls the go-noise
// listener's Accept() and hands each connection to a handshake worker. A second
// goroutine closes the listener when the transport context is cancelled so a
// blocking listener.Accept() is unblocked promptly on shutdown.
func (t *SSU2Transport) startInboundAcceptRunner() {
	t.acceptRunOnce.Do(func() {
		t.wg.Add(1)
		go t.runInboundAcceptLoop()

		// Track this goroutine in wg so Close() waits for it and cannot race
		// with the listener pointer it reads.
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			// I2P-004: this shutdown goroutine runs unrecovered; a panic in
			// listener.Close() would otherwise kill the router. Recover and log.
			defer func() {
				if r := recover(); r != nil {
					t.logger.WithField("panic", r).
						Error("recovered from panic closing SSU2 listener during shutdown")
				}
			}()
			<-t.ctx.Done()
			t.identityMu.RLock()
			listener := t.listener
			t.identityMu.RUnlock()
			if listener != nil {
				if err := listener.Close(); err != nil {
					t.logger.WithError(err).Debug("Error closing SSU2 listener during transport shutdown")
				}
			}
		}()
	})
}

// runInboundAcceptLoop accepts raw inbound connections until the listener is
// closed or the transport context is cancelled.
func (t *SSU2Transport) runInboundAcceptLoop() {
	defer t.wg.Done()
	for {
		if t.acceptNextInboundConnectionSafe() {
			return
		}
	}
}

// acceptNextInboundConnectionSafe processes one accepted connection with panic
// recovery. I2P-004: the accept loop runs unrecovered, and admission work can
// touch state derived from untrusted input, so a panic would otherwise kill the
// whole router process. On panic the connection handling is abandoned and the
// loop survives. Returns true only when the loop should terminate.
func (t *SSU2Transport) acceptNextInboundConnectionSafe() (exit bool) {
	defer func() {
		if r := recover(); r != nil {
			t.logger.WithField("panic", r).
				Error("recovered from panic in SSU2 accept loop; continuing")
			exit = false
		}
	}()
	return !t.acceptNextInboundConnection()
}

// acceptNextInboundConnection processes one accepted connection, returning false
// when the loop should terminate.
func (t *SSU2Transport) acceptNextInboundConnection() bool {
	// Read the listener under RLock but do NOT hold it across Accept(): that
	// would deadlock against SetIdentity, and Accept() blocks. Mirrors the
	// NTCP2 accept loop.
	t.identityMu.RLock()
	listener := t.listener
	t.identityMu.RUnlock()
	if listener == nil {
		select {
		case <-t.ctx.Done():
			return false
		case <-time.After(listenerSwapPollInterval):
			return true
		}
	}

	conn, err := listener.Accept()
	if err != nil {
		select {
		case <-t.ctx.Done():
			t.logger.WithError(err).Debug("SSU2 accept error during shutdown; closing accept loop")
			return false
		default:
			t.logger.WithError(err).Debug("Transient SSU2 accept error; will retry")
			time.Sleep(transientAcceptBackoff)
			return true
		}
	}

	ssu2Conn, ok := conn.(*ssu2noise.SSU2Conn)
	if !ok {
		// The listener only ever queues *SSU2Conn. Anything else is a
		// programming error, not a peer's fault; drop it without paying a
		// destroy wait.
		t.logger.WithField("conn_type", fmt.Sprintf("%T", conn)).
			Error("SSU2 listener returned a connection that is not *ssu2noise.SSU2Conn")
		closeConnImmediately(conn)
		return true
	}

	select {
	case <-t.ctx.Done():
		closeConnImmediately(ssu2Conn)
		return false
	default:
	}

	release := t.admitInboundHandshake(ssu2Conn)
	if release == nil {
		// Refused at admission: already closed. Bound the pre-authentication
		// cost instead of spending a handshake window on it.
		return true
	}

	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		defer release()
		t.inboundHandshakeWorker(ssu2Conn)
	}()
	return true
}

// admitInboundHandshake bounds the cost of a not-yet-authenticated inbound
// connection: it reserves a slot in the transport-wide and per-source handshake
// budgets, and closes the connection if either is already spent.
//
// On success it returns the release function the caller must run when the
// handshake goroutine exits. On refusal it closes the connection and returns
// nil, so a flood is shed without a goroutine or a handshake timeout window.
//
// The session limit is deliberately NOT checked here; it is enforced after a
// successful handshake in [SSU2Transport.inboundHandshakeWorker]. Reserving a
// session slot pre-handshake would let an attacker hold every slot in the pool
// for the duration of the handshake timeout.
func (t *SSU2Transport) admitInboundHandshake(conn *ssu2noise.SSU2Conn) (release func()) {
	cfg := t.config.Load()
	var global, perSource int64
	if cfg != nil {
		global = int64(cfg.GetMaxInflightHandshakes())
		perSource = int64(cfg.GetMaxHandshakesPerSource())
	}

	remote := conn.RemoteAddr()
	var err error
	release, err = t.admission.admit(remote, global, perSource)
	if err == nil {
		return release
	}

	t.recordHandshakeRefused(remote, err)
	closeConnImmediately(conn)
	return nil
}

// recordHandshakeRefused logs and counts a connection turned away at admission.
// Kept at Debug: a flood would otherwise flood the log, and the counters are the
// signal operators should alert on.
func (t *SSU2Transport) recordHandshakeRefused(remote net.Addr, err error) {
	if errors.Is(err, errAdmissionGlobalFull) {
		t.reachMetrics.handshakeRefusedGlobal.Add(1)
	} else {
		t.reachMetrics.handshakeRefusedSource.Add(1)
	}
	addr := "<unknown>"
	if remote != nil {
		addr = remote.String()
	}
	t.logger.WithFields(map[string]interface{}{
		"remote_addr": addr,
		"reason":      err.Error(),
	}).Debug("Inbound SSU2 connection refused at handshake admission")
}

// inboundHandshakeWorker completes the responder half of the SSU2 handshake for
// one accepted connection and, on success, delivers the established connection
// to Accept(). Everything about a failure is handled here so the accept loop
// never waits on a peer: a failed or timed-out handshake costs this goroutine
// and a CloseImmediate.
func (t *SSU2Transport) inboundHandshakeWorker(conn *ssu2noise.SSU2Conn) {
	// I2P-004: this worker completes the responder half of the SSU2 handshake,
	// which parses the untrusted SessionRequest before the router's protected
	// dispatch sites. It runs on its own goroutine with no upstream recover
	// seam, so a panic in the handshake would otherwise kill the whole router
	// process. Recovering here drops the offending connection and lets the
	// worker exit; the process and transport stay alive.
	defer func() {
		if r := recover(); r != nil {
			t.reachMetrics.inboundHandshakeFailures.Add(1)
			t.logger.WithField("panic", r).
				Error("recovered from panic in SSU2 inbound handshake worker; dropping connection")
			closeConnImmediately(conn)
		}
	}()

	// conn.RemoteAddr() is never nil: SSU2Conn construction always builds an
	// SSU2Addr (or errors), so the nil branch was unreachable.
	remoteAddr := conn.RemoteAddr().String()

	cfg := t.config.Load()
	handshakeTimeout := cfg.GetHandshakeTimeout()
	handshakeCtx, cancel := context.WithTimeout(t.ctx, handshakeTimeout)
	defer cancel()

	// go-noise's Handshake() closes the connection through CloseWithReason when it
	// fails, and that path waits the spec's DestroyTimeout (11 s) for a Termination
	// round-trip. A context deadline makes Handshake give up on the handshake, but
	// it does not shorten that teardown wait, so a peer that sends a SessionRequest
	// and then goes silent would hold this worker's admission slot for the full 11 s
	// after its own timeout expired. Measured: a 400 ms handshake timeout still held
	// the slot 11.01 s. With a 64-slot budget that is enough for a spoofed-source
	// flood to keep genuine peers out of the transport.
	//
	// TriggerForceDestroy is go-noise's own cancellation for that wait — its
	// listener.Close() uses it for exactly this reason — so arm it just past the
	// handshake deadline and stop it the moment the handshake returns.
	watchdogDone := new(atomic.Bool)
	watchdog := time.AfterFunc(handshakeTimeout+handshakeWatchdogGrace, func() {
		if watchdogDone.Load() {
			return
		}
		// Only for a connection that never got established: an established session
		// must keep its normal Termination behaviour.
		if conn.GetState() == ssu2noise.StateEstablished {
			return
		}
		t.reachMetrics.handshakeWatchdogsFired.Add(1)
		conn.TriggerForceDestroy()
	})

	err := conn.Handshake(handshakeCtx)
	watchdogDone.Store(true)
	watchdog.Stop()

	if err != nil {
		t.reachMetrics.inboundHandshakeFailures.Add(1)
		t.logger.WithFields(map[string]interface{}{
			"remote_addr": remoteAddr,
		}).WithError(err).Debug("Inbound SSU2 handshake failed; dropping connection")
		closeConnImmediately(conn)
		return
	}

	// The handshake is what authenticates the peer, and it is what populates
	// the replay material from the validated SessionRequest. Both the duplicate
	// check and the anti-replay check inside trackInboundConnection are only
	// meaningful past this point.
	if err := t.checkSessionLimit(); err != nil {
		t.logger.WithFields(map[string]interface{}{
			"session_count": t.GetSessionCount(),
			"max_sessions":  cfg.GetMaxSessions(),
			"remote_addr":   remoteAddr,
		}).Warn("SSU2 session limit reached after successful handshake; dropping connection")
		closeConnImmediately(conn)
		return
	}

	tracked, isFresh := t.trackInboundConnection(conn)
	if !isFresh {
		// Duplicate or replay: trackInboundConnection already unreserved the
		// slot and closed the connection.
		return
	}

	// Mark the connection as accepted to prevent dual-ownership via promotion.
	// Use MarkAccepted to handle CAS atomically and avoid clobbering a
	// concurrent promotion (X-3).
	peerHash := t.extractPeerHash(tracked)
	originalConn := transport.UnwrapTrackedConn(tracked)
	if !t.sessionRegistry.MarkAccepted(peerHash, originalConn) {
		// Promotion race: a concurrent GetSession won. The promoted session owns
		// the connection now. Do NOT close tracked: its onClose would remove the
		// live promoted session from the map. The wrapper is GC'd harmlessly, and
		// the slot stays reserved for that session's own cleanup to release.
		t.logger.WithFields(map[string]interface{}{
			"remote_addr": remoteAddr,
			"peer_hash":   logutil.HashPrefix(peerHash),
		}).Debug("Inbound SSU2 connection promoted concurrently; not delivering to Accept")
		return
	}

	sendCtx, sendCancel := context.WithTimeout(context.Background(), inboundQueueSendTimeout)
	defer sendCancel()

	queueLen := len(t.pendingConns)
	if queueLen == pendingConnsQueueSize {
		t.reachMetrics.pendingConnsQueueFullEvents.Add(1)
	}
	for old := t.reachMetrics.maxPendingConnsQueueDepth.Load(); uint64(queueLen) > old; {
		if t.reachMetrics.maxPendingConnsQueueDepth.CompareAndSwap(old, uint64(queueLen)) {
			break
		}
		old = t.reachMetrics.maxPendingConnsQueueDepth.Load()
	}

	select {
	case t.pendingConns <- tracked:
		t.reachMetrics.inboundHandshakeSuccess.Add(1)
	case <-sendCtx.Done():
		t.reachMetrics.queueSendTimeouts.Add(1)
		t.logger.WithFields(map[string]interface{}{
			"remote_addr":   remoteAddr,
			"queue_timeout": inboundQueueSendTimeout,
		}).Warn("Inbound SSU2 connection dropped: pending queue send timeout (Accept consumer too slow?)")
		tracked.Close()
	case <-t.ctx.Done():
		tracked.Close()
	}
}

// closeConnImmediately tears down a connection without waiting the spec's
// DestroyTimeout for a Termination round-trip. go-noise documents
// CloseImmediate for exactly this case — a session abandoned before it was ever
// established — and its absence is what let one unauthenticated SessionRequest
// occupy an accept path for 11 seconds. Falls back to Close for connections from
// a test double that does not implement it.
func closeConnImmediately(conn net.Conn) {
	if conn == nil {
		return
	}
	if immediate, ok := conn.(interface{ CloseImmediate() error }); ok {
		_ = immediate.CloseImmediate()
		return
	}
	_ = conn.Close()
}

// trackInboundConnection registers the accepted connection for session counting
// and wraps it to ensure cleanup on close. Returns (wrappedConn, isFresh) where
// isFresh=true if this was a new insertion, or isFresh=false if a duplicate was detected.
// On duplicate detection, the duplicate is closed and the reserved slot is unreserved.
// After connection registration, check replay status of peer.
// This prevents attackers from replaying the initial Noise handshake message.
func (t *SSU2Transport) trackInboundConnection(conn net.Conn) (net.Conn, bool) {
	peerHash := t.extractPeerHash(conn)
	if !t.sessionRegistry.TrackInboundConnection(conn, peerHash) {
		// Duplicate detected: unreserve the slot and close this connection.
		t.sessionRegistry.DecrementCountSafe()
		closeConnImmediately(conn)
		t.logger.WithFields(map[string]interface{}{
			"remote_addr": conn.RemoteAddr().String(),
			"peer_hash":   logutil.HashPrefix(peerHash),
		}).Debug("Duplicate inbound SSU2 connection detected and closed; reservation unreserved")
		return conn, false // Mark as duplicate
	}

	// Check replay status of inbound connection.
	// Primary path: use go-noise replay material from the validated
	// SessionRequest via conn.GetReplayToken(). See checkConnectionReplay()
	// for nil-token fallback behavior.
	if t.checkConnectionReplay(conn) {
		// Replay detected. We must remove the registry entry we just inserted
		// (peerHash -> conn), not merely unreserve the slot: otherwise the dead
		// connection lingers under the peer hash and every later inbound
		// connection from that peer is rejected as a "duplicate" until an
		// outbound dial happens to replace the entry — permanently black-holing
		// an inbound-only peer (I2P-C-1). RemoveIfSession deletes the entry only
		// if it still holds our conn and decrements the count exactly once on
		// success, so it both clears the entry and unreserves the slot, and is
		// safe against a concurrent outbound promotion.
		t.sessionRegistry.RemoveIfSession(peerHash, conn)
		closeConnImmediately(conn)
		t.logger.WithFields(map[string]interface{}{
			"remote_addr": conn.RemoteAddr().String(),
			"peer_hash":   logutil.HashPrefix(peerHash),
		}).Warn("SSU2 anti-replay check rejected inbound connection (possible replay attack)")
		return conn, false // Mark as replay
	}

	// Auto-initiate a PeerTest against the first 3 peers that connect (D3).
	if ssu2Conn, ok := conn.(*ssu2noise.SSU2Conn); ok {
		t.maybeAutoInitiatePeerTest(ssu2Conn.RemoteAddr())
	}
	return transport.NewTrackedConn(conn, func() {
		t.removeInboundConnection(peerHash, conn)
	}), true // Mark as fresh
}

// removeInboundConnection removes the registry entry of an inbound connection,
// unless a session has taken it over: that one removes itself when it closes.
func (t *SSU2Transport) removeInboundConnection(peerHash data.Hash, conn net.Conn) {
	entry, _ := t.sessionRegistry.Load(peerHash)
	if owner, accepted := transport.AcceptedConnValue(entry); entry == conn || accepted && owner == conn {
		t.sessionRegistry.RemoveIfSession(peerHash, entry)
	}
}

// AdoptAcceptedSession registers the session the router built on a connection
// from Accept, so that GetSession reuses it and peer tests find it.
func (t *SSU2Transport) AdoptAcceptedSession(peerHash data.Hash, session *SSU2Session) {
	session.AppendCleanupCallback(func() { t.sessionRegistry.RemoveIfSession(peerHash, session) })
	if t.sessionRegistry.AdoptAccepted(peerHash, net.Conn(session.Conn()), session) && session.GetContext().Err() != nil {
		// It closed before the callback was in place.
		t.sessionRegistry.RemoveIfSession(peerHash, session)
	}
}

func (t *SSU2Transport) extractPeerHash(conn net.Conn) data.Hash {
	return transport.DeriveConnectionHash(conn, func() (data.Hash, bool) {
		if ssu2Addr, ok := conn.RemoteAddr().(*ssu2noise.SSU2Addr); ok {
			return ssu2Addr.RouterHash(), true
		}
		return data.Hash{}, false
	}, peerHashMarkerByte)
}

// checkConnectionReplay performs anti-replay validation for an inbound SSU2 connection.
// Primary path (preferred): when conn is *ssu2noise.SSU2Conn and SessionRequest
// has been validated, use conn.GetReplayToken() directly for replay-cache checks.
func (t *SSU2Transport) checkConnectionReplay(conn net.Conn) bool {
	if t.handler == nil {
		// Handler not initialized; cannot check replay (should not happen in normal operation)
		return false
	}

	if ssu2Conn, ok := conn.(*ssu2noise.SSU2Conn); ok {
		return t.checkReplayToken(ssu2Conn.GetReplayToken(), conn.RemoteAddr().String())
	}

	return false
}

// checkReplayToken performs replay-cache validation from SessionRequest replay
// material. A nil token indicates replay material is not yet available.
func (t *SSU2Transport) checkReplayToken(replayToken []byte, remoteAddr string) bool {
	if replayToken != nil {
		return t.handler.CheckReplay(replayTokenToReplayKey(replayToken))
	}

	// Nil replay token means SessionRequest replay material is not yet available.
	// Track deferred checks for observability and triage.
	t.reachMetrics.replayChecksDeferred.Add(1)
	t.logger.WithField("remote_addr", remoteAddr).Debug("SSU2 replay token unavailable (not yet validated); deferring replay check")
	return false
}

// replayTokenToReplayKey converts replay token bytes into the fixed-size key used
// by the transport replay cache.
// If token length is exactly 32 bytes, it is used directly. Otherwise we hash
// it to 32 bytes to preserve deterministic replay-key semantics.
func replayTokenToReplayKey(token []byte) [32]byte {
	if len(token) == routerHashSize {
		var replayKey [32]byte
		copy(replayKey[:], token)
		return replayKey
	}
	return sha256.Sum256(token)
}

// Addr returns the network address the transport is bound to.
// It reads the listener's bound address, which reflects the actual port after
// NAT traversal and may differ from the configured listener address.
func (t *SSU2Transport) Addr() net.Addr {
	t.identityMu.RLock()
	l := t.listener
	t.identityMu.RUnlock()
	if l == nil {
		return nil
	}
	return l.Addr()
}

// SetPeerConnNotifier wires a connection-outcome notifier into the transport.
// Call this after construction to enable PeerTracker feedback.
func (t *SSU2Transport) SetPeerConnNotifier(n transport.PeerConnNotifier) {
	t.peerConnNotifier.Store(n)
}

// AttachTransportCallbacks wires transport-level NAT/relay callbacks into the
// provided session so inbound sessions created outside transport internals can
// use the same callback path as transport-managed sessions.
func (t *SSU2Transport) AttachTransportCallbacks(session *SSU2Session) {
	if t == nil || session == nil {
		return
	}
	session.SetTransportCallbacks(t.buildTransportCallbacks(session))
}

// getPeerConnNotifier returns the current PeerConnNotifier, or nil if none is set.
func (t *SSU2Transport) getPeerConnNotifier() transport.PeerConnNotifier {
	if v := t.peerConnNotifier.Load(); v != nil {
		return v.(transport.PeerConnNotifier)
	}
	return nil
}

// recordPeerAttempt notifies the PeerTracker of a dial attempt if wired.
func (t *SSU2Transport) recordPeerAttempt(hash data.Hash) {
	if n := t.getPeerConnNotifier(); n != nil {
		n.RecordTransportAttempt(hash.Bytes(), "ssu2")
	}
}

// recordPeerFailure notifies the PeerTracker of a dial failure. If the error
// is ErrInvalidRouterInfo, the peer is marked as permanently unreachable.
func (t *SSU2Transport) recordPeerFailure(hash data.Hash, err error) {
	if t.isClosed() {
		return // our shutdown says nothing about the peer
	}
	if n := t.getPeerConnNotifier(); n != nil {
		if errors.Is(err, ErrInvalidRouterInfo) {
			n.RecordPermanentFailureTransport(hash.Bytes(), "ssu2", "no_reachable_ssu2_address")
		} else {
			n.RecordTransportFailure(hash.Bytes(), "ssu2", err.Error())
		}
	}
}

// recordPeerSuccess notifies the PeerTracker of a successful connection.
func (t *SSU2Transport) recordPeerSuccess(hash data.Hash, latencyMs int64) {
	if n := t.getPeerConnNotifier(); n != nil {
		n.RecordTransportSuccess(hash.Bytes(), "ssu2", latencyMs)
	}
}

// SetIdentity updates the router identity used for new inbound sessions, over
// the existing socket. It re-derives the Noise crypto keys and publishes them
// to the listener in place.
//
// The listener is deliberately NOT recreated. Per the transport.Transport
// contract an already-bound transport updates its identity rather than
// rebinding, and rebinding could never have worked: the old listener has to
// stay open for the swap to be atomic, and a second bind to the same UDP port
// fails with EADDRINUSE. Identity is consumed per session — go-noise reads the
// static key when creating each session — so publishing a new config is enough.
//
// The previous implementation called stopNATManagers before rebinding and then
// returned the rebind error, so a single SetIdentity call left the relay,
// peer-test, hole-punch and key-rotation managers permanently nil: hole
// punching, relay registration and intro-key publication in the RouterInfo all
// silently stopped working. Updating in place has no such failure mode.
// See also [SSU2Transport].
func (t *SSU2Transport) SetIdentity(ident router_info.RouterInfo) error {
	identHash, err := ident.IdentHash()
	if err != nil {
		return oops.Wrapf(err, "failed to get router identity hash")
	}
	t.logger.WithField("router_hash", logutil.HashPrefix(identHash)).Info("Updating SSU2 transport identity")

	ssu2Config, err := createSSU2Config(ident)
	if err != nil {
		return WrapSSU2Error(err, "updating identity")
	}

	if err := initializeCryptoKeys(ssu2Config, t.keystore); err != nil {
		return oops.Wrapf(err, "failed to reinitialize crypto keys")
	}

	// createSSU2Config + initializeCryptoKeys reproduce only what construction
	// sets. IntroKey and the obfuscation settings are populated later, by
	// initKeyManagement, on the shared config pointer — they are persistent
	// per working directory rather than derived from the identity, so they must
	// be carried over. Dropping them would clear the listener's inbound header
	// protector and disable ChaCha obfuscation for new sessions.
	oldCfg := t.config.Load()
	if live := oldCfg.SSU2Config; live != nil {
		ssu2Config.IntroKey = live.IntroKey
		ssu2Config.EnableChaChaObfuscation = live.EnableChaChaObfuscation
		ssu2Config.ObfuscationIV = live.ObfuscationIV
	}
	// createSSU2Config starts from go-noise's defaults, which do not carry this
	// transport's limits, so re-publish them or an identity update would silently
	// restore the listener's 65536 session cap and turn source-address
	// validation back off.
	applyListenerLimits(ssu2Config, oldCfg)

	t.identityMu.Lock()
	newCfg := *oldCfg // Copy-on-write, mirroring the NTCP2 pattern
	newCfg.SSU2Config = ssu2Config
	t.config.Store(&newCfg) // Atomic config store
	t.identity = ident
	listener := t.listener
	t.identityMu.Unlock()

	// Publish to the listener last, so no session is created with the new
	// identity while the transport still reports the old one. The listener
	// rebuilds its intro-key protector from the carried-over IntroKey.
	if listener != nil {
		if err := listener.UpdateIdentity(ssu2Config); err != nil {
			return WrapSSU2Error(err, "updating listener identity")
		}
	}

	// The NAT managers hold the listener through path.ListenerRef (GetAddr
	// only) and read the transport config live, so they stay valid across an
	// in-place update and are deliberately left running.
	t.logger.WithField("address", t.Addr().String()).Info("SSU2 transport identity updated in place")
	return nil
}

// UpdateLocalRouterInfo replaces the stored local RouterInfo with a re-signed
// version that carries this transport's address, without touching anything else.
// It is the SSU2 counterpart of [NTCP2Transport.UpdateLocalRouterInfo] and exists
// because the RouterInfo the transport was constructed with is a snapshot: the
// router adds each transport address to its RouterInfo and re-signs it as it
// builds the transports in turn, so the copy handed to this constructor predates
// any address added afterwards.
//
// That staleness is not cosmetic. [SSU2Transport.attachLocalRouterInfo] embeds
// this RouterInfo in the SessionConfirmed message, and i2pd's
// SSU2Session::ProcessSessionConfirmed takes the expected static key from the
// SSU2 address of the RouterInfo *in that message*. A RouterInfo still holding
// only the NTCP2 address has no SSU2 address to read, so i2pd logs "Wrong static
// key in SessionConfirmed" and drops the session even though the Noise-authenticated
// key is correct.
//
// Unlike [SSU2Transport.SetIdentity] this is a plain address/caps refresh: the
// identity, the crypto keys, the listener, the intro key, the obfuscation config
// and the NAT managers are all left exactly as they are, because none of them
// change when a transport address is added to an already-published identity.
//
// The new RouterInfo's SSU2 `s=` must match the live static key; if it does not,
// the update is rejected and the previous RouterInfo is kept, since every
// subsequent outbound handshake would otherwise be closed by the peer.
func (t *SSU2Transport) UpdateLocalRouterInfo(ri router_info.RouterInfo) {
	cfg := t.config.Load()
	if cfg == nil || cfg.SSU2Config == nil {
		t.logger.Error("UpdateLocalRouterInfo: transport config is not initialized, keeping the current RouterInfo")
		return
	}

	if err := verifyLocalRouterInfoMatchesStaticKey(ri, cfg.SSU2Config.StaticKey); err != nil {
		t.logger.WithError(err).Error(
			"UpdateLocalRouterInfo: new RouterInfo's SSU2 `s=` does not match the " +
				"live static key — all subsequent outbound SSU2 handshakes will " +
				"succeed cryptographically but be closed by remote peers (i2pd " +
				"\"Wrong static key in SessionConfirmed\"). Investigate the call " +
				"site that supplied this RouterInfo.",
		)
		return
	}

	t.identityMu.Lock()
	prevCount := t.identity.RouterAddressCount()
	t.identity = ri
	t.identityMu.Unlock()

	t.logger.WithFields(logger.Fields{
		"prev_addr_count": prevCount,
		"addr_count":      ri.RouterAddressCount(),
	}).Debug("SSU2 local RouterInfo refreshed for SessionConfirmed")
}

// LocalRouterInfo returns the RouterInfo this transport sends in outbound
// SessionConfirmed messages. It is the read side of [UpdateLocalRouterInfo] and
// is exposed so callers (and tests) can confirm the transport holds the same
// RouterInfo the router publishes and floods.
func (t *SSU2Transport) LocalRouterInfo() router_info.RouterInfo {
	t.identityMu.RLock()
	defer t.identityMu.RUnlock()
	return t.identity
}

// verifyLocalRouterInfoMatchesStaticKey derives the X25519 public key from the
// transport's static private key and checks that at least one SSU2 RouterAddress
// in localRI publishes that exact key as its "s=" option. This mirrors the check
// i2pd performs on the RouterInfo carried in SessionConfirmed: it reads the
// expected key from that message's SSU2 address, so a RouterInfo with no SSU2
// address — or with a stale one — fails regardless of the handshake key.
func verifyLocalRouterInfoMatchesStaticKey(localRI router_info.RouterInfo, staticPriv []byte) error {
	if len(staticPriv) != staticKeySize {
		return oops.Errorf("static key is %d bytes (want %d)", len(staticPriv), staticKeySize)
	}
	derivedPubKey, err := curve25519.X25519(staticPriv, curve25519.Basepoint)
	if err != nil {
		return oops.Wrapf(err, "failed to derive Curve25519 public key from static private key")
	}

	var publishedKeys [][]byte
	var ssu2Count int
	for _, addr := range localRI.RouterAddresses() {
		if !isSSU2Transport(addr) {
			continue
		}
		ssu2Count++
		published, err := addr.StaticKey()
		if err != nil {
			continue
		}
		publishedKeys = append(publishedKeys, published[:])
	}

	for _, pubKey := range publishedKeys {
		if subtle.ConstantTimeCompare(pubKey, derivedPubKey) == 1 {
			return nil
		}
	}

	return oops.
		Code("STATIC_KEY_RI_MISMATCH").
		With("derived_public_key_b64", encodeBase64(derivedPubKey)).
		With("ssu2_address_count", ssu2Count).
		Errorf("derived public key from live SSU2 static private key is not "+
			"published as `s=` in any of %d SSU2 router addresses", ssu2Count)
}

// GetSession obtains a transport session with a router given its RouterInfo.
// It tries direct dial first; if the peer only advertises introducer addresses
// and a RouterLookupFunc is configured, it falls back to the relay path.
func (t *SSU2Transport) GetSession(routerInfo router_info.RouterInfo) (transport.TransportSession, error) {
	routerHash, err := routerInfo.IdentHash()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to get router hash")
	}

	if session, found := t.findExistingSession(routerHash); found {
		return session, nil
	}

	// Atomic config snapshot
	cfg := t.config.Load()
	// canRelay is true when the peer advertises usable introducers and we can
	// look up the introducer RouterInfos. Despite its name, HasIntroducerOnly...
	// simply reports whether any SSU2 address carries introducer entries.
	canRelay := cfg.RouterLookupFunc != nil && HasIntroducerOnlySSU2Address(&routerInfo)

	if HasDialableSSU2Address(&routerInfo) {
		session, dialErr := t.createOutboundSession(routerInfo, routerHash)
		if dialErr == nil {
			return session, nil
		}
		// Direct SSU2 dial failed. When the peer also advertises introducers,
		// fall back to a relayed (introducer) dial. This is the primary
		// reachability path for firewalled / symmetric-NAT peers — and for us
		// when our own egress cannot complete a direct handshake: the direct
		// address is unreachable but the peer stays reachable via relay. Without
		// this fallback a firewalled router never grows its NetDB past the
		// reseed floor because exploration dials never complete.
		if canRelay && !t.isClosed() {
			t.logger.WithFields(map[string]interface{}{
				"router_hash":  logutil.HashPrefix(routerHash),
				"direct_error": dialErr.Error(),
			}).Debug("direct SSU2 dial failed; attempting introducer fallback")
			introSession, introErr := t.dialViaIntroducer(routerInfo, routerHash)
			if introErr == nil {
				return introSession, nil
			}
			return nil, oops.Wrapf(introErr, "direct SSU2 dial failed (%v) and introducer fallback failed", dialErr)
		}
		return nil, dialErr
	}

	if canRelay {
		return t.dialViaIntroducer(routerInfo, routerHash)
	}

	err = oops.Wrapf(ErrInvalidRouterInfo, "no reachable SSU2 address for router %x", routerHash[:logHashPrefixBytes])
	t.recordPeerAttempt(routerHash)
	t.recordPeerFailure(routerHash, err)
	return nil, err
}

func (t *SSU2Transport) findExistingSession(routerHash data.Hash) (transport.TransportSession, bool) {
	existing, exists := t.sessionRegistry.Load(routerHash)
	if !exists {
		return nil, false
	}

	return t.resolveSessionFromMap(existing, routerHash)
}

// resolveSessionFromMap resolves session from map entry (either live session or connection to promote).
func (t *SSU2Transport) resolveSessionFromMap(existing interface{}, routerHash data.Hash) (transport.TransportSession, bool) {
	if session, ok := existing.(*SSU2Session); ok {
		if !session.IsAlive() {
			t.sessionRegistry.RemoveIfSession(routerHash, session)
			return nil, false
		}
		return session, true
	}

	// Skip connections already delivered to Accept() (X-2 fix).
	// The Accept() consumer owns the socket; promotion would create dual ownership.
	if transport.IsAcceptedConn(existing) {
		return nil, false
	}

	if conn, ok := existing.(net.Conn); ok {
		return t.promoteInboundConnection(conn, existing, routerHash)
	}
	return nil, false
}

func (t *SSU2Transport) promoteInboundConnection(conn net.Conn, original interface{}, routerHash data.Hash) (transport.TransportSession, bool) {
	// Defensive check: refuse to promote an acceptedConn (X-2 fix).
	// This should never happen if resolveSessionFromMap is correct, but
	// defense-in-depth prevents dual socket ownership.
	if transport.IsAcceptedConn(original) {
		t.logger.WithFields(map[string]interface{}{
			"router_hash": logutil.HashPrefix(routerHash),
		}).Error("Refusing to promote acceptedConn (already delivered to Accept)")
		return nil, false
	}

	ssu2Conn, ok := conn.(*ssu2noise.SSU2Conn)
	if !ok {
		return nil, false
	}
	// Atomic config snapshot
	cfg := t.config.Load()
	promoted := NewSSU2SessionDeferred(ssu2Conn, t.ctx, t.logger)
	promoted.maxRetransmit = cfg.GetMaxRetransmissions()
	promoted.SetTransportCallbacks(t.buildTransportCallbacks(promoted))

	// Start workers AFTER CAS succeeds, not before.
	// Starting workers before CAS means losers have running workers that may
	// interfere with the winner's connection (frame corruption, data races).
	// The old comment claimed this "ensures no other goroutine sees a session
	// without running workers," but that's a non-issue: only the winner is
	// visible in the map, and we start its workers immediately after CAS.

	// Use SessionRegistry.Promote to handle CAS, callback setup, and worker startup atomically
	promoteOpts := transport.PromoteOptions{
		PreflightCheck: func() error {
			// Pre-flight check: verify session is in map before starting workers
			if mapValue, exists := t.sessionRegistry.Load(routerHash); !exists {
				t.logger.WithField("router_hash", logutil.HashPrefix(routerHash)).
					Error("CAS succeeded but session missing from map before StartWorkers")
				return fmt.Errorf("session not in map")
			} else if mapSession, ok := mapValue.(*SSU2Session); !ok || mapSession != promoted {
				t.logger.WithField("router_hash", logutil.HashPrefix(routerHash)).
					Error("CAS succeeded but wrong session in map before StartWorkers")
				return fmt.Errorf("wrong session in map")
			}
			return nil
		},
		SetCallback: func(callback func()) {
			promoted.SetCleanupCallback(callback)
		},
		StartWorkers: func() {
			promoted.StartWorkers()
			t.logger.WithFields(map[string]interface{}{
				"router_hash": logutil.HashPrefix(routerHash),
			}).Debug("Promoted inbound net.Conn to SSU2Session")
		},
	}

	result, ok := t.sessionRegistry.Promote(routerHash, original, promoted, promoteOpts)
	if ok {
		// Successfully promoted (session was already in map, just replaced the value)
		return result.(*SSU2Session), true
	}

	// Promotion CAS failed. Another goroutine won the promotion race — close our duplicate.
	// Workers will exit cleanly due to context.Done().
	promoted.DetachConn()
	_ = promoted.Close()

	// Return the winner if it exists
	if winner, exists := t.sessionRegistry.Load(routerHash); exists {
		if winnerSession, ok := winner.(*SSU2Session); ok {
			return winnerSession, true
		}
	}
	return nil, false
}

func (t *SSU2Transport) createOutboundSession(routerInfo router_info.RouterInfo, routerHash data.Hash) (transport.TransportSession, error) {
	if err := t.reserveOutboundSlot(); err != nil {
		return nil, err
	}

	// Use deferred cleanup - only unreserve if slotUsed is false
	slotUsed := false
	defer func() {
		if !slotUsed {
			t.unreserveSessionSlot()
		}
	}()

	dialConfig, remoteUDPAddr, err := t.prepareDialConfig(routerInfo)
	if err != nil {
		t.recordPeerAttempt(routerHash)
		t.recordPeerFailure(routerHash, err)
		return nil, err
	}

	t.recordPeerAttempt(routerHash)
	dialStart := time.Now()
	conn, err := t.dialWithTimeout(remoteUDPAddr, dialConfig, DefaultHandshakeTimeout)
	if err != nil {
		t.recordPeerFailure(routerHash, err)
		t.logger.WithFields(map[string]interface{}{
			"router_hash": logutil.HashPrefix(routerHash),
			"error":       err.Error(),
		}).Info("SSU2 outbound dial failed")
		return nil, WrapSSU2Error(err, "dialing SSU2 connection")
	}

	session, newSlotUsed, err := t.registerOrReuseSession(conn, routerHash)
	slotUsed = newSlotUsed
	if err != nil {
		return nil, err
	}

	t.recordPeerSuccess(routerHash, time.Since(dialStart).Milliseconds())
	return session, nil
}

// done returns a channel that is closed when the transport closes.
func (t *SSU2Transport) done() <-chan struct{} {
	if t.ctx == nil {
		return nil
	}
	return t.ctx.Done()
}

func (t *SSU2Transport) isClosed() bool {
	select {
	case <-t.done():
		return true
	default:
		return false
	}
}

// dialWithTimeout is dialOutbound with a limit on the wait, which also ends when
// the transport closes. After a failed handshake go-noise spends another 11 s
// closing a session that never existed, which finishes in the background.
func (t *SSU2Transport) dialWithTimeout(remoteAddr *net.UDPAddr, dialConfig *ssu2noise.SSU2Config, timeout time.Duration) (*ssu2noise.SSU2Conn, error) {
	type dialResult struct {
		conn *ssu2noise.SSU2Conn
		err  error
	}
	done := make(chan dialResult, 1)
	go func() {
		conn, err := t.dialOutbound(remoteAddr, dialConfig)
		done <- dialResult{conn, err}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var err error
	select {
	case r := <-done:
		if r.err != nil || !t.isClosed() {
			return r.conn, r.err
		}
		done <- r
		err = errTransportClosed
	case <-timer.C:
		err = oops.Errorf("SSU2 handshake timeout after %s", timeout)
	case <-t.done():
		err = errTransportClosed
	}
	go func() {
		if r := <-done; r.conn != nil {
			closeConnImmediately(r.conn)
		}
	}()
	return nil, err
}

// dialOutbound establishes an outbound SSU2 connection to remoteAddr using
// dialConfig. When a listener is bound, the dial is multiplexed over the
// listener's socket via DialSSU2ViaListener so the outbound SessionRequest
// originates from our advertised port. This is essential for firewalled /
// symmetric-NAT reachability and for introducer hole-punching, which only opens
// the NAT mapping for the advertised port. When no listener is bound (dial-only
// configuration or pre-bind startup), it falls back to an ephemeral-socket dial
// where go-noise allocates a throwaway socket internally.
func (t *SSU2Transport) dialOutbound(remoteAddr *net.UDPAddr, dialConfig *ssu2noise.SSU2Config) (*ssu2noise.SSU2Conn, error) {
	// Snapshot the listener under identityMu to avoid a race with SetIdentity /
	// Close, matching the pattern used by Accept() and Addr().
	t.identityMu.RLock()
	listener := t.listener
	t.identityMu.RUnlock()

	var conn *ssu2noise.SSU2Conn
	var err error
	if listener != nil {
		conn, err = listener.DialSSU2ViaListener(t.ctx, remoteAddr, dialConfig)
	} else {
		conn, err = ssu2noise.DialSSU2WithHandshakeContext(t.ctx, nil, remoteAddr, dialConfig)
	}
	if err != nil {
		return nil, err
	}

	// go-noise fills the remote address with dialConfig.RouterHash, which is our
	// own hash. Relay and peer test signatures cover the peer's.
	if addr, ok := conn.RemoteAddr().(*ssu2noise.SSU2Addr); ok && dialConfig.RemoteRouterHash != nil {
		addr.UpdateRouterHash(*dialConfig.RemoteRouterHash)
	}
	return conn, nil
}

// prepareDialConfig creates the dial configuration for an outbound SSU2 session.
func (t *SSU2Transport) prepareDialConfig(routerInfo router_info.RouterInfo) (*ssu2noise.SSU2Config, *net.UDPAddr, error) {
	remoteUDPAddr, err := resolveRemoteAddr(routerInfo)
	if err != nil {
		return nil, nil, err
	}

	dialConfig, err := t.createBaseDialConfig()
	if err != nil {
		return nil, nil, err
	}

	if err := t.applyRemotePeerConfig(dialConfig, routerInfo); err != nil {
		return nil, nil, err
	}

	return dialConfig, remoteUDPAddr, nil
}

// resolveRemoteAddr extracts and resolves the remote peer's SSU2 UDP address.
func resolveRemoteAddr(routerInfo router_info.RouterInfo) (*net.UDPAddr, error) {
	ssu2Addr, err := ExtractSSU2Addr(routerInfo)
	if err != nil {
		return nil, WrapSSU2Error(err, "extracting SSU2 address")
	}
	remoteUDPAddr, err := net.ResolveUDPAddr("udp", ssu2Addr.String())
	if err != nil {
		return nil, WrapSSU2Error(err, "resolving remote UDP address")
	}
	return remoteUDPAddr, nil
}

// createBaseDialConfig creates an SSU2 dial config with our identity and crypto keys.
func (t *SSU2Transport) createBaseDialConfig() (*ssu2noise.SSU2Config, error) {
	t.identityMu.RLock()
	ourRI := t.identity
	identHash, err := ourRI.IdentHash()
	t.identityMu.RUnlock()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to get our identity hash")
	}

	dialConfig, err := ssu2noise.NewSSU2Config(identHash, true)
	if err != nil {
		return nil, WrapSSU2Error(err, "creating dial config")
	}
	// Write our own network ID into the handshake headers so a testnet dial does
	// not send the mainline default of 2 (the peer requires a match).
	applyNetworkIDFromIdentity(dialConfig, ourRI)

	if err := initializeCryptoKeys(dialConfig, t.keystore); err != nil {
		return nil, err
	}

	if ik := t.GetIntroKey(); len(ik) == introKeySize {
		dialConfig.IntroKey = ik
	}

	if err := t.attachLocalRouterInfo(dialConfig); err != nil {
		return nil, err
	}
	return dialConfig, nil
}

// attachLocalRouterInfo serializes our local RouterInfo and attaches it to the
// dial config so it is transmitted in the SSU2 SessionConfirmed message.
// Without this, go-noise falls back to sending only our 32-byte RouterHash, which
// i2pd rejects during strict static-key verification: a bare hash does not contain
// an SSU2 address with the "s" (static key) parameter, so the responder cannot
// match the Noise-authenticated key and terminates the session. Mirrors the NTCP2
// transport's msg3 RouterInfo handling (attachLocalRouterInfo).
func (t *SSU2Transport) attachLocalRouterInfo(dialConfig *ssu2noise.SSU2Config) error {
	t.identityMu.RLock()
	localRI := t.identity
	t.identityMu.RUnlock()

	riBytes, err := localRI.Bytes()
	if err != nil {
		return oops.Wrapf(err, "cannot serialize local RouterInfo for SSU2 SessionConfirmed")
	}
	if len(riBytes) == 0 {
		return oops.Errorf("local RouterInfo serialized to zero bytes; cannot send SSU2 SessionConfirmed")
	}
	dialConfig.WithLocalRouterInfo(riBytes)
	return nil
}

// applyRemotePeerConfig sets the remote router hash, static key, and intro key on the dial config.
func (t *SSU2Transport) applyRemotePeerConfig(dialConfig *ssu2noise.SSU2Config, routerInfo router_info.RouterInfo) error {
	remoteHash, err := routerInfo.IdentHash()
	if err != nil {
		return oops.Wrapf(err, "failed to get remote router hash")
	}
	dialConfig.WithRemoteRouterHash(remoteHash)

	remoteStaticKey, err := extractRemoteStaticKey(routerInfo)
	if err != nil {
		return WrapSSU2Error(err, "extracting remote static key")
	}
	dialConfig.WithRemoteStaticKey(remoteStaticKey)

	remoteIK, err := ExtractSSU2IntroKey(routerInfo)
	if err != nil {
		return WrapSSU2Error(err, "extracting remote SSU2 intro key")
	}
	dialConfig.RemoteIntroKey = remoteIK

	return nil
}

// extractRemoteStaticKey extracts the X25519 static public key from a remote
// router's SSU2 address. This key is required for the Noise XK handshake.
func extractRemoteStaticKey(routerInfo router_info.RouterInfo) ([]byte, error) {
	for _, addr := range routerInfo.RouterAddresses() {
		if !isSSU2Transport(addr) {
			continue
		}
		sk, err := addr.StaticKey()
		if err != nil {
			continue
		}
		return sk[:], nil
	}
	return nil, oops.Errorf("no SSU2 address with static key found in RouterInfo")
}

// registerOrReuseSession creates a new session or returns an existing one for the router hash.
// Returns the session, a boolean indicating if a new slot is used, and any error.
// If it is not used, the caller releases the slot it reserved, also after an error.
func (t *SSU2Transport) registerOrReuseSession(conn *ssu2noise.SSU2Conn, routerHash data.Hash) (*SSU2Session, bool, error) {
	// Atomic config snapshot
	cfg := t.config.Load()
	session := NewSSU2SessionDeferred(conn, t.ctx, t.logger)
	session.maxRetransmit = cfg.GetMaxRetransmissions()
	session.SetTransportCallbacks(t.buildTransportCallbacks(session))

	// Start workers AFTER LoadOrStore succeeds, not before.
	// Starting workers before LoadOrStore means losers have running workers that
	// may interfere with the winner's connection (frame corruption, data races).
	// The old comment claimed this "ensures no other goroutine sees a session
	// without running workers," but that's a non-issue: only the winner is
	// visible in the map, and we start its workers immediately after LoadOrStore.

	existing, loaded := t.sessionRegistry.LoadOrStore(routerHash, session)
	if loaded {
		// Session already exists; close our new session (workers haven't started, clean shutdown).
		_ = session.Close()
		if existingSession, ok := existing.(*SSU2Session); ok {
			return existingSession, false, nil // Reusing existing, slot not used
		}
		// Skip connections already delivered to Accept() (X-2 fix).
		// The Accept() consumer owns the socket; treat as concurrent connection attempt.
		if transport.IsAcceptedConn(existing) {
			// Close the newly dialed session since we can't reuse the accepted conn.
			return nil, false, oops.Errorf("peer has accepted connection (owned by Accept consumer)")
		}
		// Found a raw net.Conn (from Accept) — promote it to SSU2Session.
		if rawConn, ok := existing.(net.Conn); ok {
			promoted := t.promoteRawConnToSession(rawConn, routerHash, existing)
			if promoted != nil {
				return promoted, false, nil // Promoted, slot not used (already reserved by Accept)
			}
		}
		// Unexpected map entry type — delete the corrupt entry and return error.
		// This prevents future connection attempts from reusing a corrupted state.
		// The connection already closed, so we cannot recover it.
		t.sessionRegistry.Delete(routerHash)
		t.logger.WithFields(map[string]interface{}{
			"router_hash": logutil.HashPrefix(routerHash),
		}).Error("registerOrReuseSession: corrupt session map entry deleted")
		return nil, false, oops.Errorf("unexpected session map entry type")
	}

	// We won the store — start workers NOW
	// Pre-flight check: verify session is in map before starting workers
	if mapValue, exists := t.sessionRegistry.Load(routerHash); !exists {
		t.logger.WithField("router_hash", logutil.HashPrefix(routerHash)).
			Error("LoadOrStore succeeded but session missing from map before StartWorkers")
	} else if mapSession, ok := mapValue.(*SSU2Session); !ok || mapSession != session {
		t.logger.WithField("router_hash", logutil.HashPrefix(routerHash)).
			Error("LoadOrStore succeeded but wrong session in map before StartWorkers")
	}

	// Set cleanup callback BEFORE starting workers.
	// If a Close() happens between StartWorkers and SetCleanupCallback, the
	// session would be orphaned in the map because cleanup is not installed yet.
	session.SetCleanupCallback(func() {
		t.removeSession(routerHash, session)
	})

	session.StartWorkers()

	// Close may have gone through the registry before the session was in it.
	if t.isClosed() {
		closeConnImmediately(conn)
		_ = session.Close() // releases the slot
		return nil, true, errTransportClosed
	}
	return session, true, nil // New session, slot is used
}

// promoteRawConnToSession promotes a raw net.Conn (from Accept) to SSU2Session
// with registry-managed promotion logic. Mirrors NTCP2 promotion logic to handle
// simultaneous inbound/outbound connections to the same peer.
func (t *SSU2Transport) promoteRawConnToSession(rawConn net.Conn, routerHash data.Hash, existing interface{}) *SSU2Session {
	// Type-assert to *ssu2noise.SSU2Conn.
	ssu2Conn, ok := rawConn.(*ssu2noise.SSU2Conn)
	if !ok {
		// Not an SSU2Conn — cannot promote.
		t.logger.WithFields(map[string]interface{}{
			"router_hash": logutil.HashPrefix(routerHash),
			"conn_type":   fmt.Sprintf("%T", rawConn),
		}).Error("promoteRawConnToSession: cannot promote non-SSU2Conn")
		return nil
	}

	// Atomic config snapshot
	cfg := t.config.Load()
	// Create a new SSU2Session from the raw conn.
	promoted := NewSSU2SessionDeferred(ssu2Conn, t.ctx, t.logger)
	promoted.maxRetransmit = cfg.GetMaxRetransmissions()
	promoted.SetTransportCallbacks(t.buildTransportCallbacks(promoted))

	// Start workers AFTER CAS succeeds, not before.
	// Starting workers before CAS means losers have running workers that may
	// interfere with the winner's connection (frame corruption, data races).
	// The old comment claimed this "ensures no other goroutine sees a session
	// without running workers," but that's a non-issue: only the winner is
	// visible in the map, and we start its workers immediately after CAS.

	// Use SessionRegistry.Promote to handle CAS, callback setup, and worker startup atomically
	promoteOpts := transport.PromoteOptions{
		PreflightCheck: func() error {
			// Pre-flight check: verify session is in map before starting workers
			if mapValue, exists := t.sessionRegistry.Load(routerHash); !exists {
				t.logger.WithField("router_hash", logutil.HashPrefix(routerHash)).
					Error("CAS succeeded but session missing from map before StartWorkers")
				return fmt.Errorf("session not in map")
			} else if mapSession, ok := mapValue.(*SSU2Session); !ok || mapSession != promoted {
				t.logger.WithField("router_hash", logutil.HashPrefix(routerHash)).
					Error("CAS succeeded but wrong session in map before StartWorkers")
				return fmt.Errorf("wrong session in map")
			}
			return nil
		},
		SetCallback: func(callback func()) {
			promoted.SetCleanupCallback(callback)
		},
		StartWorkers: func() {
			promoted.StartWorkers()
			t.logger.WithFields(map[string]interface{}{
				"router_hash": logutil.HashPrefix(routerHash),
			}).Debug("Promoted inbound net.Conn to SSU2Session in registerOrReuseSession")
		},
	}

	result, ok := t.sessionRegistry.Promote(routerHash, existing, promoted, promoteOpts)
	if ok {
		// Successfully promoted (session was already in map, just replaced the value)
		return result.(*SSU2Session)
	}

	// Another goroutine won the promotion race — discard ours.
	// Detach the shared conn first so the loser doesn't close the winner's socket.
	// Workers will exit when Close() cancels the session context (ensures
	// workers were never started on loser, so this just cleans up session resources).
	promoted.DetachConn()
	_ = promoted.Close()
	if winner, exists := t.sessionRegistry.Load(routerHash); exists {
		if winnerSession, ok := winner.(*SSU2Session); ok {
			return winnerSession
		}
	}
	return nil
}

// Compatible returns true if we can reach this router over SSU2 — either by
// dialling it directly or by going through one of its introducers (when a
// RouterLookupFunc is configured).
func (t *SSU2Transport) Compatible(routerInfo router_info.RouterInfo) bool {
	if HasDialableSSU2Address(&routerInfo) {
		return true
	}
	// Atomic config snapshot
	cfg := t.config.Load()
	if cfg.RouterLookupFunc != nil && HasIntroducerOnlySSU2Address(&routerInfo) {
		return true
	}
	return false
}

// NATManagersHealthy returns true if NAT managers (hole-punching, peer tests, relay)
// initialized successfully. When false, the transport is in NAT-degraded mode: basic
// connections work, but NAT traversal features are unavailable.
// E-2 fix: Explicit health status visibility for monitoring and metrics.
func (t *SSU2Transport) NATManagersHealthy() bool {
	return t.natManagersHealthy.Load()
}

// Close closes the transport cleanly.
// It stops the NAT managers, closes the UDP listener, closes every active
// session, and waits for background goroutines to finish. It is idempotent.
func (t *SSU2Transport) Close() error {
	t.closeOnce.Do(func() {
		t.logger.Info("Closing SSU2 transport")
		// SA-2 fix: Set shutdown flag for visibility (no longer used for accounting gating)
		t.sessionRegistry.SetShutdown()
		t.cancel()

		// Call stopNATManagers() to properly coordinate NAT shutdown with context
		// cancellation, manager locks, and retry goroutine cleanup. This must happen before
		// manually closing any other managers to prevent races.
		stopNATManagers(t)

		// Clean up peer test retry timer (T-1 fix)
		t.peerTestRetryMu.Lock()
		if t.peerTestRetryTimer != nil {
			t.peerTestRetryTimer.Stop()
			t.peerTestRetryTimer = nil
		}
		t.peerTestRetryMu.Unlock()

		var listenerErr error
		// BUG FIX MEDIUM 1.7: Protect listener access with identityMu lock to prevent
		// races with SetIdentity() and Accept().
		t.identityMu.RLock()
		listener := t.listener
		t.identityMu.RUnlock()
		if listener != nil {
			listenerErr = listener.Close()
		}

		t.sessionRegistry.Range(func(key, value interface{}) bool {
			if session, ok := value.(*SSU2Session); ok {
				_ = session.Close()
			} else if accepted, ok := transport.AcceptedConnValue(value); ok {
				if closer, ok := accepted.(interface{ Close() error }); ok {
					_ = closer.Close()
				}
			} else if conn, ok := value.(net.Conn); ok {
				_ = conn.Close()
			}
			return true
		})

		// Every handshake worker is tracked in t.wg, so after this wait no
		// goroutine can still send on pendingConns: draining and closing it here
		// is safe, and it wakes an Accept() consumer blocked on the queue.
		t.wg.Wait()
		t.drainPendingConns()
		t.handler.Close()

		// A-4 fix: Reconcile by decrementing truly-stale sessions (those whose
		// cleanup callbacks didn't fire). With removeSession no longer gated by
		// isShuttingDown, this should find zero stale sessions in the normal case.
		var staleCount int
		t.sessionRegistry.RangeWithHash(func(hash data.Hash, value interface{}) bool {
			t.sessionRegistry.Remove(hash)
			staleCount++
			return true
		})
		if staleCount > 0 {
			t.logger.WithField("stale_sessions", staleCount).Warn("Cleanup after Close found stale sessions")
			// A-3 fix: Track how often reconciliation finds drift for monitoring.
			// This should always be zero when accounting is correct (X-2/X-3 fixes).
			t.reachMetrics.staleSessionsReconciled.Add(1)
		}
		// A-4 fix: Verify sessionCount is now 0 (all sessions properly decremented).
		// Non-zero indicates accounting bug (sessions without cleanup callbacks).
		finalCount := t.sessionRegistry.Count()
		if finalCount != 0 {
			t.logger.WithField("final_count", finalCount).Error("sessionCount non-zero after reconciliation")
		}

		t.logger.Info("SSU2 transport closed")
		t.closeErr = listenerErr
	})
	return t.closeErr
}

// drainPendingConns closes and empties the inbound pending queue. Called from
// Close() after every handshake worker has exited, so no send can race the
// close. Connections left in the queue are closed so their reserved session
// slots and registry entries are released rather than abandoned.
func (t *SSU2Transport) drainPendingConns() {
	if t.pendingConns == nil {
		return
	}
	drained := 0
	for {
		select {
		case conn := <-t.pendingConns:
			if conn != nil {
				_ = conn.Close()
				drained++
			}
		default:
			close(t.pendingConns)
			if drained > 0 {
				t.logger.WithField("drained_connections", drained).
					Debug("Drained pending SSU2 inbound connections during close")
			}
			return
		}
	}
}

// Name returns the name of this transport.
// It returns "SSU2", which higher layers use to identify and select this
// transport among the available options.
func (t *SSU2Transport) Name() string {
	return "SSU2"
}

// GetSessionCount returns the number of active sessions.
func (t *SSU2Transport) GetSessionCount() int32 {
	return t.sessionRegistry.Count()
}

// GetMaxSessions returns how many sessions this transport may have at once.
func (t *SSU2Transport) GetMaxSessions() int {
	return t.config.Load().GetMaxSessions()
}

// HasSession returns true if an active session exists for the given peer hash.
// This lets higher layers (e.g. tunnel peer selection) check reachability
// without triggering a new dial attempt. Implements transport.Transport.
//
// A session that has lost its context is not reported: nothing can be sent over
// it, and claiming otherwise keeps higher layers from redialling a peer whose
// link has already died — the reason a half-completed SSU2 handshake (finding
// 012) could occupy a slot and suppress redials for the life of the router.
// NTCP2 applies the same gate. Non-session registry entries (a raw inbound
// connection, or one already handed to Accept) are still reported.
func (t *SSU2Transport) HasSession(peerHash data.Hash) bool {
	value, ok := t.sessionRegistry.Load(peerHash)
	if !ok {
		return false
	}
	if session, isSession := value.(*SSU2Session); isSession {
		return session.IsAlive()
	}
	return true
}

// GetTotalBandwidth returns the total bytes sent and received across all active sessions.
func (t *SSU2Transport) GetTotalBandwidth() (totalBytesSent, totalBytesReceived uint64) {
	t.sessionRegistry.Range(func(_, value interface{}) bool {
		if session, ok := value.(*SSU2Session); ok {
			sent, received := session.GetBandwidthStats()
			totalBytesSent += sent
			totalBytesReceived += received
		}
		return true
	})
	return totalBytesSent, totalBytesReceived
}

func (t *SSU2Transport) checkSessionLimit() error {
	// Atomic config snapshot
	cfg := t.config.Load()
	maxSessions := cfg.GetMaxSessions()

	if t.sessionRegistry.CheckLimitAndIncrement(maxSessions) {
		return nil
	}
	return ErrConnectionPoolFull
}

func (t *SSU2Transport) unreserveSessionSlot() {
	t.sessionRegistry.DecrementCountSafe()
}

// removeSession removes a session from the session map (called by session cleanup callback).
// SA-2 fix: During shutdown, cleanup callbacks skip removeSession to avoid double-decrement.
func (t *SSU2Transport) removeSession(routerHash data.Hash, session *SSU2Session) {
	// A-4 fix: No longer gate on isShuttingDown. Let cleanup callbacks
	// always decrement properly, even during shutdown. Close() reconciliation
	// will only decrement truly-stale sessions (those that weren't cleaned up).
	// This makes shutdown accounting deterministic.
	//
	// The peer may have a newer session by now, which has to stay.
	t.sessionRegistry.RemoveIfSession(routerHash, session)
}

// findSessionByAddr iterates all active sessions and returns the first
// SSU2Session whose remote address matches addr. Returns nil if none found.
func (t *SSU2Transport) findSessionByAddr(addr *net.UDPAddr) *SSU2Session {
	if addr == nil {
		return nil
	}
	addrString := addr.String()
	var found *SSU2Session
	t.sessionRegistry.Range(func(_, value interface{}) bool {
		s, ok := value.(*SSU2Session)
		if !ok {
			return true
		}
		// Use locked accessor to avoid race with DetachConn.
		remoteAddr := s.RemoteAddr()
		if remoteAddr != nil && remoteAddr.String() == addrString {
			found = s
			return false
		}
		return true
	})
	return found
}

// findSessionByHash looks up a session by the peer's identity hash.
// Returns nil if no session exists for the given hash.
// Handles both raw connections (promoting them if needed) and full sessions (MEDIUM 3.5).
func (t *SSU2Transport) findSessionByHash(hash data.Hash) *SSU2Session {
	val, ok := t.sessionRegistry.Load(hash)
	if !ok {
		return nil
	}

	// Already a full session
	if s, ok := val.(*SSU2Session); ok {
		return s
	}

	// Skip connections already delivered to Accept().
	// The Accept() consumer owns the socket; promotion would create dual ownership.
	if transport.IsAcceptedConn(val) {
		return nil
	}

	// Raw connection that needs promotion
	if conn, ok := val.(net.Conn); ok {
		if promoted, success := t.promoteInboundConnection(conn, val, hash); success {
			if session, ok := promoted.(*SSU2Session); ok {
				return session
			}
		}
		return nil
	}

	return nil
}

// RemoteUDPAddr returns the remote UDP address of the session's underlying
// SSU2 connection.
func (s *SSU2Session) RemoteUDPAddr() *net.UDPAddr {
	conn := s.Conn()
	if conn == nil {
		return nil
	}
	return conn.GetRemoteAddr()
}
