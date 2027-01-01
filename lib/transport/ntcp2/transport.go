package ntcp2

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_address"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/crypto/types"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/nat"
	"github.com/go-i2p/go-i2p/lib/transport"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/go-noise/ntcp2"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

const (
	ntcp2FailsafeIterationFreq = 2 * time.Second
	ntcp2MinExpireIdleTime     = 120 * time.Second
	ntcp2MaxExpireIdleTime     = 11 * time.Minute
	ntcp2MayDisconnectTimeout  = 10 * time.Second
	ntcp2RiStoreInterval       = 29 * time.Minute
	ntcp2IdleExpireIncrease    = 1 * time.Second
	ntcp2IdleExpireDecrease    = 3 * time.Second
	// ntcp2EvictIdleTime is how long a session must be idle before a new
	// outbound session may take its place in a full pool.
	ntcp2EvictIdleTime = 15 * time.Second
)

// NTCP2Transport implements the I2P NTCP2 transport protocol, managing listener setup, session lifecycle, and peer connections.
// NTCP2 is the TCP-based transport; it uses the Noise XK handshake for key
// exchange and encrypts all I2NP traffic. It satisfies the transport.Transport
// interface so it can be combined with other transports by higher layers.
// See [I2P Spec: NTCP2](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/ntcp2.rst) for the protocol.
// See also [NewNTCP2Transport] and [NTCP2Session].
type NTCP2Transport struct {
	// Network listener (uses net.Listener interface per guidelines)
	listener net.Listener // Will be *ntcp2.Listener internally

	// Configuration (use atomic.Pointer for thread-safe config swaps)
	config   atomic.Pointer[Config]
	identity router_info.RouterInfo

	// Keystore for crypto key initialization (needed by SetIdentity)
	keystore KeystoreProvider

	// Handler for spec-compliance callbacks (probing resistance, replay cache,
	// timestamp validation, encrypted termination).
	handler *DefaultHandler

	// peerConnNotifier receives connection outcome feedback (optional).
	// Set via SetPeerConnNotifier after construction. Uses atomic.Value for safe concurrent access.
	peerConnNotifier atomic.Value // stores transport.PeerConnNotifier

	// routerInfoRefresher requests stale RI eviction on handshake EOF (optional).
	// Set via SetRouterInfoRefresher after construction.
	routerInfoRefresher transport.RouterInfoRefresher

	// routerInfoStorer persists peer RouterInfos learned during inbound NTCP2 handshakes
	// into the local NetDB. Set via SetRouterInfoStorer after construction.
	routerInfoStorer atomic.Value // stores transport.RouterInfoStorer

	// routerInfoFlooder floods RouterInfos received with the spec's flood-request
	// flag to this router's closest floodfill peers. Set via SetRouterInfoFlooder.
	routerInfoFlooder atomic.Value // stores transport.RouterInfoFlooder

	// pendingConns receives fully-handshaked inbound connections ready for Accept().
	// Initialized lazily by startInboundAcceptRunner on the first Accept() call.
	pendingConns chan net.Conn

	// acceptRunOnce ensures the background inbound accept runner is started exactly once.
	acceptRunOnce sync.Once

	// Session management via shared SessionRegistry (H2 deduplication)
	sessionRegistry *transport.SessionRegistry

	// admission bounds the pre-authentication inbound handshake path: how many
	// handshakes may run at once transport-wide and per source IP. See
	// [handshakeAdmission].
	admission *handshakeAdmission

	// Metrics for critical bugs (X-1)
	acceptedConnPromotionAttempts int32 // atomic counter for bug detection: how many times promoteInboundConnection refused an acceptedConn

	// Track RouterInfo parse failures for observability.
	// Incremented when ReadRouterInfo fails on inbound msg3 (malformed, signature invalid, etc).
	// High count indicates peer misconfiguration or attack attempt.
	routerInfoParseFailures int32 // atomic counter

	// E-3 fix: Track RouterInfo store failures for observability and alerting.
	// Incremented when storeRouterInfoInNetDB fails (NetDB unavailable, storage I/O failures).
	// High count indicates NetDB problems that break OBEP reply routing.
	routerInfoStoreFailures int32 // atomic counter

	// A-3 fix: Transport lifecycle and accounting metrics
	metrics transportMetrics

	// M-NEW-5: testBypassHandshakeTypeCheck is a test-only escape hatch that allows
	// mock net.Conn implementations to skip the *ntcp2.Conn type assertion in
	// performInboundHandshake. It must NEVER be set on a transport created via
	// NewNTCP2Transport. Production code reaches this field via isHandshakeBypassEnabled(),
	// which panics if the field is set and a real listener is bound.
	testBypassHandshakeTypeCheck bool

	// testInboundHandshakeErrorHook is a test-only callback invoked whenever
	// inbound handshake processing returns an error. It is intentionally not
	// used in production logic and exists solely to improve diagnostics in
	// integration tests where initiator-side failures can mask responder causes.
	testInboundHandshakeErrorHook func(error)

	// Protects identity, config.Config, and listener from concurrent
	// access by SetIdentity vs GetSession/Accept/Compatible.
	identityMu sync.RWMutex

	// Protects config from static key mutation
	staticKeyMu sync.Mutex

	// Lifecycle management
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// Java-style shared idle window for NTCP2 failsafe maintenance.
	idleExpireWriteTime int64 // atomic, time.Duration stored as nanoseconds

	// Port mapping lifecycle manager for UPnP/NAT-PMP (Phase 4 integration)
	portMapperManager *nat.PortMapperManager

	// Logging
	logger *logger.Entry

	// closeOnce ensures Close() is idempotent.
	closeOnce sync.Once
	closeErr  error
}

// KeystoreProvider is the interface that supplies the X25519 encryption private key required for NTCP2 handshake negotiation.
type KeystoreProvider interface {
	GetEncryptionPrivateKey() types.PrivateEncryptionKey
}

// NewNTCP2Transport creates and initializes a new NTCP2Transport with the given router identity, configuration, and keystore provider.
// It derives the NTCP2 crypto keys, binds the TCP listener (with NAT traversal
// fallback), and starts the idle-maintenance loop. The returned transport is
// ready to accept and dial sessions. See also [NTCP2Transport] and [Config].
func NewNTCP2Transport(identity router_info.RouterInfo, config *Config, keystore KeystoreProvider) (*NTCP2Transport, error) {
	ctx, cancel := context.WithCancel(context.Background())
	logger := logger.WithField("component", "ntcp2")

	identHash, err := identity.IdentHash()
	if err != nil {
		cancel()
		return nil, oops.Wrapf(err, "failed to get router identity hash")
	}
	identHashBytes := identHash.Bytes()
	logger.WithFields(map[string]interface{}{
		"router_hash":      logutil.HashPrefixPlain(identHashBytes),
		"listener_address": config.ListenerAddress,
	}).Info("Initializing NTCP2 transport")

	ntcp2Config, err := createNTCP2Config(identity, cancel)
	if err != nil {
		logger.WithError(err).Error("Failed to create NTCP2 config")
		return nil, err
	}

	if err := initializeCryptoKeys(ntcp2Config, identity, keystore, config.WorkingDir, cancel); err != nil {
		logger.WithError(err).Error("Failed to initialize crypto keys")
		return nil, err
	}

	logger.Info("Crypto keys initialized successfully")
	config.Config = ntcp2Config

	// ntcp2.rst:1917-1918: the last-shutdown time is persisted at Close();
	// calculate and log the previous downtime from it now that we are up.
	// Key rotation based on the downtime is intentionally not performed yet:
	// the spec makes rotation optional ("Subject to concerns about exposing
	// restart times, routers may rotate", :1921) and gating it correctly on
	// published-address age is out of scope for this remediation.
	logPreviousDowntime(config.WorkingDir, logger)

	transport := buildTransportInstance(config, identity, keystore, ctx, cancel, logger)

	// Make the transport's replay cache the one go-noise consults, so the
	// mandatory duplicate-handshake cache (ntcp2.rst:547-550) is enforced by the
	// cache this router owns rather than by an unmanaged process-wide fallback.
	applyReplayDetector(ntcp2Config, transport.handler)

	if err := setupNetworkListener(transport, config, ntcp2Config); err != nil {
		cancel()
		logger.WithError(err).Error("Failed to setup network listener")
		return nil, err
	}

	logger.WithField("address", transport.Addr().String()).Info("NTCP2 transport initialized successfully")
	transport.startIdleMaintenance()

	// Verify map integrity at startup (debug build)
	if invalidCount := transport.verifyMapIntegrity(); invalidCount > 0 {
		logger.WithField("invalid_entries", invalidCount).
			Error("CRITICAL: Session map corruption detected at startup")
	}

	return transport, nil
}

// networkIDFromRouterInfo extracts the I2P network ID advertised in a
// RouterInfo's "netId" option and returns it as the uint8 the go-noise
// handshake writes into (and requires of) the message-1 options block.
//
// Deriving the handshake networkID from the transport's own identity RouterInfo
// — rather than leaving go-noise's hardcoded default of 2 — is what makes a
// non-mainline network (netId != 2) work end to end: i2pd rejects a session
// whose handshake networkID does not match its own ("SessionRequest networkID 2
// mismatch. Expected 5"), so the wire value must equal the netId we advertise.
//
// Returns 0 when the option is absent or unparseable, which go-noise treats as
// "use the main-network default (2)".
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

// applyNetworkIDFromIdentity sets the go-noise handshake networkID from the
// given identity RouterInfo's netId, leaving the default when unset.
func applyNetworkIDFromIdentity(config *ntcp2.Config, identity router_info.RouterInfo) {
	if config == nil {
		return
	}
	if id := networkIDFromRouterInfo(identity); id != 0 {
		config.WithNetworkID(id)
	}
}

// createNTCP2Config creates and initializes the NTCP2 configuration from router identity.
func createNTCP2Config(identity router_info.RouterInfo, cancel context.CancelFunc) (*ntcp2.Config, error) {
	identHash, err := identity.IdentHash()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to get router identity hash")
	}
	ntcp2Config, err := ntcp2.NewNTCP2Config(identHash, false)
	if err != nil {
		cancel()
		return nil, err
	}
	applyNetworkIDFromIdentity(ntcp2Config, identity)
	return applyNTCP2FrameSettings(ntcp2Config), nil
}

// applyReplayDetector registers the transport's own replay cache as the detector
// go-noise consults during handshakes.
//
// ntcp2.rst:547-550 makes Bob's duplicate-handshake-value cache mandatory ("Bob
// must maintain a local cache of previously-used handshake values and reject
// duplicates... Values in the cache must have a lifetime of at least 2*D"), and
// :554-556 adds "Diffie-Hellman ephemeral keys may never be reused". Without this call the transport
// constructs a DefaultHandler whose cache is never consulted, and go-noise
// silently substitutes a process-wide fallback shared by every listener, so the
// router's per-listener cache and its Close() lifetime are decorative. Passing
// ours makes the cache this transport owns the one that enforces the rule.
func applyReplayDetector(ntcp2Config *ntcp2.Config, handler *DefaultHandler) {
	if ntcp2Config == nil || handler == nil {
		return
	}
	if cache := handler.ReplayCache(); cache != nil {
		ntcp2Config.WithReplayDetector(cache)
	}
}

// initializeCryptoKeys loads or derives NTCP2 cryptographic keys from persistent storage.
// The static key is derived from the router's X25519 encryption key (already persistent).
// The obfuscation IV is loaded from persistent storage or generated if not found.
func initializeCryptoKeys(ntcp2Config *ntcp2.Config, identity router_info.RouterInfo, keystore KeystoreProvider, workingDir string, cancel context.CancelFunc) error {
	if err := loadStaticKeyFromRouter(ntcp2Config, identity, keystore, cancel); err != nil {
		return err
	}
	return loadOrGenerateObfuscationIV(ntcp2Config, workingDir, cancel)
}

// loadStaticKeyFromRouter derives the NTCP2 static key from the router's encryption key.
// This ensures the static key is persistent (stored in RouterInfoKeystore) and consistent
// across router restarts, which is critical for peer recognition.
func loadStaticKeyFromRouter(ntcp2Config *ntcp2.Config, identity router_info.RouterInfo, keystore KeystoreProvider, cancel context.CancelFunc) error {
	if len(ntcp2Config.StaticKey) != 0 {
		return nil // Already set
	}

	// Extract X25519 encryption private key from RouterInfoKeystore
	encryptionPrivKey := keystore.GetEncryptionPrivateKey()
	if encryptionPrivKey == nil {
		if cancel != nil {
			cancel()
		}
		return WrapNTCP2Error(oops.Errorf("encryption private key is nil"), "retrieving encryption key from keystore")
	}

	// Use the encryption private key as the NTCP2 static key
	ntcp2Config.StaticKey = encryptionPrivKey.Bytes()
	if len(ntcp2Config.StaticKey) != staticKeySize {
		if cancel != nil {
			cancel()
		}
		return WrapNTCP2Error(oops.Errorf("invalid static key size: expected 32 bytes, got %d", len(ntcp2Config.StaticKey)), "loading static key")
	}
	return nil
}

// loadOrGenerateObfuscationIV loads the obfuscation IV from persistent storage.
// If not found, generates a new random IV and stores it for future use.
func loadOrGenerateObfuscationIV(ntcp2Config *ntcp2.Config, workingDir string, cancel context.CancelFunc) error {
	if len(ntcp2Config.ObfuscationIV) != 0 {
		return nil // Already set
	}

	persistentCfg := NewPersistentConfig(workingDir)
	iv, err := persistentCfg.LoadOrGenerateObfuscationIV()
	if err != nil {
		if cancel != nil {
			cancel()
		}
		return WrapNTCP2Error(err, "loading obfuscation IV")
	}

	ntcp2Config.ObfuscationIV = iv
	return nil
}

// buildTransportInstance constructs the NTCP2Transport struct with initialized fields.
func buildTransportInstance(config *Config, identity router_info.RouterInfo, keystore KeystoreProvider, ctx context.Context, cancel context.CancelFunc, logger *logger.Entry) *NTCP2Transport {
	registry := transport.NewSessionRegistry(logger)
	t := &NTCP2Transport{
		identity:        identity,
		keystore:        keystore,
		handler:         NewDefaultHandler(),
		ctx:             ctx,
		cancel:          cancel,
		logger:          logger,
		wg:              sync.WaitGroup{},
		sessionRegistry: registry,
		admission:       newHandshakeAdmission(),
	}
	// Initialize atomic.Pointer[Config] with Store
	t.config.Store(config)
	// Seed the adaptive idle-expire window from the operator's
	// transport.idle_timeout (clamped to the protocol bounds). Previously this
	// always started at the built-in maximum, so the knob never reached the idle
	// reaper (I2P C1). The window still adapts up/down with capacity from here.
	atomic.StoreInt64(&t.idleExpireWriteTime, int64(config.GetIdleTimeout()))
	return t
}

// startIdleMaintenance launches the Java-style failsafe loop.
// The loop is intentionally transport-wide, matching NTCP's shared idle window.
func (t *NTCP2Transport) startIdleMaintenance() {
	t.wg.Add(1)
	go t.runIdleMaintenance()
}

func (t *NTCP2Transport) runIdleMaintenance() {
	defer t.wg.Done()
	ticker := time.NewTicker(ntcp2FailsafeIterationFreq)
	defer ticker.Stop()

	t.logger.Info("NTCP2 idle maintenance loop started")
	defer t.logger.Info("NTCP2 idle maintenance loop stopped")

	for {
		select {
		case <-t.ctx.Done():
			return
		case <-ticker.C:
			// I2P-004: this maintenance loop runs unrecovered; a panic in the pass
			// (which walks sessions whose state derives from remote input) would
			// kill the router. Recover and skip one pass.
			t.runIdleMaintenancePassSafe()
		}
	}
}

// runIdleMaintenancePassSafe runs one idle-maintenance pass with panic
// recovery. I2P-004: the maintenance goroutine has no upstream recover seam,
// so a panic would otherwise take down the whole router process. The panic is
// logged and the pass skipped; the loop survives to the next interval.
func (t *NTCP2Transport) runIdleMaintenancePassSafe() {
	defer func() {
		if r := recover(); r != nil {
			t.logger.WithField("panic", r).
				Error("recovered from panic in NTCP2 idle maintenance pass; skipping this interval")
		}
	}()
	t.runIdleMaintenancePass()
}

func (t *NTCP2Transport) runIdleMaintenancePass() {
	now := time.Now()
	haveCapacity := t.haveCapacity(capacityThresholdPercent)
	t.updateIdleExpireWriteTime(haveCapacity)
	expire := t.currentIdleExpireWriteTime()

	failsafeCloses := 0
	reapedDeadSessions := 0
	t.sessionRegistry.RangeWithHash(func(hash data.Hash, value interface{}) bool {
		session, ok := value.(*NTCP2Session)
		if !ok || session == nil {
			return true
		}
		if session.GetContext().Err() != nil {
			// A cancelled session that never started its teardown is a leaked
			// session: its socket, its registry entry and its slot reservation
			// are all still held, and nothing else will ever close it. Reap it
			// here as a failsafe for error paths that bypass Close.
			if !session.CloseRequested() {
				reapedDeadSessions++
				t.logger.WithField("peer_hash", logutil.HashPrefixPlain(hash.Bytes())).
					Warn("Reaping NTCP2 session cancelled without a teardown")
				safeGo("NTCP2Transport.reapDeadSession", func() { _ = session.Close() })
			}
			return true
		}
		if session.peerGone(now) {
			session.setError(oops.Wrapf(syscall.ETIMEDOUT, "peer stopped answering"))
			return true
		}
		if session.shouldCloseForIdle(now, expire) {
			failsafeCloses++
			if err := session.CloseWithReason(TerminationIdleTimeout); err != nil {
				t.logger.WithError(err).WithField("peer_hash", logutil.HashPrefixPlain(hash.Bytes())).Debug("NTCP2 idle close returned error")
			}
		}
		return true
	})

	if failsafeCloses > 0 {
		t.logger.WithFields(map[string]interface{}{
			"idle_expire":     expire.String(),
			"failsafe_closes": failsafeCloses,
		}).Info("NTCP2 idle maintenance closed stale sessions")
	}
	if reapedDeadSessions > 0 {
		t.logger.WithField("reaped", reapedDeadSessions).
			Warn("NTCP2 idle maintenance reaped sessions cancelled without a teardown")
	}
}

func (t *NTCP2Transport) currentIdleExpireWriteTime() time.Duration {
	value := atomic.LoadInt64(&t.idleExpireWriteTime)
	if value <= 0 {
		return ntcp2MaxExpireIdleTime
	}
	return time.Duration(value)
}

func (t *NTCP2Transport) updateIdleExpireWriteTime(haveCapacity bool) {
	for {
		raw := atomic.LoadInt64(&t.idleExpireWriteTime)

		// A non-positive stored value means the window has not been seeded yet
		// (the field's zero value is 0, not a duration). The CAS below must
		// compare against the raw stored value, so the normalisation is kept
		// separate: comparing against a substituted value could never succeed
		// and this loop would spin forever without ever updating the window.
		current := raw
		if current <= 0 {
			current = int64(ntcp2MaxExpireIdleTime)
		}

		next := time.Duration(current)
		if haveCapacity {
			next += ntcp2IdleExpireIncrease
			if next > ntcp2MaxExpireIdleTime {
				next = ntcp2MaxExpireIdleTime
			}
		} else {
			next -= ntcp2IdleExpireDecrease
			if next < ntcp2MinExpireIdleTime {
				next = ntcp2MinExpireIdleTime
			}
		}

		if atomic.CompareAndSwapInt64(&t.idleExpireWriteTime, raw, int64(next)) {
			return
		}
	}
}

func (t *NTCP2Transport) haveCapacity(percent int) bool {
	if percent <= 0 {
		return true
	}
	maxSessions := t.config.Load().GetMaxSessions()
	if maxSessions <= 0 {
		return true
	}
	current := int(t.sessionRegistry.Count())
	return current*percentBase < maxSessions*percent
}

// probeAndBindNAT is the OS/NAT-interaction seam behind bindOSAssignedPort.
// It is a variable so tests can force a NAT failure deterministically instead
// of depending on whether the host happens to have UPnP/NAT-PMP available.
var probeAndBindNAT = func(cfg *nat.BindConfig) (*nat.BindResult, error) {
	return nat.ProbeAndBindWithNATTraversal(cfg)
}

// bindNATWithPort is the equivalent seam for the explicit-port bind path.
var bindNATWithPort = func(cfg *nat.BindConfig) (*nat.BindResult, error) {
	return nat.BindWithNATTraversal(cfg)
}

// setupNetworkListener creates and attaches the TCP and NTCP2 listeners to the transport.
// bindOSAssignedPort discovers a free port via a temporary OS-assigned binding, then
// re-binds through NAT traversal (UPnP/NAT-PMP with fallback) on that port so that
// the resulting listener carries a real external address rather than the unspecified "::" host.
// Note: On iOS, app sandbox restrictions prevent net.Listen on arbitrary ports
// without the com.apple.developer.networking.multipath entitlement or a
// NEPacketTunnelProvider extension. Attempting to listen will fail with EACCES.
// bindOSAssignedPort probes for an available OS-assigned port, closes the probe
// socket, and rebinds that port. To handle the TOCTOU race where another process
// may claim the port between probe and rebind, this function retries up to
// maxPortProbeRetries times. Each retry probes a new port and attempts rebind,
// with jitter between attempts to reduce the chance of repeated collisions.
// The function returns the bound address instead of mutating
// config.ListenerAddress, so the caller always sees the actual address.
func bindOSAssignedPort(config *Config) (net.Listener, string, error) {
	cfg := nat.DefaultBindConfig("tcp", config.ListenerAddress)
	result, err := probeAndBindNAT(cfg)
	if err != nil {
		return nil, "", err
	}
	return result.Listener, result.BoundAddress, nil
}

// bindListenerWithFallback attempts a NAT-traversed bind for the configured
// port and, if that fails, falls back to a plain TCP listener. A NAT port
// mapping improves reachability but is never required to listen, so a mapping
// failure must not prevent the transport from starting.
//
// iport == 0 means "OS-assigned port" and goes through the probe/rebind path;
// any other value binds that specific port. Both share the same fallback here
// so the two paths cannot drift apart.
func bindListenerWithFallback(transport *NTCP2Transport, config *Config, iport int) (net.Listener, string, error) {
	// router.upnp_enabled=false (threaded in as DisablePortMapping) means "do not
	// touch the gateway at all", so skip bind-time NAT discovery/mapping and bind
	// plainly. Previously only the post-bind port mapper honored this flag, so a
	// public bind still ran UPnP/NAT-PMP discovery — which can block ~128s against
	// an unresponsive gateway and leak the traversal goroutine — even when the
	// operator had disabled UPnP.
	if config.DisablePortMapping {
		return bindPlainTCPListener(config.ListenerAddress, iport)
	}

	if iport == 0 {
		listener, boundAddr, err := bindOSAssignedPort(config)
		if err == nil {
			return listener, boundAddr, nil
		}
		transport.logger.WithError(err).Warn("NAT traversal failed on OS-assigned port, falling back to plain TCP listener")
		return bindPlainTCPListener(config.ListenerAddress, 0)
	}

	cfg := nat.DefaultBindConfig("tcp", config.ListenerAddress)
	cfg.RequestedPort = iport
	result, err := bindNATWithPort(cfg)
	if err == nil {
		return result.Listener, result.BoundAddress, nil
	}
	transport.logger.WithError(err).Warn("NAT traversal failed, falling back to plain TCP listener")
	return bindPlainTCPListener(config.ListenerAddress, iport)
}

func bindPlainTCPListener(listenerAddress string, requestedPort int) (net.Listener, string, error) {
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

	listener, err := listenCfg.Listen(context.Background(), "tcp", bindAddr)
	if err != nil {
		return nil, "", oops.Wrapf(err, "failed to create TCP listener on %s", bindAddr)
	}

	return listener, listener.Addr().String(), nil
}

// isLoopbackAddress returns true if host is empty, a loopback IP, or resolves
// entirely to loopback addresses. It also catches "localhost" and other
// hostnames that resolve to loopback.

// attachNTCP2Listener wraps tcpListener in an NTCP2 listener and stores it on
// the transport. Closes tcpListener on NTCP2 setup failure.
func attachNTCP2Listener(transport *NTCP2Transport, tcpListener net.Listener, ntcp2Config *ntcp2.Config) error {
	listener, err := ntcp2.NewNTCP2Listener(tcpListener, ntcp2Config)
	if err != nil {
		if closeErr := tcpListener.Close(); closeErr != nil {
			log.WithError(closeErr).Warn("Failed to close TCP listener after NTCP2 listener creation failure")
		}
		return err
	}
	transport.listener = listener
	return nil
}

func setupNetworkListener(transport *NTCP2Transport, config *Config, ntcp2Config *ntcp2.Config) error {
	_, portStr, err := net.SplitHostPort(config.ListenerAddress)
	if err != nil {
		return oops.Wrapf(err, "failed to parse listener address")
	}
	iport, err := strconv.Atoi(portStr)
	if err != nil {
		return oops.Wrapf(err, "failed to convert port to integer")
	}

	// NAT mapping is an optimisation for reachability, never a precondition for
	// listening. Failing to obtain a mapping must not stop the transport from
	// binding at all: port 0 is the default configuration, so a router behind a
	// restrictive NAT (or a CI runner with no UPnP/NAT-PMP) has to be able to
	// start. Both branches therefore share one plain-listener fallback, so the
	// two paths cannot drift apart again.
	//
	// The plain listener binds an OS-assigned port on an unspecified host, which
	// publishes a capabilities-only RouterInfo address — the correct
	// representation for a router with no routable external address. NAT
	// detection can still promote it later, and recomputeReachabilityCaps
	// upgrades the caps when that happens.
	tcpListener, boundAddr, err := bindListenerWithFallback(transport, config, iport)
	if err != nil {
		return err
	}
	config.ListenerAddress = boundAddr

	// Phase 4: Initialize port mapper for TCP port mapping on non-loopback addresses
	host, portStr, _ := net.SplitHostPort(boundAddr)
	if !nat.IsLoopbackAddress(host) {
		port, _ := strconv.Atoi(portStr)
		// router.upnp_enabled=false (threaded in as DisablePortMapping) suppresses
		// the gateway port mapping, mirroring the SSU2 gate (I2P-H-5). Without this,
		// NTCP2 was the half that still mapped unconditionally on a public bind.
		if config.DisablePortMapping {
			transport.logger.WithField("internal_port", port).
				Info("UPnP/NAT-PMP port mapping disabled by config (router.upnp_enabled=false)")
		} else {
			cfg := &nat.PortMapperConfig{
				Network:      "tcp",
				InternalPort: port,
				Context:      transport.ctx,
			}
			transport.portMapperManager = nat.NewPortMapperManager(cfg)
			transport.logger.WithField("internal_port", port).Info("Started TCP port mapper")
		}
	}

	return attachNTCP2Listener(transport, tcpListener, ntcp2Config)
}

// Accept accepts an incoming session.
// The accepted connection is tracked in the transport's session map so that
// GetSessionCount() and checkSessionLimit() accurately reflect both inbound
// and outbound sessions. A cleanup callback is registered to remove the
// tracking entry when the connection is closed.
// Handshakes run in per-connection goroutines so that one slow or malicious
// peer cannot block the accept loop. The background runner is started lazily
// on the first call to Accept().
// Spec reference: https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/ntcp2.rst
func (t *NTCP2Transport) Accept() (net.Conn, error) {
	t.identityMu.RLock()
	if t.listener == nil {
		t.identityMu.RUnlock()
		t.logger.Error("Accept called but listener is nil")
		return nil, ErrSessionClosed
	}
	t.identityMu.RUnlock()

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

// startInboundAcceptRunner starts the background accept loop exactly once.
// It initialises pendingConns and spawns the goroutine that continuously
// calls listener.Accept() and hands off raw connections to per-connection
// handshake workers. A second goroutine closes the listener when the
// transport context is cancelled so that a blocking listener.Accept() call
// is unblocked promptly on shutdown.
func (t *NTCP2Transport) startInboundAcceptRunner() {
	t.acceptRunOnce.Do(func() {
		t.pendingConns = make(chan net.Conn, pendingConnsQueueSize)
		t.wg.Add(1)
		go t.runInboundAcceptLoop()
		// Ensure listener.Accept() unblocks when the transport is cancelled.
		// Track this goroutine in wg to ensure proper shutdown ordering.
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			// I2P-004: this shutdown goroutine runs unrecovered; a panic in
			// listener.Close() would otherwise kill the router. Recover and log.
			defer func() {
				if r := recover(); r != nil {
					log.WithFields(logger.Fields{
						"at":    "startInboundAcceptRunner",
						"panic": r,
					}).Error("recovered from panic closing NTCP2 listener during shutdown")
				}
			}()
			<-t.ctx.Done()
			t.identityMu.RLock()
			listener := t.listener
			t.identityMu.RUnlock()
			if listener != nil {
				err := listener.Close()
				if err != nil {
					log.WithFields(logger.Fields{
						"at": "startInboundAcceptRunner",
					}).Warn("Error closing listener during transport shutdown: ", err)
				}
			}
		}()
	})
}

// runInboundAcceptLoop is the background goroutine that accepts raw TCP
// connections from the listener and dispatches per-connection handshake
// goroutines. It terminates when the listener is closed or the transport
// context is cancelled.
func (t *NTCP2Transport) runInboundAcceptLoop() {
	defer t.wg.Done()
	for {
		if t.acceptNextConnectionSafe() {
			return
		}
	}
}

// acceptNextConnectionSafe accepts and processes one incoming connection with
// panic recovery. I2P-004: the accept loop runs unrecovered, and admission
// work can touch state derived from untrusted input, so a panic would otherwise
// kill the whole router process. On panic the connection handling is abandoned
// and the loop survives. Returns true only when the loop should terminate.
func (t *NTCP2Transport) acceptNextConnectionSafe() (exit bool) {
	defer func() {
		if r := recover(); r != nil {
			t.logger.WithField("panic", r).
				Error("recovered from panic in NTCP2 accept loop; continuing")
			exit = false
		}
	}()
	return !t.acceptNextConnection()
}

// acceptNextConnection accepts and processes one incoming connection.
// Returns false if the accept loop should terminate.
func (t *NTCP2Transport) acceptNextConnection() bool {
	// NOTE: We read the listener pointer under RLock but do NOT hold
	// the lock across Accept() — that would cause deadlock (Accept blocks indefinitely,
	// preventing SetIdentity from acquiring write lock). Instead, we accept potential
	// "use of closed network connection" errors if SetIdentity swaps the listener
	// between our read and Accept() call. Such errors are caught by the error handler
	// below and cause a retry with the new listener. This is safe: the connection
	// from a swapped-out listener is never processed with mismatched crypto config.
	t.identityMu.RLock()
	listener := t.listener
	t.identityMu.RUnlock()

	// Distinguish "listener nil during swap" from "listener nil during shutdown".
	// If the transport is still running but listener is nil, wait and retry
	// (SetIdentity is likely swapping the listener). Only terminate on shutdown.
	if listener == nil {
		select {
		case <-t.ctx.Done():
			// Shutdown signaled; exit loop.
			t.logger.Debug("Listener is nil and transport shutting down; terminating accept loop")
			return false
		case <-time.After(listenerSwapPollInterval):
			// Listener temporarily nil (likely during SetIdentity swap); retry.
			t.logger.Debug("Listener is nil but transport running; waiting for listener swap to complete")
			return true
		}
	}

	// Accept() is called without holding any lock. If SetIdentity
	// swaps the listener concurrently, Accept() may return "use of closed network
	// connection" error (handled below) or may succeed on the old listener (the
	// connection is then closed and session count remains balanced). We do NOT
	// hold RLock across Accept() because that would deadlock with SetIdentity's
	// Lock() acquisition.
	rawConn, err := listener.Accept()

	if t.shouldShutdown(rawConn) {
		return false
	}

	if err != nil {
		// MEDIUM 5.1: Distinguish transient from permanent accept errors.
		// Only exit the loop on permanent errors (shutdown signaled or listener gone).
		// For transient errors (EMFILE, etc.), log and continue accepting.
		// "use of closed network connection" from a SetIdentity listener
		// swap is treated as transient — we retry and pick up the new listener.
		select {
		case <-t.ctx.Done():
			// Shutdown signaled; exit loop and log at debug level
			t.logger.WithError(err).Debug("Accept error during shutdown; closing accept loop")
			return false
		default:
			// Transient error: log as info, sleep briefly to avoid tight loop, and continue
			t.logger.WithError(err).Debug("Transient accept error; will retry")
			time.Sleep(transientAcceptBackoff)
			return true
		}
	}

	release := t.admitInboundHandshake(rawConn)
	if release == nil {
		// Refused at admission: the connection is already closed. Bound the
		// pre-auth cost instead of spending a handshake window on it.
		return true
	}

	go func() {
		defer release()
		t.inboundHandshakeWorker(rawConn)
	}()
	return true
}

// shouldShutdown checks if the transport is shutting down and closes the connection if provided.
func (t *NTCP2Transport) shouldShutdown(rawConn net.Conn) bool {
	select {
	case <-t.ctx.Done():
		if rawConn != nil {
			rawConn.Close()
		}
		return true
	default:
		return false
	}
}

// admitInboundHandshake bounds the cost of a not-yet-authenticated inbound
// connection: it reserves a slot in the transport-wide and per-source handshake
// budgets, and closes the connection if either is already spent.
//
// On success it returns the release function the caller must run when the
// handshake goroutine exits. On refusal it closes rawConn and returns nil, so a
// flood is shed at accept time without a goroutine, a handshake timeout window,
// or the probing-resistance junk read being paid for it.
//
// The session limit is deliberately NOT checked here. It is enforced after a
// successful handshake in [NTCP2Transport.inboundHandshakeWorker]; reserving a
// session slot pre-handshake would let an attacker hold all 512 slots for the
// duration of the handshake timeout, which is the opposite of what this is for.
//
// Spec: ntcp2.rst §"Session Request" DoS Mitigation — "Limit repeated or
// simultaneous connections from the same source."
func (t *NTCP2Transport) admitInboundHandshake(rawConn net.Conn) (release func()) {
	cfg := t.config.Load()
	var global, perSource int64
	if cfg != nil {
		global = int64(cfg.GetMaxInflightHandshakes())
		perSource = int64(cfg.GetMaxHandshakesPerSource())
	}

	remote := rawConn.RemoteAddr()
	var err error
	release, err = t.admission.admit(remote, global, perSource)
	if err == nil {
		return release
	}

	// Refused. Count it and close without any handshake attempt.
	t.recordHandshakeRefused(remote, err)
	_ = rawConn.Close()
	return nil
}

// recordHandshakeRefused logs and counts a connection turned away at admission.
// Kept at Debug: a flood would otherwise flood the log, and the metric counters
// are the signal operators should alert on.
func (t *NTCP2Transport) recordHandshakeRefused(remote net.Addr, err error) {
	if errors.Is(err, errAdmissionGlobalFull) {
		t.metrics.handshakeRefusedGlobal.Add(1)
	} else {
		t.metrics.handshakeRefusedSource.Add(1)
	}
	if t.logger == nil {
		return
	}
	addr := "<unknown>"
	if remote != nil {
		addr = remote.String()
	}
	t.logger.WithFields(map[string]interface{}{
		"remote_addr": addr,
		"reason":      err.Error(),
	}).Debug("Inbound NTCP2 connection refused at handshake admission")
}

// inboundHandshakeWorker performs the full NTCP2 inbound handshake for a
// single raw TCP connection. On success the tracked connection is sent on
// pendingConns for consumption by Accept(). On failure the connection and
// the reserved session slot are cleaned up. Times out if the queue is full
// to prevent indefinite blocking and slot reservation exhaustion.
// Use handshake context with timeout to prevent goroutine leaks on slow handshakes
func (t *NTCP2Transport) inboundHandshakeWorker(conn net.Conn) {
	// I2P-004: this worker performs the full NTCP2 inbound handshake, which
	// parses untrusted remote bytes before the router's protected dispatch
	// sites. It runs on its own goroutine with no upstream recover seam, so a
	// panic in the handshake would otherwise kill the whole router process.
	// Recovering here drops the offending connection and lets the worker exit;
	// the process and transport stay alive.
	defer func() {
		if r := recover(); r != nil {
			t.logger.WithField("panic", r).
				Error("recovered from panic in NTCP2 inbound handshake worker; dropping connection")
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()

	// TE-1 fix: Create context with timeout for handshake, using t.ctx as parent
	// so that transport shutdown deadline is also honored. This prevents handshakes
	// from continuing beyond the transport context deadline, which ensures:
	// 1. Transport can shut down cleanly without waiting for 60s handshakes
	// 2. Respects min(transport deadline, 60s handshake timeout)
	// 3. Propagates transport shutdown to in-flight handshakes
	// INCREASED FROM 30s to 60s to allow Noise XK protocol full message exchange time
	const handshakeTimeout = 60 * time.Second

	remoteAddr := "<unknown>"
	if conn.RemoteAddr() != nil {
		remoteAddr = conn.RemoteAddr().String()
	}

	t.logger.WithField("remote_addr", remoteAddr).Debug("[DIAG] Starting inbound handshake worker; timeout=60s")
	handshakeCtx, cancel := context.WithTimeout(t.ctx, handshakeTimeout)
	defer cancel()

	if err := t.performInboundHandshake(conn, handshakeCtx); err != nil {
		// Handshake failed. No slot was reserved, so just return.
		// performInboundHandshake already closes conn; no unreserve needed.
		t.logger.WithField("remote_addr", remoteAddr).WithError(err).
			Debug("[DIAG] Handshake worker exiting after performInboundHandshake error")
		return
	}

	// Handshake succeeded. NOW check session limit and reserve a slot.
	// This prevents attackers from holding reserved slots during the 30s handshake.
	// If we're at capacity, close the connection and return (no slot to unreserve).
	if err := t.checkSessionLimit(); err != nil {
		cfg := t.config.Load()
		t.logger.WithFields(map[string]interface{}{
			"session_count": t.GetSessionCount(),
			"max_sessions":  cfg.GetMaxSessions(),
			"remote_addr":   conn.RemoteAddr().String(),
		}).Warn("Session limit reached after successful handshake; dropping connection")
		conn.Close()
		return
	}

	tracked, isFresh := t.trackInboundConnection(conn)
	if !isFresh {
		// Duplicate detected: unreserved in trackInboundConnection, but conn must be closed.
		// The conn returned here is the raw, untracked connection, so close it explicitly.
		_ = tracked.Close()
		return
	}

	// Use a timeout to send to the pending queue to avoid indefinitely blocking
	// and holding a reserved slot when the queue is full or Accept() is slow.
	// If the send times out, close the connection and unreserve.
	queueTimeout := defaultPendingConnQueueTimeout
	if cfg := t.config.Load(); cfg != nil && cfg.PendingConnQueueTimeout > 0 {
		queueTimeout = cfg.PendingConnQueueTimeout
	}
	sendCtx, cancel := context.WithTimeout(context.Background(), queueTimeout)
	defer cancel()

	// TE-2 fix: Track queue depth for capacity planning
	queueLen := len(t.pendingConns)
	if uint64(queueLen) == pendingConnsQueueSize {
		// Queue is full, increment metric
		t.metrics.pendingConnsQueueFullEvents.Add(1)
	}
	// Update max observed depth
	for old := t.metrics.maxPendingConnsQueueDepth.Load(); uint64(queueLen) > old; {
		if t.metrics.maxPendingConnsQueueDepth.CompareAndSwap(old, uint64(queueLen)) {
			break
		}
		old = t.metrics.maxPendingConnsQueueDepth.Load()
	}

	// Perform ownership CAS BEFORE sending to pendingConns.
	// This prevents dual ownership when Accept() and GetSession race on the same peer.
	// The CAS atomically marks the connection as "accepted" — only if this succeeds
	// do we deliver to Accept(). If a concurrent GetSession promotion wins the CAS,
	// we return early without delivering, avoiding the dual-ownership bug.
	peerHash := t.extractPeerHash(tracked)
	originalConn := tracked.(*trackedConn).Conn
	if !t.sessionRegistry.MarkAccepted(peerHash, originalConn) {
		// Promotion race detected. A concurrent GetSession already promoted
		// this connection to a full session and won the CAS. The promoted session now owns
		// the underlying socket and reserved slot. Do NOT send to pendingConns (violates
		// single-ownership invariant), and do NOT call tracked.Close() (would interfere
		// with the live promoted session). The trackedConn wrapper is harmlessly GC'd.
		t.logger.WithFields(map[string]interface{}{
			"remote_addr": conn.RemoteAddr().String(),
			"peer_hash":   logutil.HashPrefixPlain(peerHash),
		}).Debug("Inbound connection promoted concurrently before Accept delivery; not sending to pendingConns")
		return
	}

	// CAS succeeded — we now own the connection via acceptedConn.
	// Attempt to deliver to Accept(). If the send fails (timeout or shutdown),
	// we must undo the ownership transition by closing, which fires the onClose
	// callback that removes the acceptedConn entry and decrements sessionCount.
	select {
	case t.pendingConns <- tracked:
		// Successfully delivered to Accept(). The acceptedConn entry
		// remains in the map until Accept() consumes it and promotes or the connection closes.
	case <-sendCtx.Done():
		// Queue send timed out. Undo the CAS by closing the connection.
		// The onClose callback will remove the acceptedConn entry and decrement sessionCount.
		// TE-2 fix: Track timeout occurrences for monitoring
		t.metrics.queueSendTimeouts.Add(1)
		t.logger.WithFields(map[string]interface{}{
			"remote_addr":               conn.RemoteAddr().String(),
			"queue_timeout":             queueTimeout,
			"session_count":             t.GetSessionCount(),
			"pending_conns_queue_depth": queueLen,
			"total_queue_timeouts":      t.metrics.queueSendTimeouts.Load(),
		}).Warn("Inbound connection dropped: pending queue send timeout (accept consumer too slow?)")
		tracked.Close()
	case <-t.ctx.Done():
		// Transport shutting down. Undo the CAS by closing the connection.
		// The onClose callback will remove the acceptedConn entry and decrement sessionCount.
		tracked.Close()
	}
}

// performInboundHandshake performs the Noise XK handshake on an accepted connection.
// Accepts handshakeCtx with timeout to prevent goroutine leaks on slow handshakes.
// On failure, applies probing resistance and releases the reserved session slot.
// On success, propagates the peer's static key, extracts and stores the peer's
// RouterInfo from message 3, and wires the AEAD-error termination callback.
func (t *NTCP2Transport) performInboundHandshake(conn net.Conn, handshakeCtx context.Context) error {
	ntcp2Conn, ok := conn.(*ntcp2.Conn)
	if !ok {
		if t.isHandshakeBypassEnabled() {
			// TEST ONLY: Skip handshake for mock connections.
			// This allows tests to verify session tracking/accept loop logic
			// without full Noise protocol setup. NEVER enable in production.
			t.logger.WithField("conn_type", fmt.Sprintf("%T", conn)).
				Debug("testBypassHandshakeTypeCheck enabled; skipping handshake for non-*ntcp2.Conn")
			return nil
		}
		t.logger.WithField("conn_type", fmt.Sprintf("%T", conn)).
			Error("Accepted connection is not *ntcp2.Conn; rejecting")
		_ = conn.Close()
		// No slot was reserved before handshake, so no unreserve needed.
		err := oops.Errorf("accepted connection is not *ntcp2.Conn (got %T)", conn)
		t.onInboundHandshakeError(err)
		return err
	}

	// Use handshakeCtx (with timeout) for the handshake, not t.ctx
	if err := t.executeHandshake(ntcp2Conn, handshakeCtx); err != nil {
		t.onInboundHandshakeError(err)
		return err
	}

	t.setupAEADErrorCallback(ntcp2Conn)

	if err := t.extractAndStorePeerRouterInfo(ntcp2Conn, conn); err != nil {
		t.onInboundHandshakeError(err)
		return err
	}

	t.logHandshakeSuccess(conn)
	return nil
}

func (t *NTCP2Transport) onInboundHandshakeError(err error) {
	if err == nil {
		return
	}
	if hook := t.testInboundHandshakeErrorHook; hook != nil {
		hook(err)
	}
}

// executeHandshake performs the NTCP2 wire-format handshake on an accepted
// (responder) connection. Uses handshakeCtx (with timeout) to prevent goroutine
// leaks on slow/stuck handshakes.
//
// It MUST call (*ntcp2.Conn).Handshake — the NTCP2-specific handshake — and not
// the generic Noise handshake reachable through UnderlyingConn(). Per
// ntcp2.rst §"Message Format", the two-byte frame length field "is used in the
// data phase messages only. Message 1 and 2 AEAD frames are fixed length.
// Message 3 part 1 AEAD frame is fixed length." The generic Noise handshake
// writes and reads that 2-byte prefix on all three messages and sends nil
// payloads, so it omits the 16-byte options block (id/ver/padLen/m3p2Len/tsA),
// never reads or MixHashes the cleartext padding, and skips the mandatory
// responder checks (replay cache, tsA window, net-ID, padding bounds). It also
// leaves the connection's established flag clear, so data-phase I/O would fail
// even if the handshake appeared to complete.
//
// The upstream handshake already performs the spec's failure action for
// handshake protocol errors (random junk read + TCP RST, closing "without
// responding"), stores the decrypted peer message-3 payload for RouterInfo
// extraction, runs the post-handshake hook, propagates the SipHash keys and
// marks the connection established. Duplicating probing resistance here would
// read junk bytes twice, so it is deliberately not repeated.
func (t *NTCP2Transport) executeHandshake(ntcp2Conn *ntcp2.Conn, handshakeCtx context.Context) error {
	remoteAddr := "<unknown>"
	if ra := ntcp2Conn.RemoteAddr(); ra != nil { //nolint:all
		remoteAddr = ra.String()
	}

	err := ntcp2Conn.Handshake(handshakeCtx)
	if err != nil {
		t.recordNoiseHandshakeFailure()

		if errors.Is(err, context.DeadlineExceeded) {
			t.logger.WithFields(map[string]interface{}{
				"remote_addr": remoteAddr,
				"error_type":  "context.DeadlineExceeded",
			}).Warn("Inbound NTCP2 handshake timed out")
		} else {
			t.logger.WithField("remote_addr", remoteAddr).WithError(err).
				Warn("Inbound NTCP2 handshake failed")
		}

		// Upstream closes/RSTs the socket on protocol errors; Close is idempotent
		// and covers the non-protocol-error paths (e.g. deadline). No slot was
		// reserved before the handshake, so no unreserve is needed.
		_ = ntcp2Conn.Close()
		return WrapNTCP2Error(err, "inbound NTCP2 wire handshake")
	}

	err = ntcp2Conn.PropagatePeerStaticKey()
	if err != nil {
		return WrapNTCP2Error(err, "propagating peer static key")
	}
	return nil
}

// setupAEADErrorCallback wires the AEAD error callback so the peer receives a
// proper encrypted termination frame before the socket is torn down.
//
// C12 FIX: the previous implementation wrote BuildTerminationBlock's 12 bytes
// straight to the raw TCP socket. That is not a valid NTCP2 message — every
// data-phase frame must carry a SipHash-masked length prefix and be AEAD
// encrypted — and go-noise then closed the socket with SO_LINGER(0), which
// discards queued bytes, so the peer saw neither a frame nor the block.
//
// A data-phase AEAD failure desynchronises only the *inbound* state; the
// outbound cipher, write nonce, and SipHash mask are still in sync, so exactly
// one more framed write is valid and decryptable by the peer. go-noise's
// SendTerminationFrame performs that framing, and a nil error return here
// tells go-noise to close gracefully so the frame actually flushes.
//
// Spec: ntcp2.rst §"AEAD Error Handling" — "On a data phase AEAD
// authentication failure... the recipient should send a payload with a
// termination block containing an 'AEAD failure' reason code, and close the
// connection." The same action applies to an invalid length field.
func (t *NTCP2Transport) setupAEADErrorCallback(ntcp2Conn *ntcp2.Conn) {
	ntcp2Conn.OnAEADError = func(conn *ntcp2.Conn, validFramesReceived uint64) error {
		block := BuildTerminationBlockWithFrames(TerminationAEADFailure, validFramesReceived)
		if _, err := conn.SendTerminationFrame(block); err != nil {
			t.logger.WithError(err).
				Warn("NTCP2: failed to send AEAD-failure termination frame; closing abnormally")
			return err
		}
		t.logger.WithField("valid_frames_received", validFramesReceived).
			Debug("NTCP2: sent AEAD-failure termination frame")
		return nil
	}
}

// msg3PeerConn is the narrow view of the Noise connection that the msg3
// RouterInfo gate needs. *ntcp2.Conn satisfies it; tests substitute a mock to
// exercise the validation gate without a full Noise handshake.
type msg3PeerConn interface {
	Close() error
	PeerRouterInfoBytes() []byte
	PeerStaticKey() []byte
	RemoteAddr() net.Addr
}

// extractAndStorePeerRouterInfo extracts the peer's RouterInfo from msg3 and stores it.
//
// Spec (ntcp2.rst, SessionConfirmed Notes): "Bob must perform the usual Router
// Info validation. Ensure the signature type is supported, verify the
// signature, verify the timestamp is within bounds, and any other checks
// necessary." and "On any error, including AEAD, RI, DH, timestamp, or key
// validation failure, Bob must halt further message processing and close the
// connection." Every validation failure below is therefore fatal to the
// handshake — none may be logged and swallowed.
func (t *NTCP2Transport) extractAndStorePeerRouterInfo(ntcp2Conn msg3PeerConn, conn net.Conn) error {
	riBytes := ntcp2Conn.PeerRouterInfoBytes()
	if len(riBytes) == 0 {
		t.recordNoiseHandshakeFailure()
		t.logger.WithField("remote_addr", conn.RemoteAddr().String()).
			Warn("Inbound NTCP2: no RouterInfo block in msg3 — protocol violation; closing")
		_ = ntcp2Conn.Close()
		// No slot was reserved before handshake, so no unreserve needed.
		return oops.Errorf("inbound NTCP2: missing RouterInfo block in msg3")
	}

	peerRI, _, parseErr := router_info.ReadRouterInfo(riBytes)
	if parseErr != nil {
		t.recordNoiseHandshakeFailure()
		// Track parse failures separately for operator observability.
		// This allows alerting on RouterInfo quality issues without conflating
		// with NetDB storage failures.
		atomic.AddInt32(&t.routerInfoParseFailures, 1)

		// MEDIUM 5.2: RouterInfo parse failure should be a hard session-establishment error,
		// not a warning that allows degraded routing. Abort handshake on parse failure.
		t.logger.WithError(parseErr).WithFields(map[string]interface{}{
			"remote_addr":          conn.RemoteAddr().String(),
			"total_parse_failures": atomic.LoadInt32(&t.routerInfoParseFailures),
			"ri_bytes_len":         len(riBytes),
			"ri_bytes_prefix":      fmt.Sprintf("%x", riBytes[:min(logRouterInfoPrefixBytes, len(riBytes))]),
		}).Warn("Inbound NTCP2: failed to parse peer RouterInfo from msg3; aborting handshake")
		_ = ntcp2Conn.Close()
		// No slot was reserved before handshake, so no unreserve needed.
		return oops.Errorf("RouterInfo parse failed: %w", parseErr)
	}

	// C11 FIX: verify the RouterInfo signature over the exact wire bytes.
	// Previously this was never checked here (only inside the NetDB store,
	// whose error was swallowed), letting an attacker complete a handshake
	// with a forged or corrupt RouterInfo.
	if err := t.verifyPeerRouterInfoSignature(peerRI, conn); err != nil {
		_ = ntcp2Conn.Close()
		return err
	}

	// C11 FIX: verify the published timestamp is within bounds.
	if err := t.verifyPeerRouterInfoTimestamp(peerRI, conn); err != nil {
		_ = ntcp2Conn.Close()
		return err
	}

	// F107 FIX: Verify that the Noise-authenticated static key matches the RouterInfo's "s" option.
	// This prevents attackers from presenting a third party's RouterInfo and impersonating them.
	// The responder MUST compare the authenticated static key against the published NTCP2 "s" option.
	if err := t.verifyRouterInfoStaticKey(ntcp2Conn, peerRI, conn); err != nil {
		t.recordNoiseHandshakeFailure()
		t.logger.WithError(err).WithField("remote_addr", conn.RemoteAddr().String()).
			Warn("Inbound NTCP2: RouterInfo static key mismatch; terminating handshake")
		_ = ntcp2Conn.Close()
		return err
	}

	t.updateRemoteAddressWithIdentHash(ntcp2Conn, peerRI)
	if err := t.storeRouterInfoInNetDB(peerRI, conn); err != nil {
		// C11 FIX: A peer we just authenticated cannot be routed to without
		// its RouterInfo; i2pd terminates in this case too. Halt the
		// handshake instead of continuing with a degraded session.
		t.recordNoiseHandshakeFailure()
		atomic.AddInt32(&t.routerInfoStoreFailures, 1)
		t.logger.WithError(err).WithFields(map[string]interface{}{
			"remote_addr":          conn.RemoteAddr().String(),
			"total_store_failures": atomic.LoadInt32(&t.routerInfoStoreFailures),
		}).Warn("Inbound NTCP2: failed to persist peer RouterInfo in NetDB; aborting handshake")
		_ = ntcp2Conn.Close()
		return oops.Errorf("failed to store peer RouterInfo: %w", err)
	}
	return nil
}

// msg3RouterInfoMaxAge is how old a peer's msg3 RouterInfo may be and still be
// accepted. Matches i2pd's check (NETDB_MIN_EXPIRATION_TIMEOUT, 90 minutes):
// a router that has not republished in that long is stale and its static key
// may have rotated.
const msg3RouterInfoMaxAge = 90 * time.Minute

// msg3RouterInfoMaxFutureSkew is how far in the future a peer's msg3
// RouterInfo timestamp may be. Matches i2pd's check
// (NETDB_EXPIRATION_TIMEOUT_THRESHOLD, 2 minutes).
const msg3RouterInfoMaxFutureSkew = 2 * time.Minute

// verifyPeerRouterInfoSignature verifies the signature of a RouterInfo
// received in handshake message 3, over the exact bytes as received on the
// wire. A failure is fatal to the handshake per the spec's msg3 notes.
func (t *NTCP2Transport) verifyPeerRouterInfoSignature(peerRI router_info.RouterInfo, conn net.Conn) error {
	valid, err := peerRI.VerifySignature()
	if !valid || err != nil {
		t.recordNoiseHandshakeFailure()
		t.logger.WithError(err).WithFields(map[string]interface{}{
			"remote_addr": conn.RemoteAddr().String(),
			"sig_valid":   valid,
		}).Warn("Inbound NTCP2: msg3 RouterInfo signature verification failed; aborting handshake")
		if err != nil {
			return oops.Wrapf(err, "inbound NTCP2: msg3 RouterInfo signature verification failed")
		}
		return oops.Errorf("inbound NTCP2: msg3 RouterInfo signature verification failed")
	}

	t.logger.WithField("remote_addr", conn.RemoteAddr().String()).
		Debug("Inbound NTCP2: msg3 RouterInfo signature verified")
	return nil
}

// verifyPeerRouterInfoTimestamp checks the msg3 RouterInfo published date is
// within the accepted bounds (not older than msg3RouterInfoMaxAge, not more
// than msg3RouterInfoMaxFutureSkew ahead). A failure is fatal per spec.
func (t *NTCP2Transport) verifyPeerRouterInfoTimestamp(peerRI router_info.RouterInfo, conn net.Conn) error {
	published := peerRI.Published()
	if published == nil || published.Time().IsZero() {
		t.recordNoiseHandshakeFailure()
		t.logger.WithField("remote_addr", conn.RemoteAddr().String()).
			Warn("Inbound NTCP2: msg3 RouterInfo has no published timestamp; aborting handshake")
		return oops.Errorf("inbound NTCP2: msg3 RouterInfo missing published timestamp")
	}

	now := time.Now()
	publishedTime := published.Time()
	if age := now.Sub(publishedTime); age > msg3RouterInfoMaxAge {
		t.recordNoiseHandshakeFailure()
		t.logger.WithFields(map[string]interface{}{
			"remote_addr": conn.RemoteAddr().String(),
			"age_seconds": int64(age.Seconds()),
		}).Info("Inbound NTCP2: msg3 RouterInfo is too old; aborting handshake")
		return oops.Errorf("inbound NTCP2: msg3 RouterInfo is too old: published %s ago (max %s)",
			age.Round(time.Second), msg3RouterInfoMaxAge)
	}
	if skew := publishedTime.Sub(now); skew > msg3RouterInfoMaxFutureSkew {
		t.recordNoiseHandshakeFailure()
		t.logger.WithFields(map[string]interface{}{
			"remote_addr":    conn.RemoteAddr().String(),
			"future_seconds": int64(skew.Seconds()),
		}).Warn("Inbound NTCP2: msg3 RouterInfo is from the future; aborting handshake")
		return oops.Errorf("inbound NTCP2: msg3 RouterInfo published %s in the future (max %s)",
			skew.Round(time.Second), msg3RouterInfoMaxFutureSkew)
	}

	t.logger.WithField("remote_addr", conn.RemoteAddr().String()).
		Debug("Inbound NTCP2: msg3 RouterInfo timestamp within bounds")
	return nil
}

// updateRemoteAddressWithIdentHash updates the remote address with the real router hash.
func (t *NTCP2Transport) updateRemoteAddressWithIdentHash(ntcp2Conn msg3PeerConn, peerRI router_info.RouterInfo) {
	identHash, hashErr := peerRI.IdentHash()
	if hashErr != nil {
		return
	}
	remoteAddr, addrOk := ntcp2Conn.RemoteAddr().(*ntcp2.Addr)
	if addrOk {
		remoteAddr.SetRouterHash(identHash)
	}
}

// storeRouterInfoInNetDB stores the peer's RouterInfo in the local NetDB.
// E-5 remediation: Returns an error if storage fails, allowing the caller to log and
// surface metrics for storage failures. Type-asserts to RouterInfoStorerWithErrors
// if available; otherwise falls back to the void StoreRouterInfo method and returns nil.
func (t *NTCP2Transport) storeRouterInfoInNetDB(peerRI router_info.RouterInfo, conn net.Conn) error {
	storer := t.getRouterInfoStorer()
	if storer == nil {
		return nil
	}

	// E-5: Prefer error-returning storage for observability
	if storerWithErrors, ok := storer.(transport.RouterInfoStorerWithErrors); ok {
		if err := storerWithErrors.StoreRouterInfoWithError(peerRI); err != nil {
			return err
		}
		t.logger.WithField("remote_addr", conn.RemoteAddr().String()).
			Debug("Inbound NTCP2: stored peer RouterInfo in NetDB")
		return nil
	}

	// Fallback: void StoreRouterInfo (no error observability)
	storer.StoreRouterInfo(peerRI)
	t.logger.WithField("remote_addr", conn.RemoteAddr().String()).
		Debug("Inbound NTCP2: stored peer RouterInfo in NetDB (no error reporting)")
	return nil
}

// logHandshakeSuccess logs successful handshake completion with local capabilities.
func (t *NTCP2Transport) logHandshakeSuccess(conn net.Conn) {
	t.identityMu.RLock()
	localRI := t.identity
	t.identityMu.RUnlock()

	t.logger.WithFields(map[string]interface{}{
		"remote_addr":      conn.RemoteAddr().String(),
		"local_caps":       localRI.RouterCapabilities(),
		"local_addr_count": localRI.RouterAddressCount(),
	}).Debug("Inbound Noise XK handshake completed successfully (responder role)")
}

// trackInboundConnection registers the accepted connection for session counting
// and wraps it to ensure cleanup on close. Returns (wrappedConn, isFresh) where
// isFresh=true if this was a new insertion, or isFresh=false if a duplicate was detected.
// On duplicate detection, the duplicate is closed and the reserved slot is unreserved.
// A-1 fix: Ensure cleanup callback is registered before connection can be closed.
func (t *NTCP2Transport) trackInboundConnection(conn net.Conn) (net.Conn, bool) {
	peerHash := t.extractPeerHash(conn)

	// Delegate to SessionRegistry for core tracking logic
	if !t.sessionRegistry.TrackInboundConnection(conn, peerHash) &&
		(!t.replaceSilentSession(peerHash) || !t.sessionRegistry.TrackInboundConnection(conn, peerHash)) {
		// Duplicate detected: unreserve the slot and return the raw connection
		t.unreserveSessionSlot()
		t.logger.WithFields(map[string]interface{}{
			"remote_addr": conn.RemoteAddr().String(),
			"peer_hash":   logutil.HashPrefixPlain(peerHash),
		}).Debug("Duplicate inbound connection detected; reservation unreserved")
		return conn, false // Mark as duplicate, return raw connection
	}

	// Now create the wrapped connection with cleanup callback.
	// This ensures the callback is registered before anything can close the connection,
	// and it's only registered on connections that are actually in the map.
	wrappedConn := &trackedConn{
		Conn: conn,
		onClose: func() {
			t.removeInboundConnection(peerHash, conn)
		},
	}

	t.recordSessionEstablished()

	t.logger.WithFields(map[string]interface{}{
		"remote_addr":   conn.RemoteAddr().String(),
		"peer_hash":     logutil.HashPrefixPlain(peerHash),
		"session_count": t.GetSessionCount(),
	}).Debug("Accepted and tracked incoming NTCP2 connection")
	return wrappedConn, true // Mark as fresh
}

// extractPeerHash extracts the peer's router hash from an accepted connection.
// Returns a hash derived from the NTCP2Addr if available, or a hash derived
// from the remote address as a fallback key for session map tracking.
func (t *NTCP2Transport) extractPeerHash(conn net.Conn) data.Hash {
	return transport.DeriveConnectionHash(conn, func() (data.Hash, bool) {
		if ntcpAddr, ok := conn.RemoteAddr().(*ntcp2.Addr); ok {
			return ntcpAddr.RouterHash(), true
		}
		return data.Hash{}, false
	}, peerHashMarkerByte)
}

// trackedConn wraps a net.Conn to execute a cleanup function when closed.
// This ensures inbound connections are removed from the session tracking map
// when the connection is closed, preventing session counter drift.
type trackedConn struct {
	net.Conn
	onClose   func()
	closeOnce sync.Once
}

// Close closes the underlying connection and runs the cleanup callback exactly once.
// The cleanup callback always runs regardless of whether the underlying connection
// closes successfully, because a failed close still renders the connection unusable
// and we must not leak session map entries. Without this, failed closes (e.g., "use
// of closed network connection") would permanently leak entries in the session tracking
// map, eventually preventing new connections.
func (tc *trackedConn) Close() error {
	err := tc.Conn.Close()
	tc.closeOnce.Do(tc.onClose)
	return err
}

// Addr returns the network address the transport is bound to (plain IP:port).
// This returns the unwrapped TCP address for consistency with config.ListenerAddress.
// If callers need the wrapped NTCP2 address with router hash metadata, they should
// use ExtractNTCP2Addr on the transport's identity instead.
func (t *NTCP2Transport) Addr() net.Addr {
	t.identityMu.RLock()
	l := t.listener
	t.identityMu.RUnlock()
	if l == nil {
		return nil
	}

	// Get the listener's address (may be wrapped ntcp2.Addr with router hash)
	addr := l.Addr()
	if addr == nil {
		return nil
	}

	// Extract the underlying TCP address if it's wrapped
	// PB-2 fix: Return plain TCP address for consistency with config.ListenerAddress
	switch typedAddr := addr.(type) {
	case *ntcp2.Addr:
		// Unwrap the NTCP2-wrapped address to get the plain TCP address
		return typedAddr.UnderlyingAddr()
	case *net.TCPAddr:
		// Already a plain TCP address
		return typedAddr
	default:
		// Unknown address type, return as-is
		return addr
	}
}

// UpdateLocalRouterInfo replaces the stored local RouterInfo with a re-signed
// version that includes the transport's address. Safe to call during transport
// initialization (before the router starts accepting connections). Unlike
// SetIdentity, this does NOT recreate the listener.
func (t *NTCP2Transport) UpdateLocalRouterInfo(ri router_info.RouterInfo) {
	// Load config atomically
	cfg := t.config.Load()
	staticKey := cfg.Config.StaticKey

	if err := verifyLocalRouterInfoMatchesStaticKey(ri, staticKey); err != nil {
		t.logger.WithError(err).Error(
			"UpdateLocalRouterInfo: new RouterInfo's NTCP2 `s=` does not match " +
				"live static key — all subsequent outbound NTCP2 handshakes will " +
				"succeed cryptographically but be closed by remote peers (i2pd " +
				"GetNTCP2AddressWithStaticKey check). Investigate the call site that " +
				"supplied this RouterInfo.",
		)
		return
	}

	t.identityMu.Lock()
	t.identity = ri
	t.identityMu.Unlock()
}

// SetPeerConnNotifier wires a connection-outcome notifier into the transport.
// Call this after construction to enable PeerTracker feedback. Safe to call
// concurrently; the field is only read under t.identityMu or from the
// goroutine that dials (no hot-path lock needed because the pointer is set
// once before any sessions are created).
func (t *NTCP2Transport) SetPeerConnNotifier(n transport.PeerConnNotifier) {
	t.peerConnNotifier.Store(transport.IgnoreOwnOutages(n))
}

// getPeerConnNotifier returns the current PeerConnNotifier, or nil if none is set.
func (t *NTCP2Transport) getPeerConnNotifier() transport.PeerConnNotifier {
	if v := t.peerConnNotifier.Load(); v != nil {
		return v.(transport.PeerConnNotifier)
	}
	return nil
}

// SetRouterInfoRefresher wires a RouterInfo cache-eviction notifier so that
// stale entries are removed from NetDB after a handshake EOF failure.
func (t *NTCP2Transport) SetRouterInfoRefresher(r transport.RouterInfoRefresher) {
	t.routerInfoRefresher = r
}

// SetRouterInfoStorer wires a NetDB store so that RouterInfos received from
// inbound peers during the NTCP2 handshake are persisted locally. This is
// required for tunnel-build reply routing to work: the OBEP looks up the
// originator's RouterInfo in the NetDB when delivering a OutboundTunnelBuildReply.
func (t *NTCP2Transport) SetRouterInfoStorer(s transport.RouterInfoStorer) {
	t.routerInfoStorer.Store(s)
}

// getRouterInfoStorer returns the current RouterInfoStorer, or nil if none is set.
func (t *NTCP2Transport) getRouterInfoStorer() transport.RouterInfoStorer {
	if v := t.routerInfoStorer.Load(); v != nil {
		return v.(transport.RouterInfoStorer)
	}
	return nil
}

// SetRouterInfoFlooder wires a flooder so that data-phase RouterInfo blocks
// carrying the spec's "flood request" flag are flooded to the closest floodfill
// peers. Optional: without it, received RouterInfos are still validated and
// stored locally, but flood requests are logged and dropped.
func (t *NTCP2Transport) SetRouterInfoFlooder(f transport.RouterInfoFlooder) {
	t.routerInfoFlooder.Store(f)
}

// getRouterInfoFlooder returns the configured flooder, or nil.
func (t *NTCP2Transport) getRouterInfoFlooder() transport.RouterInfoFlooder {
	if v := t.routerInfoFlooder.Load(); v != nil {
		return v.(transport.RouterInfoFlooder)
	}
	return nil
}

// handleDataPhaseRouterInfo processes a RouterInfo block received during the NTCP2
// data phase.
//
// ntcp2.rst §"RouterInfo Block" Notes requires the receiver to: validate the
// Router Hash is the same peer it is connected to; treat the block as a local
// I2NP DatabaseStore message; validate the signature; validate a more-recent
// timestamp; store it in the local netdb; and, when flag bit 0 requests flooding
// and the receiver is a floodfill, flood it to the nearest floodfills. Flooding
// must not happen unless the RouterInfo contains published RouterAddresses.
//
// The netdb's own store path enforces hash binding and the more-recent-timestamp
// rule, so this handler supplies the peer-hash check, the signature check, the
// raw-bytes preservation for flooding, and the flood dispatch.
func (t *NTCP2Transport) handleDataPhaseRouterInfo(remoteAddr string, peerHash data.Hash, riBytes []byte, floodRequested bool) {
	peerRI, _, err := router_info.ReadRouterInfo(riBytes)
	if err != nil {
		atomic.AddInt32(&t.routerInfoParseFailures, 1)
		t.logger.WithError(err).WithField("remote_addr", remoteAddr).
			Warn("NTCP2 data phase: malformed RouterInfo block; ignoring")
		return
	}

	// Router Hash must match the peer this session is authenticated to;
	// otherwise a peer could inject a third party's RouterInfo.
	receivedHash, hashErr := peerRI.IdentHash()
	if hashErr != nil {
		t.logger.WithError(hashErr).WithField("remote_addr", remoteAddr).
			Warn("NTCP2 data phase: cannot compute RouterInfo hash; ignoring")
		return
	}
	if receivedHash != peerHash {
		t.logger.WithFields(map[string]interface{}{
			"remote_addr":     remoteAddr,
			"session_hash":    logutil.HashPrefixPlain(peerHash),
			"routerinfo_hash": logutil.HashPrefixPlain(receivedHash),
		}).Warn("NTCP2 data phase: RouterInfo hash does not match session peer; ignoring")
		return
	}

	// Validate the signature over the exact wire bytes.
	if valid, sigErr := peerRI.VerifySignature(); !valid || sigErr != nil {
		t.logger.WithError(sigErr).WithFields(map[string]interface{}{
			"remote_addr": remoteAddr,
			"sig_valid":   valid,
		}).Warn("NTCP2 data phase: RouterInfo signature invalid; ignoring")
		return
	}

	storer := t.getRouterInfoStorer()
	if storer == nil {
		t.logger.WithField("remote_addr", remoteAddr).
			Debug("NTCP2 data phase: RouterInfo received but no netdb storer configured")
		return
	}

	// Store as a local DatabaseStore. The netdb rejects entries whose published
	// timestamp is not more recent than the cached one.
	if storerWithErrors, ok := storer.(transport.RouterInfoStorerWithErrors); ok {
		if storeErr := storerWithErrors.StoreRouterInfoWithError(peerRI); storeErr != nil {
			t.logger.WithError(storeErr).
				WithField("remote_addr", remoteAddr).
				Debug("NTCP2 data phase: RouterInfo not stored (stale or invalid)")
			return
		}
	} else {
		storer.StoreRouterInfo(peerRI)
	}

	t.logger.WithFields(map[string]interface{}{
		"remote_addr":     remoteAddr,
		"flood_requested": floodRequested,
	}).Debug("NTCP2 data phase: stored peer RouterInfo from block")

	if !floodRequested {
		return
	}

	// "Flooding must not be requested unless there are published RouterAddresses
	// in the RouterInfo."
	if len(peerRI.RouterAddresses()) == 0 {
		t.logger.WithField("remote_addr", remoteAddr).
			Debug("NTCP2 data phase: flood requested for RouterInfo with no published addresses; not flooding")
		return
	}

	flooder := t.getRouterInfoFlooder()
	if flooder == nil {
		t.logger.WithField("remote_addr", remoteAddr).
			Debug("NTCP2 data phase: flood requested but no flooder configured")
		return
	}

	// Flood the RouterInfo as a properly framed RouterInfo DatabaseStore. The
	// NTCP2 block carries the RouterInfo UNCOMPRESSED (ntcp2.rst: RI blocks are
	// never gzip-compressed), but a DatabaseStore of type RouterInfo MUST carry a
	// 2-byte big-endian compressed length followed by the gzip-compressed
	// RouterInfo. Flooding the raw block bytes produced an uncompressed,
	// mis-framed payload that every recipient's validator silently rejected — the
	// flood was unfloodable (I2P-D-1). BuildRouterInfoStorePayload applies the
	// required framing.
	payload, err := i2np.BuildRouterInfoStorePayload(riBytes)
	if err != nil {
		t.logger.WithError(err).WithField("remote_addr", remoteAddr).
			Debug("NTCP2 data phase: failed to build RouterInfo flood payload; not flooding")
		return
	}
	flooder.FloodDatabaseStore(receivedHash, payload, i2np.DatabaseStoreTypeRouterInfo)
}

// SetIdentity updates the router identity used for new inbound handshakes,
// over the existing socket. Protected by identityMu to prevent races with
// GetSession/Accept/Compatible.
//
// The listener is deliberately NOT recreated. Per the transport.Transport
// contract, an already-bound transport updates its identity rather than
// rebinding, and rebinding could never have worked anyway: the old listener has
// to stay open for the swap to be atomic, and a second bind to the same port
// fails with EADDRINUSE. Identity is consumed per connection — go-noise clones
// the listener config on every Accept — so publishing a new config is enough.
//
// No config field carry-over is needed: createNTCP2ConfigFromIdentity plus
// initializeCryptoKeys reproduce exactly the construction sequence, and nothing
// in this package mutates the responder config afterwards — peer static keys and
// IVs go on per-dial clones, not on the listener config.
// See also [transport.Transport.SetIdentity].
func (t *NTCP2Transport) SetIdentity(ident router_info.RouterInfo) error {
	if err := t.logIdentityUpdate(ident); err != nil {
		return err
	}

	ntcp2Config, err := t.createNTCP2ConfigFromIdentity(ident)
	if err != nil {
		return err
	}
	// A fresh config carries no detector; re-apply the transport's cache so an
	// identity change does not silently fall back to the process-wide one.
	applyReplayDetector(ntcp2Config, t.handler)

	cfg := t.config.Load()
	if err := initializeCryptoKeys(ntcp2Config, ident, t.keystore, cfg.WorkingDir, nil); err != nil {
		return oops.Wrapf(err, "failed to reinitialize crypto keys after identity update")
	}

	t.identityMu.Lock()
	t.identity = ident
	oldCfg := t.config.Load()
	newCfg := *oldCfg // Shallow copy the Config struct
	newCfg.Config = ntcp2Config
	t.config.Store(&newCfg) // Atomic store of new config
	listener := t.listener
	t.identityMu.Unlock()

	// Publish to the listener last, so no connection is accepted with the new
	// identity while the transport still reports the old one.
	if err := applyListenerIdentity(listener, ntcp2Config, t.logger); err != nil {
		return err
	}

	t.logger.Info("Identity updated successfully")
	return nil
}

// applyListenerIdentity publishes a new identity config to the NTCP2 listener
// without touching its socket. A listener that does not implement
// [identityUpdater] (mock listeners in tests) is skipped: the transport-level
// config and identity have already been updated, and the accept loop keeps
// running on the listener it has.
func applyListenerIdentity(listener net.Listener, ntcp2Config *ntcp2.Config, log *logger.Entry) error {
	updater, ok := listener.(identityUpdater)
	if !ok {
		if listener != nil {
			log.Debug("NTCP2 listener does not support identity updates; transport config updated only")
		}
		return nil
	}
	if err := updater.UpdateIdentity(ntcp2Config); err != nil {
		return WrapNTCP2Error(err, "updating listener identity")
	}
	return nil
}

// identityUpdater is the subset of *ntcp2.Listener needed to publish a new
// identity. Declared as an interface so tests can inject mock listeners that
// lack the capability.
type identityUpdater interface {
	UpdateIdentity(cfg *ntcp2.Config) error
}

// logIdentityUpdate logs the identity update operation and validates the identity hash.
func (t *NTCP2Transport) logIdentityUpdate(ident router_info.RouterInfo) error {
	identHash, err := ident.IdentHash()
	if err != nil {
		return oops.Wrapf(err, "failed to get router identity hash")
	}
	identHashBytes := identHash.Bytes()
	t.logger.WithField("router_hash", logutil.HashPrefixPlain(identHashBytes)).Info("Updating NTCP2 transport identity")
	return nil
}

// createNTCP2ConfigFromIdentity creates a new NTCP2 configuration from the provided router identity.
func (t *NTCP2Transport) createNTCP2ConfigFromIdentity(ident router_info.RouterInfo) (*ntcp2.Config, error) {
	identityHash, err := ident.IdentHash()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to get router identity hash")
	}
	ntcp2Config, err := ntcp2.NewNTCP2Config(identityHash, false)
	if err != nil {
		t.logger.WithError(err).Error("Failed to create new NTCP2 config for identity update")
		return nil, WrapNTCP2Error(err, "updating identity")
	}
	applyNetworkIDFromIdentity(ntcp2Config, ident)
	return applyNTCP2FrameSettings(ntcp2Config), nil
}

// GetSession obtains a transport session with a router given its RouterInfo.
// It returns an existing session if one is already established, otherwise it
// dials the peer and performs the Noise XK handshake. See also [NTCP2Session].
func (t *NTCP2Transport) GetSession(routerInfo router_info.RouterInfo) (transport.TransportSession, error) {
	routerHash, err := routerInfo.IdentHash()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to get router hash")
	}
	routerHashBytes := routerHash.Bytes()
	t.logger.WithFields(map[string]interface{}{
		"router_hash": logutil.HashPrefixPlain(routerHashBytes),
		"operation":   "get_session",
	}).Debug("Getting NTCP2 session")

	if session, found := t.findExistingSession(routerHash); found {
		return session, nil
	}

	return t.createOutboundSession(routerInfo, routerHash)
}

// sessionMapEntryKind describes the type of entry found in the sessions map.
type sessionMapEntryKind int

const (
	// entryIsSession indicates the entry is already a *NTCP2Session.
	entryIsSession sessionMapEntryKind = iota
	// entryIsRawConn indicates the entry is a raw net.Conn that needs promotion.
	entryIsRawConn
	// entryIsAcceptedConn indicates the entry is an acceptedConn owned by Accept().
	entryIsAcceptedConn
	// entryIsUnexpected indicates the entry has an unrecognized type.
	entryIsUnexpected
)

// sessionMapEntryResolution describes the result of resolving a session map entry.
// This factored helper ensures all lookup paths apply the same guards (X-1 fix).
type sessionMapEntryResolution struct {
	kind    sessionMapEntryKind
	session *NTCP2Session // non-nil when kind == entryIsSession
	rawConn net.Conn      // non-nil when kind == entryIsRawConn
}

// resolveSessionMapEntry examines a session map entry and returns a resolution
// indicating whether it's already a session, needs promotion, should be skipped
// (acceptedConn), or is an unexpected type. This helper centralizes the type
// guards that prevent dual socket ownership (X-1) and accounting corruption (A-1).
func (t *NTCP2Transport) resolveSessionMapEntry(existing interface{}) sessionMapEntryResolution {
	// Fast path: already a full session.
	if ntcp2Session, ok := existing.(*NTCP2Session); ok {
		return sessionMapEntryResolution{
			kind:    entryIsSession,
			session: ntcp2Session,
		}
	}

	// Skip connections already delivered to Accept() (X-1 fix).
	// The Accept() consumer owns the socket; promotion would create dual ownership.
	// Match both value and pointer forms: SessionRegistry.MarkAccepted stores the
	// pointer form, so a value-only assertion misclassified accepted entries as
	// unexpected map entries.
	if transport.IsAcceptedConn(existing) {
		return sessionMapEntryResolution{kind: entryIsAcceptedConn}
	}

	// Raw connection needs promotion.
	if rawConn, ok := existing.(net.Conn); ok {
		return sessionMapEntryResolution{
			kind:    entryIsRawConn,
			rawConn: rawConn,
		}
	}

	// Unexpected type — should never happen in correct code.
	return sessionMapEntryResolution{kind: entryIsUnexpected}
}

// verifyMapIntegrity scans the sessions map and validates that all entries are
// of expected types: *NTCP2Session, acceptedConn, or net.Conn. This is primarily
// a debug-build function to catch map corruption early. Returns number of invalid
// entries found; zero means map is healthy.
// Map integrity check to prevent silent map corruption.
func (t *NTCP2Transport) verifyMapIntegrity() int {
	invalidCount := 0
	t.sessionRegistry.RangeWithHash(func(hash data.Hash, value interface{}) bool {
		// Value must be *NTCP2Session, acceptedConn, or net.Conn
		resolution := t.resolveSessionMapEntry(value)
		if resolution.kind == entryIsUnexpected {
			hashBytes := hash.Bytes()
			t.logger.WithFields(map[string]interface{}{
				"router_hash": logutil.HashPrefixPlain(hashBytes),
				"entry_value": fmt.Sprintf("%#v", value),
				"entry_type":  fmt.Sprintf("%T", value),
			}).Error("verifyMapIntegrity: invalid session map entry type")
			invalidCount++
		}
		return true
	})
	return invalidCount
}

func (t *NTCP2Transport) findExistingSession(routerHash data.Hash) (transport.TransportSession, bool) {
	existing, exists := t.sessionRegistry.Load(routerHash)
	if !exists {
		t.logNoSessionFound(routerHash)
		return nil, false
	}

	// Use centralized resolver to ensure consistent type guards across all lookup paths (X-1 fix).
	resolution := t.resolveSessionMapEntry(existing)

	switch resolution.kind {
	case entryIsSession:
		return t.validateExistingSession(resolution.session, routerHash)

	case entryIsRawConn:
		return t.promoteInboundConnection(resolution.rawConn, existing, routerHash)

	case entryIsAcceptedConn:
		// Skip — socket is owned by Accept() consumer.
		t.logNoSessionFound(routerHash)
		return nil, false

	case entryIsUnexpected:
		// Log unexpected type and return not-found.
		t.logger.WithField("entry_type", fmt.Sprintf("%T", existing)).
			Error("findExistingSession: unexpected session map entry type")
		t.logNoSessionFound(routerHash)
		return nil, false

	default:
		// Unreachable — all enum values handled.
		t.logNoSessionFound(routerHash)
		return nil, false
	}
}

// validateExistingSession checks whether an existing NTCP2 session is still
// alive. If stale, it evicts the session and returns false.
func (t *NTCP2Transport) validateExistingSession(s *NTCP2Session, routerHash data.Hash) (transport.TransportSession, bool) {
	if s.GetContext().Err() != nil {
		routerHashBytes := routerHash.Bytes()
		t.logger.WithFields(map[string]interface{}{
			"router_hash": logutil.HashPrefixPlain(routerHashBytes),
			"reason":      s.GetContext().Err().Error(),
		}).Info("Evicting stale NTCP2 session")
		// Identity-scoped: only drop the entry if it is still this session.
		t.removeSessionIfCurrent(routerHash, s)
		// The stale session was cancelled without a teardown (or its teardown
		// is still in flight); close it so its socket is released too.
		if !s.CloseRequested() {
			safeGo("NTCP2Transport.closeStaleSession", func() { _ = s.Close() })
		}
		return nil, false
	}
	routerHashBytes := routerHash.Bytes()
	t.logger.WithFields(map[string]interface{}{
		"router_hash":     logutil.HashPrefixPlain(routerHashBytes),
		"send_queue_size": s.SendQueueSize(),
	}).Debug("Reusing existing NTCP2 session")
	return s, true
}

// promoteInboundConnection promotes a raw inbound net.Conn to a full
// NTCP2Session using CompareAndSwap to prevent double-promotion races.
// Uses NewNTCP2SessionDeferred to avoid starting workers before CAS succeeds,
// matching the pattern in resolveExistingSession.
func (t *NTCP2Transport) promoteInboundConnection(conn net.Conn, original interface{}, routerHash data.Hash) (transport.TransportSession, bool) {
	// Defensive check: refuse to promote an acceptedConn (X-1 fix).
	// This should never happen if findExistingSession is correct, but
	// defense-in-depth prevents dual socket ownership.
	if transport.IsAcceptedConn(original) {
		atomic.AddInt32(&t.acceptedConnPromotionAttempts, 1)
		routerHashBytes := routerHash.Bytes()
		t.logger.WithFields(map[string]interface{}{
			"router_hash": logutil.HashPrefixPlain(routerHashBytes),
		}).Error("Refusing to promote acceptedConn (already delivered to Accept)")
		return nil, false
	}

	promoted := NewNTCP2SessionDeferred(conn, t.ctx, t.logger)

	// Start workers AFTER CAS succeeds, not before.
	// Starting workers before CAS means losers have running workers that may
	// interfere with the winner's connection (frame corruption, data races).
	// The old comment claimed this "ensures no other goroutine sees a session
	// without running workers," but that's a non-issue: only the winner is
	// visible in the map, and we start its workers immediately after CAS.

	routerHashBytes := routerHash.Bytes()

	// Use SessionRegistry.Promote to handle CAS, callback setup, and worker startup atomically
	promoteOpts := transport.PromoteOptions{
		PreflightCheck: func() error {
			// Pre-flight check: verify session is in map before starting workers
			if mapValue, exists := t.sessionRegistry.Load(routerHash); !exists {
				t.logger.WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).
					Error("CAS succeeded but session missing from map before StartWorkers")
				return fmt.Errorf("session not in map")
			} else if mapSession, ok := mapValue.(*NTCP2Session); !ok || mapSession != promoted {
				t.logger.WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).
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
				"router_hash": logutil.HashPrefixPlain(routerHashBytes),
			}).Debug("Promoted inbound net.Conn to NTCP2Session")
		},
	}

	result, ok := t.sessionRegistry.Promote(routerHash, original, promoted, promoteOpts)
	if ok {
		// Successfully promoted (session was already in map, just replaced the value)
		return result.(*NTCP2Session), true
	}

	// Promotion CAS failed. Another goroutine won the promotion race — discard
	// our duplicate. Detach the shared conn first, exactly as setupSession's
	// loser path does: the winner owns that socket now, so closing it here would
	// kill a live session and (since a failed read now tears a session down and
	// unregisters it) turn the peer's link into a dead one the router never
	// redials. Workers exit cleanly because Close() cancels the session context.
	promoted.DetachConn()
	_ = promoted.Close()

	if winner, exists := t.sessionRegistry.Load(routerHash); exists {
		if winnerSession, ok := winner.(*NTCP2Session); ok {
			return winnerSession, true
		}
	}
	return nil, false
}

// logNoSessionFound logs that no existing session was found for the given hash.
func (t *NTCP2Transport) logNoSessionFound(routerHash data.Hash) {
	routerHashBytes := routerHash.Bytes()
	t.logger.WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).Debug("No existing session found")
}

func (t *NTCP2Transport) createOutboundSession(routerInfo router_info.RouterInfo, routerHash data.Hash) (transport.TransportSession, error) {
	routerHashBytes := routerHash.Bytes()

	// Enforce connection pool limit before dialing (reserves a session slot atomically)
	err := t.checkSessionLimit()
	if err != nil && t.closeIdlestSession() {
		err = t.checkSessionLimit()
	}
	if err != nil {
		cfg := t.config.Load()
		t.logger.WithFields(map[string]interface{}{
			"router_hash":   logutil.HashPrefixPlain(routerHashBytes),
			"session_count": t.GetSessionCount(),
			"max_sessions":  cfg.GetMaxSessions(),
		}).Warn("Connection pool full, rejecting outbound session")
		return nil, err
	}

	t.logger.WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).Debug("Creating new outbound NTCP2 session")

	if n := t.getPeerConnNotifier(); n != nil {
		n.RecordTransportAttempt(routerHashBytes, "ntcp2")
	}
	dialStart := time.Now()
	conn, err := t.dialNTCP2Connection(routerInfo)
	if err != nil {
		t.handleDialFailure(routerHash, routerHashBytes, err)
		return nil, err
	}

	return t.finalizeOutboundSession(conn, routerHash, routerHashBytes, dialStart)
}

// handleDialFailure releases the reserved session slot and records dial failure metrics.
func (t *NTCP2Transport) handleDialFailure(routerHash data.Hash, routerHashBytes [32]byte, err error) {
	t.unreserveSessionSlot()
	t.logger.WithError(err).WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).Debug("Failed to dial NTCP2 connection")
	if t.routerInfoRefresher != nil && shouldRefreshRouterInfoOnDialFailure(err) {
		t.routerInfoRefresher.RequestRouterInfoRefresh(routerHash)
		t.logger.WithFields(map[string]interface{}{
			"router_hash": logutil.HashPrefixPlain(routerHashBytes),
			"reason":      classifyDialError(err),
		}).Info("Requested RouterInfo refresh after NTCP2 dial failure")
	}
	if n := t.getPeerConnNotifier(); n != nil {
		if isPermanentNTCP2DialFailure(err) {
			n.RecordPermanentFailureTransport(routerHashBytes, "ntcp2", "no_reachable_ntcp2_address")
		} else {
			n.RecordTransportFailure(routerHashBytes, "ntcp2", err.Error())
		}
	}
}

// isPermanentNTCP2DialFailure returns true when the error represents a peer
// that is structurally unreachable for NTCP2, rather than a transient network
// or handshake failure that should be retried.
func isPermanentNTCP2DialFailure(err error) bool {
	return errors.Is(err, ErrInvalidRouterInfo) || errors.Is(err, ErrNTCP2NotSupported)
}

func shouldRefreshRouterInfoOnDialFailure(err error) bool {
	switch classifyDialError(err) {
	case "handshake_rejected_eof", "connection_reset", "handshake_failed":
		return true
	default:
		return false
	}
}

// finalizeOutboundSession sets up the session object and records success metrics.
// E-4 fix: Ensure unreserveSessionSlot is called on all failure paths.
func (t *NTCP2Transport) finalizeOutboundSession(conn *ntcp2.Conn, routerHash data.Hash, routerHashBytes [32]byte, dialStart time.Time) (transport.TransportSession, error) {
	session, slotReleased := t.setupSession(conn, routerHash)
	if session == nil {
		// setupSession failed to hand back an owned session (corrupt session map
		// entry, or the peer already has an acceptedConn/session). setupSession
		// releases the reservation itself on every nil path, so only release it
		// here if it reports it did not — otherwise we double-decrement and drive
		// sessionCount negative (the accounting bug behind the "would go negative"
		// CRITICAL log).
		if !slotReleased {
			t.unreserveSessionSlot()
		}
		return nil, oops.Errorf("failed to set up session for %x: corrupt session map entry, connection closed", routerHashBytes[:8])
	}
	if n := t.getPeerConnNotifier(); n != nil {
		n.RecordTransportSuccess(routerHashBytes, "ntcp2", time.Since(dialStart).Milliseconds())
	}
	t.recordSessionEstablished()
	t.logger.WithFields(map[string]interface{}{
		"router_hash": logutil.HashPrefixPlain(routerHashBytes),
		"remote_addr": conn.RemoteAddr().String(),
	}).Debug("Successfully created outbound NTCP2 session")
	return session, nil
}

func (t *NTCP2Transport) dialNTCP2Connection(routerInfo router_info.RouterInfo) (*ntcp2.Conn, error) {
	candidates, err := t.extractNTCP2AddressInfo(routerInfo)
	if err != nil {
		return nil, err
	}

	peerHashBytes := t.getPeerHashBytes(routerInfo)
	return t.tryDialCandidates(candidates, peerHashBytes, routerInfo)
}

func (t *NTCP2Transport) tryDialCandidates(candidates []NTCP2DialCandidate, peerHashBytes []byte, routerInfo router_info.RouterInfo) (*ntcp2.Conn, error) {
	var lastErr error

	for i, candidate := range candidates {
		ntcp2Addr := candidate.Addr
		tcpAddrString := ntcp2Addr.String()
		if wrapped, ok := ntcp2Addr.(*ntcp2.Addr); ok {
			tcpAddrString = wrapped.UnderlyingAddr().String()
		}

		t.logger.WithFields(map[string]interface{}{
			"candidate_index": i + 1,
			"candidate_total": len(candidates),
			"remote_addr":     tcpAddrString,
			"peer_hash":       logutil.BytePrefix(peerHashBytes),
		}).Debug("Attempting NTCP2 dial candidate")

		config, err := t.createNTCP2ConfigForAddress(routerInfo, candidate.RouterAddress)
		if err != nil {
			lastErr = err
			t.logger.WithError(err).WithFields(map[string]interface{}{
				"candidate_index": i + 1,
				"candidate_total": len(candidates),
			}).Warn("Failed to create NTCP2 config for dial candidate")
			continue
		}

		t.logTCPConnectionAttempt(tcpAddrString, peerHashBytes)
		tcpDialStart := time.Now()
		conn, err := t.performNTCP2Handshake(ntcp2Addr, tcpAddrString, peerHashBytes, config, tcpDialStart)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		t.logger.WithError(err).WithFields(map[string]interface{}{
			"candidate_index": i + 1,
			"candidate_total": len(candidates),
		}).Debug("NTCP2 dial candidate failed")
	}

	if lastErr == nil {
		lastErr = oops.Errorf("NTCP2 dial failed: no dial candidates available")
	}
	return nil, lastErr
}

func dialCandidatesWithPerformer(
	t *NTCP2Transport,
	candidates []NTCP2DialCandidate,
	peerHashBytes []byte,
	config *ntcp2.Config,
	perform func(net.Addr, string, []byte, *ntcp2.Config, time.Time) (*ntcp2.Conn, error),
) (*ntcp2.Conn, error) {
	var lastErr error

	for i, candidate := range candidates {
		ntcp2Addr := candidate.Addr
		tcpAddrString := ntcp2Addr.String()
		if wrapped, ok := ntcp2Addr.(*ntcp2.Addr); ok {
			tcpAddrString = wrapped.UnderlyingAddr().String()
		}

		t.logger.WithFields(map[string]interface{}{
			"candidate_index": i + 1,
			"candidate_total": len(candidates),
			"remote_addr":     tcpAddrString,
			"peer_hash":       logutil.BytePrefix(peerHashBytes),
		}).Debug("Attempting NTCP2 dial candidate")

		t.logTCPConnectionAttempt(tcpAddrString, peerHashBytes)
		tcpDialStart := time.Now()
		conn, err := perform(ntcp2Addr, tcpAddrString, peerHashBytes, config, tcpDialStart)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		t.logger.WithError(err).WithFields(map[string]interface{}{
			"candidate_index": i + 1,
			"candidate_total": len(candidates),
		}).Debug("NTCP2 dial candidate failed")
	}

	if lastErr == nil {
		lastErr = oops.Errorf("NTCP2 dial failed: no dial candidates available")
	}
	return nil, lastErr
}

// extractNTCP2AddressInfo extracts all dialable NTCP2 addresses from the RouterInfo.
func (t *NTCP2Transport) extractNTCP2AddressInfo(routerInfo router_info.RouterInfo) ([]NTCP2DialCandidate, error) {
	candidates, err := ExtractNTCP2DialCandidatesWithMetadata(routerInfo)
	if err != nil {
		t.logger.WithError(err).Debug("Failed to extract NTCP2 address from RouterInfo")
		return nil, WrapNTCP2Error(err, "extracting NTCP2 address")
	}
	t.logger.WithField("candidate_count", len(candidates)).Debug("Extracted NTCP2 dial candidates")
	return candidates, nil
}

// getPeerHashBytes extracts the peer hash bytes from the RouterInfo.
func (t *NTCP2Transport) getPeerHashBytes(routerInfo router_info.RouterInfo) []byte {
	peerHash, _ := routerInfo.IdentHash()
	hashBytes := peerHash.Bytes()
	return hashBytes[:]
}

// logTCPConnectionAttempt logs the start of a TCP connection attempt.
func (t *NTCP2Transport) logTCPConnectionAttempt(tcpAddrString string, peerHashBytes []byte) {
	t.logger.WithFields(map[string]interface{}{
		"remote_addr": tcpAddrString,
		"peer_hash":   logutil.BytePrefix(peerHashBytes),
	}).Debug("Attempting raw TCP connection before noise handshake")
	t.logger.Debugf("Attempting TCP connection to peer at %s (hash: %s)", tcpAddrString, logutil.BytePrefix(peerHashBytes))
}

// performNTCP2Handshake performs the NTCP2 handshake after successful TCP connection.
// The handshake is split into two phases: TCP dial + Noise wrapping (no handshake),
// followed by a manual Handshake() call. This allows us to apply probing resistance
// (random delay + junk read) on handshake failure, so that both sides are
// indistinguishable from a random TCP service to an active prober.
// The TCP dial uses a 10 s context deadline (reduced from 30 s; P0.2) which is
// sufficient for reachable peers and avoids holding goroutines for 30 s against
// hosts that silently drop SYN packets.
// Spec reference: https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/ntcp2.rst
func (t *NTCP2Transport) performNTCP2Handshake(ntcp2Addr net.Addr, tcpAddrString string, peerHashBytes []byte, config *ntcp2.Config, tcpDialStart time.Time) (*ntcp2.Conn, error) {
	t.logger.WithField("remote_addr", ntcp2Addr.String()).Debug("Dialing NTCP2 connection")

	// Phase 1a: TCP dial with a deadline. The default is 10 s (P0.2: reduced from
	// 30 s to avoid blocking goroutines against hosts that silently drop SYN
	// packets), but the operator can override it via transport.connection_timeout
	// (I2P C1: this knob previously never reached the dial).
	dialCtx, dialCancel := context.WithTimeout(t.ctx, t.config.Load().GetConnectionTimeout())
	defer dialCancel()
	tcpDialer := &net.Dialer{}
	tcpConn, err := tcpDialer.DialContext(dialCtx, "tcp", tcpAddrString)
	if err != nil {
		t.recordTCPDialFailure()
		handshakeDuration := time.Since(tcpDialStart)
		t.logHandshakeFailure(tcpAddrString, peerHashBytes, err, handshakeDuration)
		return nil, WrapNTCP2Error(err, "dialing NTCP2 connection (TCP)")
	}

	// Phase 1b: Wrap the established TCP connection in NTCP2Conn (no handshake yet).
	conn, err := ntcp2.WrapNTCP2Conn(tcpConn, config)
	if err != nil {
		tcpConn.Close()
		handshakeDuration := time.Since(tcpDialStart)
		t.logHandshakeFailure(tcpAddrString, peerHashBytes, err, handshakeDuration)
		return nil, WrapNTCP2Error(err, "wrapping NTCP2 connection")
	}

	// Phase 2: Perform the NTCP2 wire-format handshake (no framing, 16-byte options block).
	// T-2 fix: Use a child context with timeout to prevent indefinite blocking
	// during Close(). This ensures that if the transport context is cancelled,
	// the handshake respects the min(transport deadline, 30s handshake timeout).
	handshakeStart := time.Now()
	const handshakeTimeout = 30 * time.Second
	handshakeCtx, cancel := context.WithTimeout(t.ctx, handshakeTimeout)
	defer cancel()

	if err := conn.Handshake(handshakeCtx); err != nil {
		t.recordNoiseHandshakeFailure()
		handshakeDuration := time.Since(handshakeStart)
		t.logHandshakeFailure(tcpAddrString, peerHashBytes, err, handshakeDuration)

		// Apply probing resistance: random delay + junk read before closing.
		// Both initiator and responder must behave identically on failure.
		raw := extractRawConn(conn.UnderlyingConn())
		t.logger.WithError(err).Debug("Outbound handshake failed, applying probing resistance")
		applyProbingResistance(handshakeCtx, raw)
		_ = conn.Close()
		return nil, WrapNTCP2Error(err, "NTCP2 handshake (probing resistance applied)")
	}

	t.logger.WithFields(map[string]interface{}{
		"remote_addr":       tcpAddrString,
		"peer_hash":         logutil.BytePrefix(peerHashBytes),
		"total_duration_ms": time.Since(tcpDialStart).Milliseconds(),
	}).Info("NTCP2 connection established")
	return conn, nil
}

// logHandshakeFailure logs detailed diagnostics for an NTCP2 handshake failure.
// This includes TCP-level failures since we now do a single connection attempt.
func (t *NTCP2Transport) logHandshakeFailure(tcpAddrString string, peerHashBytes []byte, err error, handshakeDuration time.Duration) {
	// Determine if this was a TCP-level failure or handshake-level failure
	errorType := classifyDialError(err)
	isTCPFailure := errorType == "timeout" || errorType == "connection_refused" ||
		errorType == "host_unreachable" || errorType == "no_route" || errorType == "network_unreachable"

	// IPv6 connectivity diagnostics
	isIPv6 := strings.Contains(tcpAddrString, "[")

	phase := "noise_handshake"
	impact := "cannot establish secure channel"
	if isTCPFailure {
		phase = "tcp_dial"
		impact = "network unreachable - check firewall/routing"
	}

	fields := map[string]interface{}{
		"remote_addr":    tcpAddrString,
		"peer_hash":      logutil.BytePrefix(peerHashBytes),
		"peer_hash_full": fmt.Sprintf("%x", peerHashBytes),
		"error_type":     errorType,
		"error_message":  err.Error(),
		"duration_ms":    handshakeDuration.Milliseconds(),
		"syscall_error":  getSyscallError(err),
		"is_ipv6":        isIPv6,
		"phase":          phase,
		"impact":         impact,
	}

	// IPv6 peers on an IPv4-only host will always fail with ENETUNREACH.
	// This is a known, persistent, expected condition — log at Debug to
	// avoid inflating the error rate with non-actionable noise.
	if isIPv6 && errorType == "network_unreachable" {
		t.logger.WithFields(fields).Debug("Skipping IPv6 peer — no IPv6 connectivity on this host")
		return
	}

	// Handshake rejections (EOF / connection reset during Noise handshake) are
	// expected when a new router joins the network — remote peers may not
	// recognise our identity and close immediately.
	isExpectedRejection := errorType == "handshake_rejected_eof" || errorType == "connection_reset"
	if isExpectedRejection {
		t.logger.WithFields(fields).Info("NTCP2 handshake rejected by peer")
	} else {
		t.logger.WithFields(fields).Info("Failed to dial NTCP2 connection")
	}

	if isTCPFailure {
		t.logger.WithFields(fields).Debug("TCP connection failed (details in structured fields above)")
	}
}

// classifyDialError categorizes network dial errors for structured logging
func classifyDialError(err error) string {
	if err == nil {
		return "none"
	}

	errStr := err.Error()
	switch {
	case strings.Contains(errStr, "timeout"):
		return "timeout"
	case strings.Contains(errStr, "refused"):
		return "connection_refused"
	case strings.Contains(errStr, "network is unreachable"):
		return "network_unreachable"
	case strings.Contains(errStr, "no route"):
		return "no_route"
	case strings.Contains(errStr, "unreachable"):
		// Catch-all for other unreachable errors (e.g., "host unreachable",
		// "no route to host"). Must come after the more specific "network is
		// unreachable" check above.
		return "host_unreachable"
	case strings.Contains(errStr, "EOF"):
		return "handshake_rejected_eof"
	case strings.Contains(errStr, "connection reset"):
		return "connection_reset"
	case strings.Contains(errStr, "handshake"):
		return "handshake_failed"
	case strings.Contains(errStr, "context canceled"):
		return "canceled"
	default:
		return "unknown"
	}
}

// getSyscallError extracts syscall error details from network errors
func getSyscallError(err error) string {
	if err == nil {
		return "none"
	}

	// Unwrap to find syscall.Errno
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if opErr.Err != nil {
			var syscallErr syscall.Errno
			if errors.As(opErr.Err, &syscallErr) {
				return fmt.Sprintf("syscall.Errno(%d): %s", syscallErr, syscallErr.Error())
			}
			return fmt.Sprintf("op_error: %s", opErr.Err.Error())
		}
	}

	return "not_syscall_error"
}

func (t *NTCP2Transport) createNTCP2ConfigForAddress(routerInfo router_info.RouterInfo, peerAddr *router_address.RouterAddress) (*ntcp2.Config, error) {
	if peerAddr == nil {
		return nil, oops.Wrapf(ErrInvalidRouterInfo, "nil peer RouterAddress")
	}

	remoteHash, err := routerInfo.IdentHash()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to get remote router hash")
	}

	ourStaticKey, err := t.ensureLocalStaticKeyConfigured()
	if err != nil {
		return nil, oops.Wrapf(err, "local NTCP2 static key is not configured")
	}

	config, err := ntcp2.NewNTCP2Config(remoteHash, true)
	if err != nil {
		return nil, WrapNTCP2Error(err, "creating NTCP2 config")
	}
	// The initiator writes its OWN network ID into msg1's options block, and the
	// responder requires it to match its own — so both sides must agree. Derive it
	// from our identity RouterInfo (which carries the configured netId), not the
	// peer's, so a testnet dial does not send the mainline default of 2.
	t.identityMu.RLock()
	applyNetworkIDFromIdentity(config, t.identity)
	t.identityMu.RUnlock()
	// Raise the outbound frame budget to the spec maximum before anything else
	// touches this config: go-noise's 16 KiB default would cap every message
	// this session can send, and the session drops rather than fragments
	// anything over the cap (ntcp2.rst:1626-1628).
	config = applyNTCP2FrameSettings(config)
	// The initiator side needs one too: ntcp2.rst:879-883 requires Alice to
	// "maintain a local cache of previously-used handshake values and reject
	// duplicates", keyed on "the 32-byte Y value (or its encrypted equivalent)",
	// which is exactly what go-noise checks on message 2 (MSG2_REPLAY). Without
	// this the per-dial config falls back to the unmanaged process-wide cache.
	applyReplayDetector(config, t.handler)

	config.WithStaticKey(ourStaticKey)
	config = config.WithRemoteRouterHash(remoteHash)

	if err := ConfigureDialConfigFromAddress(config, peerAddr); err != nil {
		t.logger.WithError(err).Error("Cannot extract peer static key for NTCP2 XK handshake - peer RouterInfo is missing required 's=' option")
		return nil, WrapNTCP2Error(err, "extracting peer NTCP2 static key")
	}

	if err := t.attachLocalRouterInfo(config); err != nil {
		return nil, err
	}

	return config, nil
}

// ensureLocalStaticKeyConfigured returns a valid 32-byte local static key for
// NTCP2 handshakes. If the current transport config is missing the static key,
// it derives the key from the router keystore and atomically stores it back in
// t.config so subsequent dials use a fully populated config.
func (t *NTCP2Transport) ensureLocalStaticKeyConfigured() ([]byte, error) {
	cfg := t.config.Load()
	if cfg == nil || cfg.Config == nil {
		return nil, oops.Errorf("ntcp2 config is not initialized")
	}
	if len(cfg.Config.StaticKey) == staticKeySize {
		return cfg.Config.StaticKey, nil
	}

	if t.keystore == nil {
		return nil, oops.Errorf("keystore is not configured")
	}

	t.staticKeyMu.Lock()
	defer t.staticKeyMu.Unlock()

	// Re-check after lock in case another goroutine already fixed it.
	cfg = t.config.Load()
	if cfg == nil || cfg.Config == nil {
		return nil, oops.Errorf("ntcp2 config is not initialized")
	}
	if len(cfg.Config.StaticKey) == staticKeySize {
		return cfg.Config.StaticKey, nil
	}

	t.identityMu.RLock()
	identity := t.identity
	t.identityMu.RUnlock()

	// IMPORTANT: do not copy ntcp2.Config by value (contains atomic internals).
	if err := loadStaticKeyFromRouter(cfg.Config, identity, t.keystore, nil); err != nil {
		return nil, WrapNTCP2Error(err, "loading static key from router keystore")
	}
	if len(cfg.Config.StaticKey) != staticKeySize {
		return nil, oops.Errorf("invalid static key size after keystore load: got %d", len(cfg.Config.StaticKey))
	}

	// republish current cfg for visibility symmetry with existing flow
	t.config.Store(cfg)

	t.logger.Debug("Recovered missing NTCP2 static key from keystore for strict RouterInfo verification")
	return cfg.Config.StaticKey, nil
}

// attachLocalRouterInfo serializes our RouterInfo and attaches it to the config for msg3.
func (t *NTCP2Transport) attachLocalRouterInfo(config *ntcp2.Config) error {
	t.identityMu.RLock()
	localRI := t.identity
	t.identityMu.RUnlock()

	// Load config atomically
	cfg := t.config.Load()
	ourStaticKey := cfg.Config.StaticKey

	// Per-dial sanity check: mirror i2pd's GetNTCP2AddressWithStaticKey.
	// i2pd silently terminates with zero data-phase bytes if the static key
	// we sent in msg1 is not published in any NTCP2 address of the RouterInfo
	// we send in msg3. This produces "frame #0 EOF" after a successful Noise
	// handshake. Detect and surface the mismatch here, before opening TCP.
	if err := verifyLocalRouterInfoMatchesStaticKey(localRI, ourStaticKey); err != nil {
		return oops.Wrapf(err,
			"outbound NTCP2: local RouterInfo does not advertise the static key "+
				"we will send in the Noise handshake; remote peers will silently "+
				"drop the connection after msg3")
	}

	riBytes, err := localRI.Bytes()
	if err != nil {
		return oops.Wrapf(err, "cannot serialize local RouterInfo for NTCP2 msg3")
	}
	addrCount := localRI.RouterAddressCount()
	sigValid, sigErr := localRI.VerifySignature()
	t.logger.WithFields(map[string]interface{}{
		"ri_bytes_len":    len(riBytes),
		"ri_addr_count":   addrCount,
		"sig_valid":       sigValid,
		"sig_verify_err":  fmt.Sprintf("%v", sigErr),
		"ri_bytes_prefix": fmt.Sprintf("%x", riBytes[:min(logRouterInfoPrefixBytes, len(riBytes))]),
		"ri_bytes_suffix": fmt.Sprintf("%x", riBytes[max(0, len(riBytes)-logRouterInfoPrefixBytes):]),
		"ri_bytes_full":   fmt.Sprintf("%x", riBytes),
	}).Debug("LocalRouterInfo for msg3 outbound")
	config.WithLocalRouterInfo(riBytes)
	return nil
}

// setupSession registers a freshly-dialled outbound connection in the session
// map. It returns the live session for the peer (either the one it stored, or an
// existing one it reused) and whether the caller's reserved session slot has
// already been released.
//
// The slotReleased return is the single source of truth for slot accounting on
// this path: setupSession releases the reservation itself whenever it does not
// hand back an owned session (the peer already has a session/acceptedConn, or a
// corrupt entry was discarded). The caller (finalizeOutboundSession) must
// release the slot only when slotReleased is false, so a single reservation is
// never released twice — the double-decrement that previously drove sessionCount
// negative under the outbound reuse race.
func (t *NTCP2Transport) setupSession(conn *ntcp2.Conn, routerHash data.Hash) (*NTCP2Session, bool) {
	// Create session WITHOUT starting workers to avoid spawning goroutines
	// that may be immediately discarded if an existing session wins the race.
	session := NewNTCP2SessionDeferred(conn, t.ctx, t.logger)

	// ntcp2.rst §"RouterInfo Block" requires a data-phase RouterInfo block to be
	// validated and stored as a local DatabaseStore, and flooded when its flag
	// requests it. Without this wiring the block is parsed and discarded.
	// conn.RemoteAddr() is never nil: NewNTCP2Conn rejects a nil remote address.
	remoteAddr := conn.RemoteAddr().String()
	session.SetRouterInfoCallback(func(riBytes []byte, floodRequested bool) {
		t.handleDataPhaseRouterInfo(remoteAddr, routerHash, riBytes, floodRequested)
	})

	// Start workers AFTER LoadOrStore succeeds, not before.
	// Starting workers before LoadOrStore means losers have running workers that
	// may interfere with the winner's connection (frame corruption, data races).
	// The old comment claimed this "ensures no other goroutine sees a session
	// without running workers," but that's a non-issue: only the winner is
	// visible in the map, and we start its workers immediately after LoadOrStore.

	existing, loaded := t.sessionRegistry.LoadOrStore(routerHash, session)
	if loaded {
		// A session already exists for this peer. Close the newly created
		// session (workers haven't started yet, so clean shutdown is simple)
		// and return the existing one. Release the reserved session slot.
		_ = session.Close()
		t.unreserveSessionSlot()
		// If the existing entry is an accepted marker, the Accept() consumer
		// owns that socket and will promote it to a session shortly. It is not
		// corrupt: do not delete it and do not attempt to reuse it here. Return
		// nil so the caller abandons this redundant outbound dial; the accepted
		// session is found and reused on the next lookup once promoted.
		if transport.IsAcceptedConn(existing) {
			routerHashBytes := routerHash.Bytes()
			t.logger.WithFields(map[string]interface{}{
				"router_hash": logutil.HashPrefixPlain(routerHashBytes),
			}).Debug("setupSession: peer already has an accepted connection owned by Accept — abandoning redundant dial")
			return nil, true
		}
		resolved := t.resolveExistingSession(existing, routerHash)
		if resolved == nil {
			// resolveExistingSession encountered an unexpected map entry type.
			// Delete the corrupt entry. We cannot reuse 'conn' because
			// session.Close() already closed it — return nil to signal failure.
			t.sessionRegistry.Delete(routerHash)
			routerHashBytes := routerHash.Bytes()
			t.logger.WithFields(map[string]interface{}{
				"router_hash": logutil.HashPrefixPlain(routerHashBytes),
			}).Error("setupSession: corrupt session map entry deleted, connection already closed — caller must re-dial")
			return nil, true
		}
		// Reused an existing session; this dial's reservation was released above.
		return resolved, true
	}

	// We won the store — start workers NOW
	// Pre-flight check: verify session is in map before starting workers
	routerHashBytes := routerHash.Bytes()
	if mapValue, exists := t.sessionRegistry.Load(routerHash); !exists {
		t.logger.WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).
			Error("LoadOrStore succeeded but session missing from map before StartWorkers")
	} else if mapSession, ok := mapValue.(*NTCP2Session); !ok || mapSession != session {
		t.logger.WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).
			Error("LoadOrStore succeeded but wrong session in map before StartWorkers")
	}

	// Wire up the cleanup callback BEFORE starting workers.
	// If a Close() happens between StartWorkers and SetCleanupCallback, the
	// session would be orphaned in the map because cleanup is not installed yet.
	//
	// The removal is identity-scoped: an error-torn session that closes after
	// the transport has already re-dialled this peer must not evict the newer
	// session that now owns the hash.
	session.SetCleanupCallback(func() {
		t.removeSessionIfCurrent(routerHash, session)
	})

	session.StartWorkers()

	// We own the session and its reservation; the caller must NOT release the slot.
	return session, false
}

// resolveExistingSession safely extracts or promotes an existing session map
// entry to *NTCP2Session. Accept() stores raw net.Conn values while
// setupSession stores *NTCP2Session values; this method handles both types
// to prevent a type assertion panic when the two race.
func (t *NTCP2Transport) resolveExistingSession(existing interface{}, routerHash data.Hash) *NTCP2Session {
	// Use centralized resolver to ensure consistent type guards across all lookup paths (X-1 fix).
	resolution := t.resolveSessionMapEntry(existing)

	switch resolution.kind {
	case entryIsSession:
		return resolution.session

	case entryIsRawConn:
		return t.promoteRawConnToSession(resolution.rawConn, routerHash, existing)

	case entryIsAcceptedConn:
		// Skip — socket is owned by Accept() consumer.
		return nil

	case entryIsUnexpected:
		// Should not reach here in practice. Log an error and return nil.
		// Log full value (not just type) for debugging corrupt map entries
		t.logger.WithField("entry_value", fmt.Sprintf("%#v", existing)).
			Error("resolveExistingSession: unexpected session map entry type — returning nil")
		return nil

	default:
		// Unreachable — all enum values handled.
		return nil
	}
}

// checkSessionLimit returns ErrConnectionPoolFull if the maximum number of
// concurrent sessions has been reached. Uses atomic compare-and-swap to
// reserve a session slot, preventing TOCTOU races under concurrent access.
// If the caller does not actually use the slot, they must call unreserveSessionSlot.
func (t *NTCP2Transport) checkSessionLimit() error {
	cfg := t.config.Load()
	maxSessions := cfg.GetMaxSessions()

	if t.sessionRegistry.CheckLimitAndIncrement(maxSessions) {
		return nil
	}

	current := t.sessionRegistry.Count()
	t.logger.WithFields(map[string]interface{}{
		"current_sessions": current,
		"max_sessions":     maxSessions,
	}).Warn("Session limit reached")
	return ErrConnectionPoolFull
}

// closeIdlestSession closes the session that has been idle the longest, so that a
// full pool does not stop us from connecting to a router we need. It returns
// false if every session was used within the last ntcp2EvictIdleTime.
func (t *NTCP2Transport) closeIdlestSession() bool {
	now := time.Now()
	idlest := ntcp2EvictIdleTime
	var victim *NTCP2Session
	t.sessionRegistry.RangeWithHash(func(_ data.Hash, value interface{}) bool {
		session, ok := value.(*NTCP2Session)
		if !ok || session.CloseRequested() {
			return true
		}
		if idle := session.idleFor(now); idle > idlest {
			victim, idlest = session, idle
		}
		return true
	})
	if victim == nil {
		return false
	}
	if err := victim.CloseWithReason(TerminationIdleTimeout); err != nil {
		t.logger.WithError(err).Debug("Closing the idlest NTCP2 session returned an error")
	}
	return true
}

// promoteRawConnToSession promotes a raw net.Conn to NTCP2Session with CAS protection.
// Includes a defensive check to refuse promotion of acceptedConn (S-1 fix).
func (t *NTCP2Transport) promoteRawConnToSession(rawConn net.Conn, routerHash data.Hash, existing interface{}) *NTCP2Session {
	// Defensive check: refuse to promote an acceptedConn (S-1 fix).
	// The entry must still be a rawConn at this point. If it has been changed to
	// AcceptedConn by another goroutine, we must not attempt promotion as that would
	// violate the ownership invariant (Accept() consumer owns the socket).
	// This race window exists between resolveSessionMapEntry's type check and this call.
	if transport.IsAcceptedConn(existing) {
		atomic.AddInt32(&t.acceptedConnPromotionAttempts, 1)
		routerHashBytes := routerHash.Bytes()
		t.logger.WithFields(map[string]interface{}{
			"router_hash": logutil.HashPrefixPlain(routerHashBytes),
		}).Error("Refusing to promote acceptedConn in promoteRawConnToSession (already delivered to Accept)")
		return nil
	}

	// Use deferred session creation to avoid starting workers before
	// we've confirmed this goroutine wins the CAS race. Workers on
	// a losing session would share the same conn, causing errors.
	promoted := NewNTCP2SessionDeferred(rawConn, t.ctx, t.logger)

	// Start workers AFTER CAS succeeds, not before.
	// Starting workers before CAS means losers have running workers that may
	// interfere with the winner's connection (frame corruption, data races).
	// The old comment claimed this "ensures no other goroutine sees a session
	// without running workers," but that's a non-issue: only the winner is
	// visible in the map, and we start its workers immediately after CAS.

	routerHashBytes := routerHash.Bytes()

	// Use SessionRegistry.Promote for CAS, callback setup, and worker startup
	promoteOpts := transport.PromoteOptions{
		PreflightCheck: func() error {
			// Pre-flight check: verify session is in map before starting workers
			if mapValue, exists := t.sessionRegistry.Load(routerHash); !exists {
				t.logger.WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).
					Error("CAS succeeded but session missing from map before StartWorkers")
				return fmt.Errorf("session not in map")
			} else if mapSession, ok := mapValue.(*NTCP2Session); !ok || mapSession != promoted {
				t.logger.WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).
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
				"router_hash": logutil.HashPrefixPlain(routerHashBytes),
			}).Debug("Promoted inbound net.Conn to NTCP2Session in setupSession")
		},
	}

	result, ok := t.sessionRegistry.Promote(routerHash, existing, promoted, promoteOpts)
	if ok {
		// Successfully promoted
		return result.(*NTCP2Session)
	}

	// CAS failed. Another goroutine won the promotion race. Handle
	// If the winner is an acceptedConn, it means the Accept() path won and
	// the connection is now owned by Accept. If it's a *NTCP2Session, another
	// promotion goroutine won. In either case, discard our promoted session.
	// Detach the shared conn before closing so the loser doesn't close
	// the winner's socket. Workers will exit cleanly when Close() cancels
	// the session context.
	promoted.DetachConn()
	_ = promoted.Close()

	if winner, exists := t.sessionRegistry.Load(routerHash); exists {
		if transport.IsAcceptedConn(winner) {
			// Accept() won against us. The connection is now owned by
			// Accept() and will be delivered to the listener. We don't increment the counter
			// here because we already incremented it at line 1910 (or didn't, if existing
			// was still rawConn at that point). This observation confirms the race occurred.
			routerHashBytes := routerHash.Bytes()
			t.logger.WithFields(map[string]interface{}{
				"router_hash": logutil.HashPrefixPlain(routerHashBytes),
				"winner":      "acceptedConn",
			}).Debug("Promotion lost to Accept() — connection now owned by Accept")
			return nil
		} else if winnerSession, ok := winner.(*NTCP2Session); ok {
			// Another promotion goroutine won the race. Return its session.
			return winnerSession
		}
	}
	return nil
}

// unreserveSessionSlot releases a session slot reserved by checkSessionLimit
// when the session was not actually established (e.g., handshake failure).
// Uses CAS loop to prevent the counter from going negative.
func (t *NTCP2Transport) unreserveSessionSlot() {
	t.sessionRegistry.DecrementCountSafe()
}

// Compatible returns true if a routerInfo is compatible with this transport.
// It checks that the RouterInfo has at least one directly dialable NTCP2 address
// (i.e., one with a valid host and port), not just any NTCP2 address listing.
// Higher layers use this to decide whether to attempt an NTCP2 session.
// See also [transport.Transport.Compatible].
func (t *NTCP2Transport) Compatible(routerInfo router_info.RouterInfo) bool {
	dialable := HasDialableNTCP2Address(&routerInfo)
	routerHash, err := routerInfo.IdentHash()
	if err != nil {
		t.logger.WithError(err).Warn("Failed to get router hash for compatibility check")
		return dialable
	}
	routerHashBytes := routerHash.Bytes()
	t.logger.WithFields(map[string]interface{}{
		"router_hash": logutil.HashPrefixPlain(routerHashBytes),
		"dialable":    dialable,
	}).Debug("Checking NTCP2 compatibility")
	return dialable
}

// removeSession removes a session from the session map (called by session cleanup callback)
func (t *NTCP2Transport) removeSession(routerHash data.Hash) {
	routerHashBytes := routerHash.Bytes()
	// A-4 fix: No longer gate on isShuttingDown. Let cleanup callbacks
	// always decrement properly, even during shutdown. Close() reconciliation
	// will only decrement truly-stale sessions (those that weren't cleaned up).
	// This makes shutdown accounting deterministic.
	t.sessionRegistry.Remove(routerHash)
	t.logger.WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).Debug("Removed session from transport session map")
}

// removeInboundConnection removes the registry entry of an inbound connection,
// unless a session has taken it over: that one removes itself when it closes.
func (t *NTCP2Transport) removeInboundConnection(peerHash data.Hash, conn net.Conn) {
	entry, _ := t.sessionRegistry.Load(peerHash)
	if owner, accepted := transport.AcceptedConnValue(entry); entry == conn || accepted && owner == conn {
		t.sessionRegistry.RemoveIfSession(peerHash, entry)
	}
}

// AdoptAcceptedSession registers the session the router built on a connection
// from Accept, so that GetSession reuses it and idle maintenance can close it.
func (t *NTCP2Transport) AdoptAcceptedSession(peerHash data.Hash, conn net.Conn, session *NTCP2Session) {
	tracked, ok := transport.UnwrapTrackedConn(conn).(*trackedConn)
	if !ok {
		return
	}
	session.AppendCleanupCallback(func() { t.removeSessionIfCurrent(peerHash, session) })
	if t.sessionRegistry.AdoptAccepted(peerHash, tracked.Conn, session) && session.GetContext().Err() != nil {
		// It closed before the callback was in place.
		t.removeSessionIfCurrent(peerHash, session)
	}
}

// removeSessionIfCurrent removes this session's registry entry only if the
// registry still holds this session for the peer's hash.
//
// An error-torn session must not evict a re-dialled replacement: once the
// transport has re-connected to the peer, the newer entry owns the hash and the
// slot reservation, and deleting it would re-create the dead-link and
// slot-leak failure this cleanup exists to prevent.
func (t *NTCP2Transport) removeSessionIfCurrent(routerHash data.Hash, session *NTCP2Session) {
	routerHashBytes := routerHash.Bytes()
	if t.sessionRegistry.RemoveIfSession(routerHash, session) {
		t.logger.WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).
			Debug("Removed session from transport session map")
		return
	}
	t.logger.WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).
		Debug("Session cleanup skipped: registry entry already replaced by a newer session")
}

// GetSessionCount returns the number of active sessions managed by this transport.
// Uses an atomic counter for O(1) performance instead of iterating the session map.
// It is used by higher layers to enforce connection limits and report status.
func (t *NTCP2Transport) GetSessionCount() int32 {
	return t.sessionRegistry.Count()
}

// GetMaxSessions returns how many sessions this transport may have at once.
func (t *NTCP2Transport) GetMaxSessions() int {
	return t.config.Load().GetMaxSessions()
}

// HasSession returns true if an active session exists for the given peer hash.
// This lets higher layers (e.g. tunnel peer selection) check reachability
// without triggering a new dial attempt. Implements transport.Transport.
//
// A session that has lost its context is not reported: nothing can be sent
// over it, and claiming otherwise would keep higher layers from redialling a
// peer whose link just died. Non-session registry entries (a raw inbound
// connection, or one already handed to Accept) are still reported, as they were
// before.
func (t *NTCP2Transport) HasSession(peerHash data.Hash) bool {
	value, ok := t.sessionRegistry.Load(peerHash)
	if !ok {
		return false
	}
	if session, isSession := value.(*NTCP2Session); isSession {
		return session.IsAlive()
	}
	return true
}

// GetRouterInfoParseFailures returns the total count of RouterInfo parse failures
// since transport startup. Incremented each time ReadRouterInfo fails on inbound msg3.
// Exposes peer RouterInfo quality for monitoring and alerting. High count
// indicates peer misconfiguration, network corruption, or attack attempts.
func (t *NTCP2Transport) GetRouterInfoParseFailures() int {
	return int(atomic.LoadInt32(&t.routerInfoParseFailures))
}

// GetRouterInfoStoreFailures returns the total count of RouterInfo storage failures
// since transport startup. Incremented each time storeRouterInfoInNetDB fails.
// E-3 fix: Exposes NetDB health for monitoring and alerting. High count indicates
// NetDB unavailability or I/O errors that break OBEP reply routing.
func (t *NTCP2Transport) GetRouterInfoStoreFailures() int {
	return int(atomic.LoadInt32(&t.routerInfoStoreFailures))
}

// GetTotalBandwidth returns the total bytes sent and received across all active sessions.
// This aggregates bandwidth statistics from all sessions managed by this transport.
func (t *NTCP2Transport) GetTotalBandwidth() (totalBytesSent, totalBytesReceived uint64) {
	t.sessionRegistry.RangeWithHash(func(hash data.Hash, value interface{}) bool {
		if session, ok := value.(*NTCP2Session); ok {
			sent, received := session.GetBandwidthStats()
			totalBytesSent += sent
			totalBytesReceived += received
		}
		return true // Continue iteration
	})
	t.logger.WithFields(map[string]interface{}{
		"total_bytes_sent":     totalBytesSent,
		"total_bytes_received": totalBytesReceived,
	}).Debug("Aggregated bandwidth across all sessions")
	return totalBytesSent, totalBytesReceived
}

// verifyRouterInfoStaticKey implements F107 security check:
// Verify that the Noise-authenticated static key matches the RouterInfo's published "s" option.
// This prevents attackers from presenting a third party's RouterInfo and impersonating them.
// Per I2P spec: the responder MUST compare the authenticated static key (from Noise handshake)
// against the published NTCP2 "s" option before accepting the RouterInfo.
//
// It also enforces ntcp2.rst:1142 — "Bob must validate that Alice's static
// key is a valid point on the curve here" — on the Noise-authenticated key
// before it is used any further. On failure the caller halts processing and
// closes abnormally per ntcp2.rst:1144-1147.
func (t *NTCP2Transport) verifyRouterInfoStaticKey(ntcp2Conn msg3PeerConn, peerRI router_info.RouterInfo, conn net.Conn) error {
	// Extract the published "s" option from the RouterInfo.
	// ExtractPeerStaticKey validates the key as a curve point (ntcp2.rst:298)
	// and accepts NTCP-published dual-protocol addresses (ntcp2.rst:1864-1867).
	publishedKey, err := ExtractPeerStaticKey(peerRI)
	if err != nil {
		return oops.Wrapf(err, "F107: failed to extract static key from RouterInfo")
	}

	if err := verifyRouterInfoStaticKeyError(ntcp2Conn, publishedKey); err != nil {
		return oops.Wrapf(err, "probable identity attack by %s", conn.RemoteAddr().String())
	}

	return nil
}

// Close closes the transport cleanly.
// It stops the accept loop, closes all active sessions, and releases the
// listener. After Close returns, the transport cannot be used again.
func (t *NTCP2Transport) Close() error {
	t.closeOnce.Do(func() {
		t.logger.Info("Closing NTCP2 transport")

		t.cancelTransportContext()
		listenerErr := t.closeNetworkListener()
		t.closeAllActiveSessions()
		t.waitForBackgroundOperations()

		t.closeErr = t.handleCloseCompletion(listenerErr)
	})
	return t.closeErr
}

// cancelTransportContext stops all transport operations by canceling the context.
func (t *NTCP2Transport) cancelTransportContext() {
	t.logger.Debug("Canceling transport context")
	t.cancel()
}

// closeNetworkListener closes the network listener if present.
// Returns any error encountered during closure.
func (t *NTCP2Transport) closeNetworkListener() error {
	// Phase 4: Stop port mapper before closing listener
	if t.portMapperManager != nil {
		if err := t.portMapperManager.Stop(); err != nil {
			t.logger.WithError(err).Warn("Failed to stop port mapper during close")
		}
	}

	if t.listener == nil {
		return nil
	}

	t.logger.Debug("Closing network listener")
	err := t.listener.Close()
	if err != nil {
		t.logger.WithError(err).Warn("Error closing listener")
	}
	return err
}

// closeAllActiveSessions iterates through all sessions and closes them.
// Logs the total number of sessions closed. A-4 fix: cleanup callbacks now
// run properly during shutdown, so sessions should be removed by their callbacks
// rather than by this explicit cleanup (reconciliation should find zero stale).
func (t *NTCP2Transport) closeAllActiveSessions() {
	// Set shutdown flag for visibility
	t.sessionRegistry.SetShutdown()

	t.logger.Debug("Closing all active sessions")
	sessionCount := 0

	t.sessionRegistry.RangeWithHash(func(hash data.Hash, value interface{}) bool {
		sessionCount++
		t.closeIndividualSession(hash, value)
		// Do NOT delete here. The cleanup callback
		// will delete the entry and decrement sessionCount. If we delete
		// here, we decrement immediately, and when the cleanup callback runs
		// (possibly delayed by GC/scheduler), it decrements again, causing
		// sessionCount to go negative. The reconciliation loop below will catch
		// any truly stale sessions (those without cleanup callbacks).
		return true
	})

	// A-4 fix: Reconcile by decrementing truly-stale sessions (those whose
	// cleanup callbacks didn't fire). With removeSession no longer gated,
	// this should find zero stale sessions in the normal case.
	var staleCount int
	staleHashes := []data.Hash{}
	t.sessionRegistry.RangeWithHash(func(hash data.Hash, value interface{}) bool {
		// Collect stale sessions to delete after iteration
		staleHashes = append(staleHashes, hash)
		return true
	})

	for _, hash := range staleHashes {
		t.sessionRegistry.Remove(hash)
		staleCount++
		// Remove() handles both deletion and safe decrement
	}
	if staleCount > 0 {
		t.logger.WithField("stale_sessions", staleCount).Warn("Found stale sessions after close")
		// A-3 fix: Track how often reconciliation finds drift for monitoring.
		// This should always be zero when accounting is correct (X-2/X-3 fixes).
		t.metrics.staleSessionsReconciled.Add(1)
	}
	// A-4 fix: Verify sessionCount is now 0 (all sessions properly decremented).
	// Non-zero indicates accounting bug (sessions without cleanup callbacks).
	finalCount := t.sessionRegistry.Count()
	if finalCount != 0 {
		t.logger.WithField("final_count", finalCount).Error("sessionCount non-zero after reconciliation")
		// Note: can't force-reset sessionRegistry count from here, but the registry
		// will maintain consistency for subsequent operations.
	}
	t.logger.WithField("session_count", sessionCount).Info("Closed all sessions")
}

// closeIndividualSession closes a single session and logs any errors.
// Handles both *NTCP2Session values (from setupSession) and raw net.Conn
// values (from Accept, not yet promoted) to prevent connection leaks on shutdown.
func (t *NTCP2Transport) closeIndividualSession(key, value interface{}) {
	routerHash, hashOk := key.(data.Hash)

	switch v := value.(type) {
	case *NTCP2Session:
		if err := v.Close(); err != nil && hashOk {
			routerHashBytes := routerHash.Bytes()
			t.logger.WithError(err).WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).Warn("Error closing session")
		}
	case transport.AcceptedConn:
		// Connection delivered to Accept() consumer.
		if closer, ok := v.Value.(interface{ Close() error }); ok {
			if err := closer.Close(); err != nil && hashOk {
				routerHashBytes := routerHash.Bytes()
				t.logger.WithError(err).WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).Warn("Error closing accepted connection")
			}
		}
	case *transport.AcceptedConn:
		// Pointer-form marker stored by SessionRegistry.MarkAccepted.
		if wrapped, ok := transport.AcceptedConnValue(v); ok {
			if closer, ok := wrapped.(interface{ Close() error }); ok {
				if err := closer.Close(); err != nil && hashOk {
					routerHashBytes := routerHash.Bytes()
					t.logger.WithError(err).WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).Warn("Error closing accepted connection")
				}
			}
		}
	case net.Conn:
		// Raw net.Conn stored by Accept() but never promoted to *NTCP2Session.
		if err := v.Close(); err != nil && hashOk {
			routerHashBytes := routerHash.Bytes()
			t.logger.WithError(err).WithField("router_hash", logutil.HashPrefixPlain(routerHashBytes)).Warn("Error closing raw inbound connection")
		}
	default:
		t.logger.Warn("Unexpected session map entry type during shutdown")
	}
}

// waitForBackgroundOperations blocks until all background goroutines complete.
// After this, pendingConns channel can be safely closed since no more senders will
// attempt to use it (accept loop has already returned).
func (t *NTCP2Transport) waitForBackgroundOperations() {
	t.logger.Debug("Waiting for background operations to complete")
	t.wg.Wait()

	// Drain any remaining connections from pendingConns queue
	// and close them to release session slots and trigger cleanup callbacks.
	// This ensures no connections are left abandoned when the transport closes.
	if t.pendingConns != nil {
		// Non-blocking drain: close any connections in the queue
		drainedCount := 0
		for {
			select {
			case conn := <-t.pendingConns:
				// Close this pending connection to release its session slot
				// and trigger the cleanup callback (which decrements sessionCount)
				if conn != nil {
					conn.Close()
					drainedCount++
				}
			default:
				// Queue is empty, stop draining
				goto endDrain
			}
		}
	endDrain:
		if drainedCount > 0 {
			t.logger.WithField("drained_connections", drainedCount).
				Debug("Drained pending connections during close")
		}
	}

	// Close pendingConns channel after all goroutines complete and drained.
	// This ensures:
	// 1. No new senders (accept loop has stopped)
	// 2. Any receivers blocked on pendingConns will wake up with ok=false
	// 3. Prevents panic from send-on-closed-channel
	if t.pendingConns != nil {
		close(t.pendingConns)
	}
}

// persistLastShutdownTime stores the current time as this router's NTCP2
// last-shutdown time via the same PersistentConfig mechanism that stores the
// obfuscation IV (ntcp2.rst:1917-1918). Failures are logged, not fatal: the
// requirement is persistence of a value used to compute downtime at the next
// startup, and losing it does not compromise the running router.
func (t *NTCP2Transport) persistLastShutdownTime() {
	cfg := t.config.Load()
	if cfg == nil || cfg.WorkingDir == "" {
		t.logger.Debug("No working directory configured, skipping NTCP2 last-shutdown persistence")
		return
	}
	if err := NewPersistentConfig(cfg.WorkingDir).SaveLastShutdownTime(time.Now()); err != nil {
		t.logger.WithError(err).Warn("Failed to persist NTCP2 last-shutdown time")
	}
}

// logPreviousDowntime calculates and logs the previous downtime from the
// persisted last-shutdown time at startup (ntcp2.rst:1917-1918). The stored
// value is what the spec requires routers to keep so the downtime "may be
// calculated at startup"; key rotation decisions based on it are deliberately
// not implemented (see the note in NewNTCP2Transport).
func logPreviousDowntime(workingDir string, logger *logger.Entry) {
	if workingDir == "" {
		return
	}
	downtime, known := NewPersistentConfig(workingDir).PreviousDowntime()
	if !known {
		logger.Debug("No persisted NTCP2 last-shutdown time (first run)")
		return
	}
	logger.WithField("previous_downtime", downtime.String()).
		Info("Calculated NTCP2 previous downtime from persisted last-shutdown time")
}

// handleCloseCompletion processes the final close status and returns appropriate error.
func (t *NTCP2Transport) handleCloseCompletion(listenerErr error) error {
	// ntcp2.rst:1917-1918: persistently store the last-shutdown time so the
	// previous downtime can be calculated at startup.
	t.persistLastShutdownTime()

	// Close the handler to stop replay cache cleanup goroutine.
	if t.handler != nil {
		t.handler.Close()
	}

	if listenerErr != nil {
		t.logger.WithError(listenerErr).Error("Transport closed with listener error")
		return WrapNTCP2Error(listenerErr, "closing listener")
	}

	t.logger.Info("NTCP2 transport closed successfully")
	return nil
}

// AcceptedConnPromotionAttempts returns the number of times promoteInboundConnection
// refused to promote an acceptedConn (X-1 bug detection metric).
// This counter should remain at 0 in a correct implementation. A non-zero value
// indicates findExistingSession bypassed the acceptedConn guard and attempted
// dual socket ownership.
func (t *NTCP2Transport) AcceptedConnPromotionAttempts() int32 {
	return atomic.LoadInt32(&t.acceptedConnPromotionAttempts)
}

// ValidateSessionCountingInvariant checks that sessionCount matches the number
// of entries in the sessions map (A-1 fix for SA-2). This invariant must hold:
// sessionCount == number of (net.Conn + acceptedConn + *NTCP2Session) entries
// Returns the mismatch count (0 = healthy, >0 = accounting bug detected).
// SA-2 FIX: Added explicit invariant validation to detect session counting leaks.
func (t *NTCP2Transport) ValidateSessionCountingInvariant() int {
	count := t.sessionRegistry.Count()
	var mapEntries int32 = 0
	t.sessionRegistry.RangeWithHash(func(hash data.Hash, value interface{}) bool {
		mapEntries++
		return true
	})

	mismatch := count - mapEntries
	if mismatch != 0 {
		t.logger.WithFields(map[string]interface{}{
			"session_count": count,
			"map_entries":   mapEntries,
			"mismatch":      mismatch,
		}).Error("SA-2: Session counting invariant violated (acceptedConn reservation mismatch)")
	}
	return int(mismatch)
}

// Name returns the name of this transport.
// It returns "NTCP2", which higher layers use to identify and select this
// transport among the available options.
func (t *NTCP2Transport) Name() string {
	return "NTCP2"
}
