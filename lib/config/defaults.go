package config

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-i2p/logger"
)

// ConfigDefaults contains all default configuration values for go-i2p.
// This centralizes default values to make them easy to discover, document, and modify.
//
// Design Principles:
// - All defaults should be sensible for typical use cases
// - Values should match I2P protocol standards where applicable
// - Performance defaults balance resource usage with responsiveness
// - Security defaults favor safety over convenience
type ConfigDefaults struct {
	// Router defaults
	Router RouterDefaults

	// Network Database defaults
	NetDB NetDBDefaults

	// Bootstrap defaults
	Bootstrap BootstrapDefaults

	// I2CP server defaults
	I2CP I2CPDefaults

	// I2PControl RPC server defaults
	I2PControl I2PControlDefaults

	// HTTP proxy defaults
	HTTPProxy HTTPProxyConfig

	// Tunnel defaults
	Tunnel TunnelDefaults

	// Transport defaults
	Transport TransportDefaults

	// Performance tuning defaults
	Performance PerformanceDefaults

	// Congestion advertisement defaults (Prop 162)
	Congestion CongestionDefaults
}

const (
	// MaxI2CPSessions is a defensive upper bound for I2CP session count.
	// Session IDs are 16-bit and random allocation degrades under high occupancy,
	// so this keeps deployments in a low-collision, operationally safe range.
	MaxI2CPSessions = 320
)

// RouterDefaults contains default values for router configuration
type RouterDefaults struct {
	// BaseDir is where per-system defaults are stored
	// Default: $HOME/.go-i2p/base
	BaseDir string

	// WorkingDir is where runtime files are modified
	// Default: $HOME/.go-i2p/config
	WorkingDir string

	// RouterInfoRefreshInterval is how often to update our RouterInfo
	// Default: 30 minutes
	RouterInfoRefreshInterval time.Duration

	// RouterInfoFile is the path where the router writes its own RouterInfo
	// (base64) for external tooling: dashboards, topology collectors and
	// identity scanners parse it to derive the router's ident hash. Written on
	// every RouterInfo publish. Empty disables the file.
	// Default: <working_dir>/router.info
	RouterInfoFile string

	// MessageExpirationTime is how long messages stay valid
	// Default: 60 seconds (I2P protocol standard)
	MessageExpirationTime time.Duration

	// MaxConcurrentSessions is maximum number of active transport sessions
	// Default: 200
	MaxConcurrentSessions int

	// BandwidthTier is the RouterInfo bandwidth capability letter (K/L/M/N/O/P/X).
	// Default: "" (auto-derived from configured bandwidth/session limits).
	BandwidthTier string

	// UpnpEnabled controls whether the router attempts UPnP/NAT-PMP port
	// mapping on its public transport bind. When true (the default, matching
	// the reference implementation and prior go-i2p behavior) the SSU2
	// transport opens a port mapping; set false to keep a public bind from
	// asking the gateway to open a port, which some operators prefer for
	// explicit firewall control or a stronger anonymity posture.
	// Default: true
	UpnpEnabled bool

	// ExternalAddress is the host[:port] advertised in the RouterInfo transport
	// addresses, overriding auto-detection. Empty (the default) auto-detects.
	// See RouterConfig.ExternalAddress.
	ExternalAddress string
}

// NetDBDefaults contains default values for network database configuration
type NetDBDefaults struct {
	// Path is the directory for storing network database files
	// Default: $HOME/.go-i2p/config/netDb
	Path string

	// MaxRouterInfos is maximum RouterInfos to store locally
	// Default: 5000
	MaxRouterInfos int

	// MaxLeaseSets is maximum LeaseSets to cache
	// Default: 1000
	MaxLeaseSets int

	// ExpirationCheckInterval is how often to check for expired entries
	// Default: 1 minute
	ExpirationCheckInterval time.Duration

	// LeaseSetRefreshThreshold is when to refresh before expiration
	// Default: 2 minutes before expiration
	LeaseSetRefreshThreshold time.Duration

	// ExplorationInterval is how often to explore the network
	// Default: 5 minutes
	ExplorationInterval time.Duration

	// FloodfillEnabled determines if this router acts as floodfill
	// Default: false (regular router mode)
	FloodfillEnabled bool

	// StrictRouterInfoNetworkValidation enforces required network options
	// on inbound RouterInfo entries.
	// Default: true
	StrictRouterInfoNetworkValidation bool

	// NetID is the I2P network identifier advertised and accepted.
	// Default: "2" (production I2P network)
	NetID string

	// RouterInfoAdmissionPressureThresholdPct sets the cache utilization
	// percentage where source-based RouterInfo admission limits engage.
	// Default: 80
	RouterInfoAdmissionPressureThresholdPct int
}

// BootstrapDefaults contains default values for network bootstrap
type BootstrapDefaults struct {
	// LowPeerThreshold triggers reseeding when peer count falls below this
	// Default: 10 peers
	LowPeerThreshold int

	// EmergencyReseedFloor is the RouterInfo count below which startup is
	// gated and the watchdog triggers an emergency reseed.
	// Default: 40 peers (DefaultEmergencyReseedFloor)
	EmergencyReseedFloor int

	// BootstrapType specifies which bootstrap method to use
	// Valid values: "auto", "file", "reseed", "local"
	// Default: "auto" (tries all methods)
	BootstrapType string

	// ReseedTimeout is maximum time to wait for reseed operations
	// Default: 60 seconds
	ReseedTimeout time.Duration

	// MinimumReseedPeers is minimum peers to get from reseed
	// Default: 50 peers
	MinimumReseedPeers int

	// ReseedRetryInterval is time between reseed attempts
	// Default: 5 minutes
	ReseedRetryInterval time.Duration

	// ReseedServers are the default reseed server configurations
	// Only reseed2.i2pgit.org is included by default (maintained by go-i2p dev team)
	// Additional reseed servers should be configured via config file
	ReseedServers []*ReseedConfig

	// ReseedStrategy determines how RouterInfos from multiple servers are combined.
	// Valid values: "union", "intersection", "random"
	// Default: "union"
	ReseedStrategy string

	// PeerCacheEnabled controls whether the peer cache mechanism is active.
	// Default: true
	PeerCacheEnabled bool

	// PeerCachePath is the on-disk location of the peer cache file.
	// Default: <workingDir>/peerCache
	PeerCachePath string

	// PeerCacheMaxSize is the maximum number of peers to keep in the cache.
	// Default: 500
	PeerCacheMaxSize int
}

// I2CPDefaults contains default values for I2CP server
type I2CPDefaults struct {
	// Enabled determines if I2CP server starts automatically
	// Default: true
	Enabled bool

	// Address is the listen address for I2CP server
	// Default: "localhost:7654" (I2P protocol standard port)
	Address string

	// Network is the network type: "tcp" or "unix"
	// Default: "tcp"
	Network string

	// MaxSessions is maximum concurrent I2CP sessions
	// Default: 100 sessions
	MaxSessions int

	// AllowInsecureCleartextAuth allows authenticated non-loopback I2CP over
	// cleartext TCP. Default: false (fail-closed).
	AllowInsecureCleartextAuth bool

	// MessageQueueSize is the buffer size for outbound messages per session
	// Default: 64 messages
	MessageQueueSize int

	// SessionTimeout is how long idle sessions stay alive
	// Default: 0 (sessions persist until the client disconnects)
	SessionTimeout time.Duration

	// ReadTimeout is maximum time to wait for client reads
	// Default: 60 seconds
	ReadTimeout time.Duration

	// WriteTimeout is maximum time to wait for client writes
	// Default: 30 seconds
	WriteTimeout time.Duration
}

// I2PControlDefaults contains default values for I2PControl JSON-RPC server
type I2PControlDefaults struct {
	// Enabled determines if I2PControl server starts automatically
	// Default: true (enabled to support the embedded TUI; config file creation
	// generates a random password to replace the default)
	Enabled bool

	// Address is the listen address for I2PControl server
	// Default: "localhost:7650" (I2PControl standard port)
	Address string

	// Password is used for token-based authentication
	// Default: "itoopie" (I2PControl standard default)
	// IMPORTANT: Change in production!
	Password string

	// UseHTTPS enables TLS/HTTPS for encrypted communication
	// Default: false (HTTP only)
	UseHTTPS bool

	// CertFile is the path to the TLS certificate file (PEM format)
	// Required when UseHTTPS is true
	CertFile string

	// KeyFile is the path to the TLS private key file (PEM format)
	// Required when UseHTTPS is true
	KeyFile string

	// TokenExpiration is how long authentication tokens remain valid
	// Default: 10 minutes
	TokenExpiration time.Duration

	// AllowPlaintextNonLoopback permits a non-loopback bind without HTTPS.
	// Default: false (fail-closed for non-loopback plaintext binds).
	AllowPlaintextNonLoopback bool

	// AllowDefaultPasswordNonLoopback allows the default password on
	// non-loopback binds for compatibility with legacy deployments.
	AllowDefaultPasswordNonLoopback bool

	// CORSAllowedOrigins explicitly whitelists browser origins for I2PControl.
	// Empty means server-derived localhost-safe defaults.
	CORSAllowedOrigins []string
}

// TunnelDefaults contains default values for tunnel management
type TunnelDefaults struct {
	// MinPoolSize is minimum tunnels to maintain per pool
	// Default: 4 tunnels
	MinPoolSize int

	// MaxPoolSize is maximum tunnels to maintain per pool
	// Default: 6 tunnels
	MaxPoolSize int

	// TunnelLength is hops per tunnel
	// Default: 3 hops (I2P protocol standard)
	TunnelLength int

	// TunnelLifetime is how long tunnels stay active
	// Default: 10 minutes (I2P protocol standard)
	TunnelLifetime time.Duration

	// TunnelTestInterval is how often to test tunnel health
	// Default: 60 seconds
	TunnelTestInterval time.Duration

	// TunnelTestTimeout is maximum time to wait for test response
	// Default: 5 seconds
	TunnelTestTimeout time.Duration

	// BuildTimeout is maximum time to wait for tunnel build
	// Default: 90 seconds (I2P protocol standard)
	BuildTimeout time.Duration

	// BuildRetries is maximum attempts to build a tunnel
	// Default: 3 attempts
	BuildRetries int

	// ReplaceBeforeExpiration is when to build replacement tunnel
	// Default: 2 minutes before expiration
	ReplaceBeforeExpiration time.Duration

	// MaintenanceInterval is how often to run pool maintenance
	// Default: 30 seconds
	MaintenanceInterval time.Duration

	// === Participating Tunnel Limits ===
	// These settings protect against resource exhaustion attacks

	// MaxParticipatingTunnels is the hard limit on tunnels where we act as intermediate hop
	// Default: 15000 (reasonable for typical hardware)
	MaxParticipatingTunnels int

	// ParticipatingLimitsEnabled enables global participating tunnel limits
	// Default: true
	ParticipatingLimitsEnabled bool

	// PerSourceRateLimitEnabled enables per-source tunnel build request rate limiting
	// Default: true
	PerSourceRateLimitEnabled bool

	// MaxBuildRequestsPerMinute is the maximum tunnel build requests per source per minute
	// Default: 10 (legitimate routers rarely request >5/min)
	MaxBuildRequestsPerMinute int

	// BuildRequestBurstSize is the burst allowance for tunnel build requests
	// Default: 3 (allows small bursts for tunnel rebuilds)
	BuildRequestBurstSize int

	// SourceBanDuration is how long to ban sources that exceed rate limits
	// Default: 5 minutes
	SourceBanDuration time.Duration
}

// SoftLimitParticipatingTunnels returns 50% of MaxParticipatingTunnels.
// The soft limit is always derived, not independently configured.
// Probabilistic rejection starts at the soft limit and increases toward 100%
// as we approach the hard limit.
func (t TunnelDefaults) SoftLimitParticipatingTunnels() int {
	return t.MaxParticipatingTunnels / participatingTunnelSoftLimitDivisor
}

// TransportDefaults contains default values for transport layer
type TransportDefaults struct {
	// NTCP2Enabled determines if NTCP2 transport is active
	// Default: true
	NTCP2Enabled bool

	// NTCP2Port is the listen port for NTCP2
	// Default: 0 (random port assigned by OS)
	NTCP2Port int

	// NTCP2MaxConnections is maximum concurrent NTCP2 sessions
	// Default: 512
	NTCP2MaxConnections int

	// NTCP2MaxInflightHandshakes bounds how many inbound NTCP2 handshakes the
	// transport runs at once, before any of them authenticates. Unlike
	// NTCP2MaxConnections, which is only enforced after a handshake succeeds,
	// this caps the work an unauthenticated peer can make the router do.
	// Default: 0 (use the transport's built-in default)
	// A negative value disables the bound.
	NTCP2MaxInflightHandshakes int

	// NTCP2MaxHandshakesPerSource bounds how many of those concurrent inbound
	// handshakes may come from one source IP, so a single host cannot consume
	// the whole budget.
	// Default: 0 (use the transport's built-in default)
	// A negative value disables the bound.
	NTCP2MaxHandshakesPerSource int

	// SSU2Enabled determines if SSU2 transport is active
	// Default: true
	SSU2Enabled bool

	// SSU2Port is the listen port for SSU2
	// Default: 0 (random port assigned by OS)
	SSU2Port int

	// SSU2MaxConnections is maximum concurrent SSU2 sessions.
	// Default: 0 (use the transport's built-in default)
	SSU2MaxConnections int

	// SSU2MaxInflightHandshakes bounds how many inbound SSU2 responder
	// handshakes the transport runs at once, before any of them authenticates.
	// Unlike SSU2MaxConnections, which is only enforced after a handshake
	// succeeds, this caps the work an unauthenticated SessionRequest can make
	// the router do.
	// Default: 0 (use the transport's built-in default)
	// A negative value disables the bound.
	SSU2MaxInflightHandshakes int

	// SSU2MaxHandshakesPerSource bounds how many of those concurrent inbound
	// handshakes may come from one source IP, so a single host cannot consume
	// the whole budget.
	// Default: 0 (use the transport's built-in default)
	// A negative value disables the bound.
	SSU2MaxHandshakesPerSource int

	// SSU2RequireRetry turns on the SSU2 listener's source-address validation:
	// the listener answers a SessionRequest that carries no valid retry token
	// with a Retry, so the initiator must prove it can receive packets at the
	// claimed source address before this router spends a handshake on it. That
	// makes a spoofed-source flood cost the spoofer more than it costs us.
	//
	// It is enabled by default: ssu2.rst's rollout table ships Address Validation
	// (Retry) on since 0.9.56, and the pinned go-noise answers a tokenless
	// SessionRequest from header values alone, so the Retry round-trip completes
	// with conformant peers. An earlier go-noise pinned here routed the
	// SessionRequest through its Token-Request path and AEAD-opened the
	// Noise-encrypted payload with the intro key, which always failed and dropped
	// every inbound SessionRequest; that upstream path is now fixed.
	//
	// The transport's pre-authentication bounds (SSU2MaxInflightHandshakes,
	// SSU2MaxHandshakesPerSource) cap the cost of a spoofed flood independently,
	// so turning this off does not lose that protection.
	//
	// Default: true (matches ssu2.DefaultRequireRetry).
	SSU2RequireRetry bool

	// ConnectionTimeout is maximum time to establish connection
	// Default: 30 seconds
	ConnectionTimeout time.Duration

	// IdleTimeout is when to close idle connections
	// Default: 5 minutes
	IdleTimeout time.Duration

	// MaxMessageSize is maximum I2NP message size
	// Default: 32768 bytes (32 KiB)
	MaxMessageSize int
}

// PerformanceDefaults contains default values for performance tuning
type PerformanceDefaults struct {
	// MessageQueueSize is the buffer for router message processing
	// Default: 256 messages
	MessageQueueSize int

	// WorkerPoolSize is concurrent message processing workers
	// Default: 8 workers (or GOMAXPROCS)
	WorkerPoolSize int

	// GarlicEncryptionCacheSize is cache size for garlic sessions
	// Default: 1000 sessions
	GarlicEncryptionCacheSize int

	// FragmentCacheSize is cache size for message fragment reassembly
	// Default: 500 fragments
	FragmentCacheSize int

	// CleanupInterval is how often to run cleanup tasks
	// Default: 5 minutes
	CleanupInterval time.Duration
}

// Defaults returns a ConfigDefaults instance with all default values set.
// This is the single source of truth for all configuration defaults.
func Defaults() ConfigDefaults {
	baseDir := filepath.Join(BuildI2PDirPath(), "base")
	workingDir := filepath.Join(BuildI2PDirPath(), "config")

	return ConfigDefaults{
		Router:      buildRouterDefaults(baseDir, workingDir),
		NetDB:       buildNetDBDefaults(workingDir),
		Bootstrap:   buildBootstrapDefaults(workingDir),
		I2CP:        buildI2CPDefaults(),
		I2PControl:  buildI2PControlDefaults(),
		HTTPProxy:   DefaultHTTPProxyConfig(),
		Tunnel:      buildTunnelDefaults(),
		Transport:   buildTransportDefaults(),
		Performance: buildPerformanceDefaults(),
		Congestion:  buildCongestionDefaults(),
	}
}

// buildRouterDefaults creates default router configuration values.
func buildRouterDefaults(baseDir, workingDir string) RouterDefaults {
	return RouterDefaults{
		BaseDir:                   baseDir,
		WorkingDir:                workingDir,
		RouterInfoRefreshInterval: DefaultRouterInfoRefreshInterval,
		RouterInfoFile:            filepath.Join(workingDir, "router.info"),
		MessageExpirationTime:     DefaultMessageExpirationTime,
		MaxConcurrentSessions:     DefaultMaxConcurrentSessions,
		BandwidthTier:             "",
		UpnpEnabled:               true,
		ExternalAddress:           "",
	}
}

// buildNetDBDefaults creates default network database configuration values.
func buildNetDBDefaults(workingDir string) NetDBDefaults {
	return NetDBDefaults{
		Path:                                    filepath.Join(workingDir, "netDb"),
		MaxRouterInfos:                          DefaultMaxRouterInfos,
		MaxLeaseSets:                            DefaultMaxLeaseSets,
		ExpirationCheckInterval:                 DefaultNetDBExpirationCheckInterval,
		LeaseSetRefreshThreshold:                DefaultNetDBLeaseSetRefreshThreshold,
		ExplorationInterval:                     DefaultNetDBExplorationInterval,
		FloodfillEnabled:                        false,
		StrictRouterInfoNetworkValidation:       true,
		NetID:                                   DefaultNetID,
		RouterInfoAdmissionPressureThresholdPct: DefaultRouterInfoAdmissionPressurePct,
	}
}

// buildBootstrapDefaults creates default bootstrap configuration values.
// Uses all KnownReseedServers for maximum network availability, consistent
// with DefaultBootstrapConfig.
func buildBootstrapDefaults(workingDir string) BootstrapDefaults {
	return BootstrapDefaults{
		LowPeerThreshold:     DefaultLowPeerThreshold,
		EmergencyReseedFloor: DefaultEmergencyReseedFloor,
		BootstrapType:        "auto",
		ReseedTimeout:        DefaultReseedTimeout,
		MinimumReseedPeers:   DefaultMinimumReseedPeers,
		ReseedRetryInterval:  DefaultReseedRetryInterval,
		ReseedServers:        KnownReseedServers,
		ReseedStrategy:       ReseedStrategyUnion,
		PeerCacheEnabled:     true,
		PeerCachePath:        filepath.Join(workingDir, "peerCache"),
		PeerCacheMaxSize:     DefaultPeerCacheMaxSize,
	}
}

// buildI2CPDefaults creates default I2CP server configuration values.
func buildI2CPDefaults() I2CPDefaults {
	return I2CPDefaults{
		Enabled:                    true,
		Address:                    fmt.Sprintf("localhost:%d", DefaultI2CPPort),
		Network:                    "tcp",
		MaxSessions:                DefaultI2CPMaxSessions,
		AllowInsecureCleartextAuth: false,
		MessageQueueSize:           DefaultI2CPMessageQueueSize,
		SessionTimeout:             DefaultSessionTimeout,
		ReadTimeout:                DefaultI2CPReadTimeout,
		WriteTimeout:               DefaultI2CPWriteTimeout,
	}
}

// buildI2PControlDefaults creates default I2PControl RPC server configuration values.
// I2PControl is enabled by default to support the embedded TUI. When a config file
// is created, a random password replaces the fallback "itoopie". If no config file
// exists and no password is provided via flags, the standard "itoopie" password is
// used with a security warning.
func buildI2PControlDefaults() I2PControlDefaults {
	return I2PControlDefaults{
		Enabled:                         true,
		Address:                         fmt.Sprintf("localhost:%d", DefaultI2PControlPort),
		Password:                        DefaultI2PControlPassword,
		UseHTTPS:                        false,
		CertFile:                        "",
		KeyFile:                         "",
		TokenExpiration:                 DefaultI2PControlTokenExpiration,
		AllowPlaintextNonLoopback:       false,
		AllowDefaultPasswordNonLoopback: false,
		CORSAllowedOrigins:              nil,
	}
}

// buildTunnelDefaults creates default tunnel configuration values.
func buildTunnelDefaults() TunnelDefaults {
	return TunnelDefaults{
		MinPoolSize:             DefaultTunnelPoolMinSize,
		MaxPoolSize:             DefaultTunnelPoolMaxSize,
		TunnelLength:            DefaultTunnelLength,
		TunnelLifetime:          DefaultTunnelLifetime,
		TunnelTestInterval:      DefaultTunnelTestInterval,
		TunnelTestTimeout:       DefaultTunnelTestTimeout,
		BuildTimeout:            DefaultTunnelBuildTimeout,
		BuildRetries:            DefaultTunnelBuildRetries,
		ReplaceBeforeExpiration: DefaultTunnelReplaceBeforeExpiration,
		MaintenanceInterval:     DefaultTunnelMaintenanceInterval,
		// Participating tunnel limits (resource exhaustion protection)
		MaxParticipatingTunnels:    DefaultMaxParticipatingTunnels,
		ParticipatingLimitsEnabled: true,
		PerSourceRateLimitEnabled:  true,
		MaxBuildRequestsPerMinute:  DefaultMaxBuildRequestsPerMinute,
		BuildRequestBurstSize:      DefaultBuildRequestBurstSize,
		SourceBanDuration:          DefaultSourceBanDuration,
	}
}

// buildTransportDefaults creates default transport layer configuration values.
func buildTransportDefaults() TransportDefaults {
	return TransportDefaults{
		NTCP2Enabled:        true,
		NTCP2Port:           0, // Random port
		NTCP2MaxConnections: DefaultNTCP2MaxConnections,
		// Zero defers to the NTCP2 transport's own documented defaults
		// (ntcp2.DefaultMaxInflightHandshakes / DefaultMaxHandshakesPerSource)
		// rather than restating the numbers here, so the two cannot drift.
		NTCP2MaxInflightHandshakes:  0,
		NTCP2MaxHandshakesPerSource: 0,
		SSU2Enabled:                 true,
		SSU2Port:                    0, // Random port
		// Zero defers to the SSU2 transport's own documented defaults
		// (ssu2.DefaultMaxSessions / DefaultMaxInflightHandshakes /
		// DefaultMaxHandshakesPerSource) rather than restating the numbers here,
		// so the two cannot drift.
		SSU2MaxConnections:         0,
		SSU2MaxInflightHandshakes:  0,
		SSU2MaxHandshakesPerSource: 0,
		SSU2RequireRetry:           true,
		ConnectionTimeout:          DefaultTransportConnectionTimeout,
		IdleTimeout:                DefaultTransportIdleTimeout,
		MaxMessageSize:             DefaultTransportMaxMessageSizeBytes, // 32 KiB
	}
}

// buildPerformanceDefaults creates default performance tuning configuration values.
func buildPerformanceDefaults() PerformanceDefaults {
	return PerformanceDefaults{
		MessageQueueSize:          DefaultPerformanceMessageQueueSize,
		WorkerPoolSize:            DefaultWorkerPoolSize,
		GarlicEncryptionCacheSize: DefaultGarlicEncryptionCacheSize,
		FragmentCacheSize:         DefaultFragmentCacheSize,
		CleanupInterval:           DefaultPerformanceCleanupInterval,
	}
}

// Validate checks if the provided configuration values are reasonable.
// Returns an error describing the first invalid value found.
func Validate(cfg ConfigDefaults) error {
	log.WithFields(logger.Fields{
		"at":     "ValidateConfigDefaults",
		"reason": "verification_requested",
	}).Debug("validating configuration defaults")
	return runConfigValidators(cfg)
}

// runConfigValidators executes all configuration validators in sequence.
// Returns the first error encountered or nil if all validations pass.
func runConfigValidators(cfg ConfigDefaults) error {
	log.WithFields(logger.Fields{
		"at":     "ValidateConfigDefaults",
		"reason": "running_all_validators",
	}).Debug("running all configuration validators")
	validators := []func() error{
		func() error { return validateRouter(cfg.Router) },
		func() error { return validateNetDB(cfg.NetDB) },
		func() error { return validateBootstrap(cfg.Bootstrap) },
		func() error { return validateI2CP(cfg.I2CP) },
		func() error { return validateI2PControl(cfg.I2PControl) },
		func() error { return validateHTTPProxy(cfg) },
		func() error { return validateTunnel(cfg.Tunnel) },
		func() error { return validateTransport(cfg.Transport) },
		func() error { return validatePerformance(cfg.Performance) },
		func() error { return validateCongestion(cfg.Congestion) },
	}

	for _, validator := range validators {
		if err := validator(); err != nil {
			log.WithError(err).Error("Configuration validation failed")
			return err
		}
	}
	log.WithFields(logger.Fields{
		"at":     "ValidateConfigDefaults",
		"reason": "all_validators_passed",
	}).Info("all configuration validations passed successfully")
	return nil
}

// validateRouter validates router configuration settings.
func validateRouter(router RouterDefaults) error {
	log.WithFields(logger.Fields{
		"at":     "validateRouterConfig",
		"reason": "validating_router_settings",
	}).Debug("validating router configuration")
	if router.MaxConcurrentSessions < 1 {
		log.WithField("max_concurrent_sessions", router.MaxConcurrentSessions).Error("Invalid router configuration")
		return newValidationError("Router.MaxConcurrentSessions must be at least 1")
	}
	if router.BandwidthTier != "" {
		tier := strings.ToUpper(router.BandwidthTier)
		switch tier {
		case "K", "L", "M", "N", "O", "P", "X":
			// Explicit tier is valid.
		default:
			log.WithField("bandwidth_tier", router.BandwidthTier).Error("Invalid router configuration")
			return newValidationError("Router.BandwidthTier must be one of K/L/M/N/O/P/X when set")
		}
	}
	if router.MessageExpirationTime < 1*time.Second {
		log.WithField("message_expiration_time", router.MessageExpirationTime).Error("Invalid router configuration")
		return newValidationError("Router.MessageExpirationTime must be at least 1 second")
	}
	log.WithFields(logger.Fields{
		"at":     "validateRouterConfig",
		"reason": "validation_passed",
	}).Debug("router configuration validated successfully")
	return nil
}

// validateNetDBPath validates that the NetDB path is not empty.
func validateNetDBPath(path string) error {
	if path == "" {
		log.WithFields(logger.Fields{
			"at":     "validateNetDBConfig",
			"reason": "empty_path",
		}).Error("invalid NetDB configuration")
		return newValidationError("NetDB.Path must not be empty")
	}
	return nil
}

// validateNetDBMaxRouterInfos validates the max router infos setting.
func validateNetDBMaxRouterInfos(maxRouterInfos int) error {
	return validateMinInt("max_router_infos", "NetDBConfig", maxRouterInfos, MinRouterInfos)
}

// validateNetDBMaxLeaseSets validates the max lease sets setting.
func validateNetDBMaxLeaseSets(maxLeaseSets int) error {
	return validateMinInt("max_lease_sets", "NetDBConfig", maxLeaseSets, 1)
}

func validateRouterInfoAdmissionPressureThresholdPct(threshold int) error {
	if threshold < MinAdmissionPressurePct || threshold > MaxAdmissionPressurePct {
		log.WithField("router_info_admission_pressure_threshold_pct", threshold).Error("Invalid NetDB configuration")
		return newValidationError(fmt.Sprintf("NetDB.RouterInfoAdmissionPressureThresholdPct must be between %d and %d", MinAdmissionPressurePct, MaxAdmissionPressurePct))
	}
	return nil
}

// runValidation runs a sequence of validator functions with logging bookends.
func runValidation(name, startMsg, successMsg string, validators ...func() error) error {
	logValidationStart(name, startMsg)
	for _, v := range validators {
		if err := v(); err != nil {
			return err
		}
	}
	logValidationSuccess(name, successMsg)
	return nil
}

// validateNetDB validates network database configuration settings.
func validateNetDB(netdb NetDBDefaults) error {
	return runValidation(
		"validateNetDBConfig", "validating_netdb_settings", "NetDB configuration validated successfully",
		func() error { return validateNetDBPath(netdb.Path) },
		func() error { return validateNetDBMaxRouterInfos(netdb.MaxRouterInfos) },
		func() error { return validateNetDBMaxLeaseSets(netdb.MaxLeaseSets) },
		func() error {
			return validateRouterInfoAdmissionPressureThresholdPct(netdb.RouterInfoAdmissionPressureThresholdPct)
		},
	)
}

// validateBootstrap validates bootstrap configuration settings.
func validateBootstrap(bootstrap BootstrapDefaults) error {
	return runValidation(
		"validateBootstrapConfig", "validating_bootstrap_settings", "bootstrap configuration validated successfully",
		func() error { return validateLowPeerThreshold(bootstrap.LowPeerThreshold) },
		func() error { return validateEmergencyReseedFloor(bootstrap.EmergencyReseedFloor) },
		func() error { return validateMinimumReseedPeers(bootstrap.MinimumReseedPeers) },
		func() error { return validateBootstrapType(bootstrap.BootstrapType) },
		func() error { return validateReseedStrategyIfSet(bootstrap.ReseedStrategy) },
	)
}

// logValidationStart logs the start of a validation phase.
func logValidationStart(at, reason string) {
	log.WithFields(logger.Fields{
		"at":     at,
		"reason": reason,
		"phase":  "startup",
	}).Debug("starting validation")
}

// logValidationSuccess logs successful validation completion.
func logValidationSuccess(at, message string) {
	log.WithFields(logger.Fields{
		"at":     at,
		"reason": "validation_passed",
		"phase":  "startup",
	}).Debug(message)
}

// validateLowPeerThreshold validates the LowPeerThreshold setting.
func validateLowPeerThreshold(threshold int) error {
	return validateMinInt("low_peer_threshold", "BootstrapConfig", threshold, 1)
}

// validateEmergencyReseedFloor validates the EmergencyReseedFloor setting.
// 0 is permitted and means "use the built-in default"; negative values are
// rejected because they would silently disable the floor, which router.testnet
// expresses explicitly.
func validateEmergencyReseedFloor(floor int) error {
	if floor >= 0 {
		return nil
	}
	log.WithFields(logger.Fields{
		"at":                     "validateBootstrapConfig",
		"reason":                 "emergency_reseed_floor_too_low",
		"emergency_reseed_floor": floor,
		"minimum_required":       0,
	}).Error("invalid BootstrapConfig configuration")
	return newValidationError("BootstrapConfig.emergency_reseed_floor must be at least 0 (0 uses the default)")
}

// validateMinimumReseedPeers validates the MinimumReseedPeers setting.
func validateMinimumReseedPeers(peers int) error {
	return validateMinInt("minimum_reseed_peers", "BootstrapConfig", peers, 1)
}

// validateBootstrapType validates the BootstrapType setting.
func validateBootstrapType(bootstrapType string) error {
	validBootstrapTypes := map[string]bool{
		"auto": true, "file": true, "reseed": true, "local": true,
	}
	if !validBootstrapTypes[bootstrapType] {
		log.WithFields(logger.Fields{
			"at":             "validateBootstrapConfig",
			"reason":         "invalid_bootstrap_type",
			"bootstrap_type": bootstrapType,
		}).Error("invalid bootstrap configuration")
		return newValidationError("Bootstrap.BootstrapType must be one of: auto, file, reseed, local")
	}
	return nil
}

// validateReseedStrategyIfSet validates the ReseedStrategy if it's specified.
func validateReseedStrategyIfSet(strategy string) error {
	if strategy != "" && !IsValidReseedStrategy(strategy) {
		log.WithFields(logger.Fields{
			"at":              "validateBootstrapConfig",
			"reason":          "invalid_reseed_strategy",
			"reseed_strategy": strategy,
		}).Error("invalid bootstrap configuration")
		return newValidationError("Bootstrap.ReseedStrategy must be one of: union, intersection, random")
	}
	return nil
}

// validateI2CPMaxSessions validates the max sessions setting.
func validateI2CPMaxSessions(maxSessions int) error {
	if maxSessions < 1 {
		log.WithFields(logger.Fields{
			"at":               "validateI2CPConfig",
			"reason":           "max_sessions_too_low",
			"max_sessions":     maxSessions,
			"minimum_required": 1,
		}).Error("invalid I2CP configuration")
		return newValidationError("I2CP.MaxSessions must be at least 1")
	}

	if maxSessions > MaxI2CPSessions {
		log.WithFields(logger.Fields{
			"at":              "validateI2CPConfig",
			"reason":          "max_sessions_too_high",
			"max_sessions":    maxSessions,
			"maximum_allowed": MaxI2CPSessions,
		}).Error("invalid I2CP configuration")
		return newValidationError(fmt.Sprintf("I2CP.MaxSessions must be at most %d", MaxI2CPSessions))
	}

	return nil
}

// validateI2CPMessageQueueSize validates the message queue size setting.
func validateI2CPMessageQueueSize(msgQueueSize int) error {
	return validateMinInt("message_queue_size", "I2CPConfig", msgQueueSize, 1)
}

// validateI2CPNetworkType validates the network type setting.
func validateI2CPNetworkType(network string) error {
	validNetworkTypes := map[string]bool{"tcp": true, "unix": true}
	if validNetworkTypes[network] {
		return nil
	}
	log.WithFields(logger.Fields{
		"at":      "validateI2CPConfig",
		"reason":  "invalid_network_type",
		"network": network,
	}).Error("invalid I2CP configuration")
	return newValidationError("I2CP.Network must be one of: tcp, unix")
}

// validateI2CP validates I2CP server configuration settings.
func validateI2CP(i2cp I2CPDefaults) error {
	return runValidation(
		"validateI2CPConfig", "validating_i2cp_settings", "I2CP configuration validated successfully",
		func() error { return validateI2CPMaxSessions(i2cp.MaxSessions) },
		func() error { return validateI2CPMessageQueueSize(i2cp.MessageQueueSize) },
		func() error { return validateI2CPNetworkType(i2cp.Network) },
	)
}

// validateI2PControl validates I2PControl RPC server configuration settings.
func validateI2PControl(i2pcontrol I2PControlDefaults) error {
	log.WithFields(logger.Fields{
		"at":     "validateI2PControlConfig",
		"reason": "validating_i2pcontrol_settings",
		"phase":  "startup",
	}).Debug("validating I2PControl configuration")

	if err := validateI2PControlSecurity(i2pcontrol); err != nil {
		return err
	}

	if err := validateI2PControlHTTPS(i2pcontrol); err != nil {
		return err
	}

	if err := validateI2PControlTokenExpiration(i2pcontrol); err != nil {
		return err
	}

	log.WithFields(logger.Fields{
		"at":     "validateI2PControlConfig",
		"reason": "validation_passed",
		"phase":  "startup",
	}).Debug("I2PControl configuration validated successfully")
	return nil
}

// validateI2PControlSecurity rejects non-localhost binding with default password over HTTP
// and warns about any HTTP on non-localhost to prevent accidental exposure of the
// I2PControl interface and credential sniffing.
func validateI2PControlSecurity(i2pcontrol I2PControlDefaults) error {
	if !i2pcontrol.Enabled {
		return nil
	}

	isLocalhost := strings.HasPrefix(i2pcontrol.Address, LocalhostPrefix) ||
		strings.HasPrefix(i2pcontrol.Address, LoopbackIPv4Prefix) ||
		strings.HasPrefix(i2pcontrol.Address, LoopbackIPv6Prefix)

	// Hard reject: non-localhost + default password (regardless of HTTPS)
	if !isLocalhost && i2pcontrol.Password == DefaultI2PControlPassword {
		log.WithFields(logger.Fields{
			"at":     "validateI2PControlConfig",
			"reason": "insecure_remote_access",
		}).Error("I2PControl refuses to start with default password on non-localhost")
		return newValidationError("I2PControl cannot use default password '" + DefaultI2PControlPassword + "' on non-localhost address " + i2pcontrol.Address + "; change the password")
	}

	// Warn: non-localhost + HTTP (even with custom password, tokens travel in cleartext)
	if !isLocalhost && !i2pcontrol.UseHTTPS {
		log.WithFields(logger.Fields{
			"at":      "validateI2PControlConfig",
			"reason":  "http_on_non_localhost",
			"address": i2pcontrol.Address,
		}).Warn("I2PControl is bound to a non-localhost address over HTTP — auth tokens will be sent in cleartext; enable HTTPS for production use")
	}

	// Warn: default password on localhost (acceptable for local use, but
	// should be changed for production).
	if i2pcontrol.Password == DefaultI2PControlPassword {
		log.WithFields(logger.Fields{
			"at":     "validateI2PControlConfig",
			"reason": "default_password",
		}).Warn("I2PControl is enabled with default password — change password for production use")
	}

	return nil
}

// validateI2PControlHTTPS checks that cert and key files are consistent when
// HTTPS is enabled.
//
// Neither path set is valid: the router then generates and persists a
// self-signed pair under the working directory, so HTTPS works without manual
// certificate preparation. Setting only one of the two is rejected — it signals
// operator-managed material, and silently generating the other half would
// produce a pair nobody intended.
func validateI2PControlHTTPS(i2pcontrol I2PControlDefaults) error {
	if !i2pcontrol.UseHTTPS {
		return nil
	}
	if i2pcontrol.CertFile == "" && i2pcontrol.KeyFile == "" {
		return nil
	}
	if i2pcontrol.CertFile == "" {
		log.WithFields(logger.Fields{
			"at":     "validateI2PControlConfig",
			"reason": "missing_cert_file",
		}).Error("invalid I2PControl configuration")
		return newValidationError("I2PControl.CertFile must be set when UseHTTPS is enabled")
	}
	if i2pcontrol.KeyFile == "" {
		log.WithFields(logger.Fields{
			"at":     "validateI2PControlConfig",
			"reason": "missing_key_file",
		}).Error("invalid I2PControl configuration")
		return newValidationError("I2PControl.KeyFile must be set when UseHTTPS is enabled")
	}
	return nil
}

// validateI2PControlTokenExpiration checks that the token expiration is at least 1 minute.
func validateI2PControlTokenExpiration(i2pcontrol I2PControlDefaults) error {
	if i2pcontrol.TokenExpiration >= 1*time.Minute {
		return nil
	}
	log.WithFields(logger.Fields{
		"at":               "validateI2PControlConfig",
		"reason":           "token_expiration_too_low",
		"token_expiration": i2pcontrol.TokenExpiration,
		"minimum_required": "1m",
	}).Error("invalid I2PControl configuration")
	return newValidationError("I2PControl.TokenExpiration must be at least 1 minute")
}

// validateTunnel validates tunnel configuration settings.
// Validates pool settings, tunnel parameters, and optional rate limiting configuration.
func validateTunnel(tunnel TunnelDefaults) error {
	log.WithFields(logger.Fields{
		"at":     "validateTunnelConfig",
		"reason": "validating_tunnel_settings",
		"phase":  "startup",
	}).Debug("validating tunnel configuration")

	if err := validateTunnelPoolSettings(tunnel); err != nil {
		return err
	}

	if err := validateTunnelBuildSettings(tunnel); err != nil {
		return err
	}

	if err := validateParticipatingLimits(tunnel); err != nil {
		return err
	}

	if err := validateRateLimitSettings(tunnel); err != nil {
		return err
	}

	log.WithFields(logger.Fields{
		"at":     "validateTunnelConfig",
		"reason": "validation_passed",
		"phase":  "startup",
	}).Debug("tunnel configuration validated successfully")
	return nil
}

// validateTunnelPoolSettings checks pool size constraints are valid.
func validateTunnelPoolSettings(tunnel TunnelDefaults) error {
	if tunnel.MinPoolSize < 1 {
		log.WithFields(logger.Fields{
			"at":               "validateTunnelConfig",
			"reason":           "min_pool_size_too_low",
			"min_pool_size":    tunnel.MinPoolSize,
			"minimum_required": 1,
		}).Error("invalid tunnel configuration")
		return newValidationError("Tunnel.MinPoolSize must be at least 1")
	}
	if tunnel.MaxPoolSize < tunnel.MinPoolSize {
		log.WithFields(logger.Fields{
			"at":            "validateTunnelConfig",
			"reason":        "max_pool_size_less_than_min",
			"max_pool_size": tunnel.MaxPoolSize,
			"min_pool_size": tunnel.MinPoolSize,
		}).Error("invalid tunnel configuration")
		return newValidationError("Tunnel.MaxPoolSize must be >= MinPoolSize")
	}
	return nil
}

// validateTunnelBuildSettings checks tunnel length and retry constraints.
func validateTunnelBuildSettings(tunnel TunnelDefaults) error {
	if tunnel.TunnelLength < 1 || tunnel.TunnelLength > 8 {
		log.WithFields(logger.Fields{
			"at":            "validateTunnelConfig",
			"reason":        "tunnel_length_out_of_range",
			"tunnel_length": tunnel.TunnelLength,
			"valid_range":   "1-8",
		}).Error("invalid tunnel configuration")
		return newValidationError("Tunnel.TunnelLength must be between 1 and 8")
	}
	if tunnel.BuildRetries < 1 {
		log.WithFields(logger.Fields{
			"at":               "validateTunnelConfig",
			"reason":           "build_retries_too_low",
			"build_retries":    tunnel.BuildRetries,
			"minimum_required": 1,
		}).Error("invalid tunnel configuration")
		return newValidationError("Tunnel.BuildRetries must be at least 1")
	}
	return nil
}

// validateParticipatingLimits checks participating tunnel limit settings when enabled.
func validateParticipatingLimits(tunnel TunnelDefaults) error {
	if !tunnel.ParticipatingLimitsEnabled {
		return nil
	}
	if tunnel.MaxParticipatingTunnels < MinParticipatingTunnels {
		log.WithFields(logger.Fields{
			"at":                        "validateTunnelConfig",
			"reason":                    "max_participating_tunnels_too_low",
			"max_participating_tunnels": tunnel.MaxParticipatingTunnels,
			"minimum_required":          MinParticipatingTunnels,
		}).Error("invalid tunnel configuration")
		return newValidationError(fmt.Sprintf("Tunnel.MaxParticipatingTunnels must be at least %d", MinParticipatingTunnels))
	}
	return nil
}

// validateRateLimitSettings checks per-source rate limiting settings when enabled.
func validateRateLimitSettings(tunnel TunnelDefaults) error {
	if !tunnel.PerSourceRateLimitEnabled {
		return nil
	}
	if tunnel.MaxBuildRequestsPerMinute < 1 {
		log.WithFields(logger.Fields{
			"at":                            "validateTunnelConfig",
			"reason":                        "max_build_requests_per_minute_too_low",
			"max_build_requests_per_minute": tunnel.MaxBuildRequestsPerMinute,
			"minimum_required":              1,
		}).Error("invalid tunnel configuration")
		return newValidationError("Tunnel.MaxBuildRequestsPerMinute must be at least 1")
	}
	if tunnel.BuildRequestBurstSize < 1 {
		log.WithFields(logger.Fields{
			"at":                       "validateTunnelConfig",
			"reason":                   "build_request_burst_size_too_low",
			"build_request_burst_size": tunnel.BuildRequestBurstSize,
			"minimum_required":         1,
		}).Error("invalid tunnel configuration")
		return newValidationError("Tunnel.BuildRequestBurstSize must be at least 1")
	}
	if tunnel.SourceBanDuration < 1*time.Minute {
		log.WithFields(logger.Fields{
			"at":                  "validateTunnelConfig",
			"reason":              "source_ban_duration_too_low",
			"source_ban_duration": tunnel.SourceBanDuration,
			"minimum_required":    "1m",
		}).Error("invalid tunnel configuration")
		return newValidationError("Tunnel.SourceBanDuration must be at least 1 minute")
	}
	return nil
}

// validateTransport validates transport layer configuration settings.
func validateTransport(transport TransportDefaults) error {
	log.WithFields(logger.Fields{"at": "validateTransport"}).Debug("Validating transport configuration")
	if err := validateTransportSizes(transport); err != nil {
		return err
	}
	if err := validateTransportPorts(transport); err != nil {
		return err
	}
	if err := validateTransportTimeouts(transport); err != nil {
		return err
	}
	log.WithFields(logger.Fields{"at": "validateTransport"}).Debug("Transport configuration validated successfully")
	return nil
}

// validateTransportSizes checks message size and connection count limits.
func validateTransportSizes(transport TransportDefaults) error {
	if transport.MaxMessageSize < MinMaxMessageSizeBytes {
		log.WithField("max_message_size", transport.MaxMessageSize).Error("Invalid transport configuration")
		return newValidationError(fmt.Sprintf("Transport.MaxMessageSize must be at least %d bytes", MinMaxMessageSizeBytes))
	}
	if transport.NTCP2MaxConnections < 1 {
		log.WithField("ntcp2_max_connections", transport.NTCP2MaxConnections).Error("Invalid transport configuration")
		return newValidationError("Transport.NTCP2MaxConnections must be at least 1")
	}
	// The handshake bounds allow 0 (transport default) and a negative value
	// (bound explicitly disabled), so only their relationship can be wrong: a
	// per-source cap larger than the transport-wide cap can never be what
	// refuses a connection, which means the intended limit silently does nothing.
	if global, perSource := transport.NTCP2MaxInflightHandshakes, transport.NTCP2MaxHandshakesPerSource; global > 0 && perSource > global {
		log.WithFields(logger.Fields{
			"ntcp2_max_inflight_handshakes":   global,
			"ntcp2_max_handshakes_per_source": perSource,
		}).Error("Invalid transport configuration")
		return newValidationError("Transport.NTCP2MaxHandshakesPerSource (" + strconv.Itoa(perSource) +
			") must not exceed Transport.NTCP2MaxInflightHandshakes (" + strconv.Itoa(global) +
			"): the per-source limit would never bind")
	}
	// SSU2MaxConnections allows 0 (transport default), unlike NTCP2MaxConnections
	// whose default is an explicit number; only a negative pool size is nonsense.
	if transport.SSU2MaxConnections < 0 {
		log.WithField("ssu2_max_connections", transport.SSU2MaxConnections).Error("Invalid transport configuration")
		return newValidationError("Transport.SSU2MaxConnections must not be negative (0 uses the transport default)")
	}
	if global, perSource := transport.SSU2MaxInflightHandshakes, transport.SSU2MaxHandshakesPerSource; global > 0 && perSource > global {
		log.WithFields(logger.Fields{
			"ssu2_max_inflight_handshakes":   global,
			"ssu2_max_handshakes_per_source": perSource,
		}).Error("Invalid transport configuration")
		return newValidationError("Transport.SSU2MaxHandshakesPerSource (" + strconv.Itoa(perSource) +
			") must not exceed Transport.SSU2MaxInflightHandshakes (" + strconv.Itoa(global) +
			"): the per-source limit would never bind")
	}
	return nil
}

// validateTransportPorts checks that NTCP2 and SSU2 ports are within the
// valid range (0–MaxPort, where 0 means OS-assigned).
func validateTransportPorts(transport TransportDefaults) error {
	if transport.NTCP2Port < 0 || transport.NTCP2Port > MaxPort {
		log.WithField("ntcp2_port", transport.NTCP2Port).Error("Invalid transport configuration")
		return newValidationError(fmt.Sprintf("Transport.NTCP2Port must be between 0 and %d", MaxPort))
	}
	if transport.SSU2Port < 0 || transport.SSU2Port > MaxPort {
		log.WithField("ssu2_port", transport.SSU2Port).Error("Invalid transport configuration")
		return newValidationError(fmt.Sprintf("Transport.SSU2Port must be between 0 and %d", MaxPort))
	}
	return nil
}

// validateTransportTimeouts checks that connection and idle timeouts are at
// least 1 second.
func validateTransportTimeouts(transport TransportDefaults) error {
	if transport.ConnectionTimeout < 1*time.Second {
		log.WithField("connection_timeout", transport.ConnectionTimeout).Error("Invalid transport configuration")
		return newValidationError("Transport.ConnectionTimeout must be at least 1 second")
	}
	if transport.IdleTimeout < 1*time.Second {
		log.WithField("idle_timeout", transport.IdleTimeout).Error("Invalid transport configuration")
		return newValidationError("Transport.IdleTimeout must be at least 1 second")
	}
	return nil
}

// validatePerformance validates performance tuning configuration settings.
func validatePerformance(performance PerformanceDefaults) error {
	log.WithFields(logger.Fields{"at": "validatePerformance"}).Debug("Validating performance configuration")
	if performance.WorkerPoolSize < 1 {
		log.WithField("worker_pool_size", performance.WorkerPoolSize).Error("Invalid performance configuration")
		return newValidationError("Performance.WorkerPoolSize must be at least 1")
	}
	if performance.MessageQueueSize < 1 {
		log.WithField("message_queue_size", performance.MessageQueueSize).Error("Invalid performance configuration")
		return newValidationError("Performance.MessageQueueSize must be at least 1")
	}
	log.WithFields(logger.Fields{"at": "validatePerformance"}).Debug("Performance configuration validated successfully")
	return nil
}

// validateCongestion validates congestion advertisement configuration settings.
// Ensures thresholds are in valid ranges and maintain proper ordering.
func validateCongestion(congestion CongestionDefaults) error {
	log.WithFields(logger.Fields{
		"at":     "validateCongestionConfig",
		"reason": "validating_congestion_settings",
		"phase":  "startup",
	}).Debug("validating congestion configuration")

	if err := validateCongestionThresholds(congestion); err != nil {
		return err
	}

	if err := validateCongestionHysteresis(congestion); err != nil {
		return err
	}

	if err := validateCongestionCapacityMultipliers(congestion); err != nil {
		return err
	}

	if err := validateCongestionTiming(congestion); err != nil {
		return err
	}

	log.WithFields(logger.Fields{
		"at":     "validateCongestionConfig",
		"reason": "validation_passed",
		"phase":  "startup",
	}).Debug("congestion configuration validated successfully")
	return nil
}

// validateCongestionThresholds checks that D/E/G flag thresholds are valid and ordered.
func validateCongestionThresholds(congestion CongestionDefaults) error {
	// Thresholds must be in range [0.0, 1.0]
	if congestion.DFlagThreshold < 0 || congestion.DFlagThreshold > 1 {
		log.WithFields(logger.Fields{
			"at":               "validateCongestionConfig",
			"reason":           "d_flag_threshold_out_of_range",
			"d_flag_threshold": congestion.DFlagThreshold,
		}).Error("invalid congestion configuration")
		return newValidationError("Congestion.DFlagThreshold must be between 0.0 and 1.0")
	}
	if congestion.EFlagThreshold < 0 || congestion.EFlagThreshold > 1 {
		log.WithFields(logger.Fields{
			"at":               "validateCongestionConfig",
			"reason":           "e_flag_threshold_out_of_range",
			"e_flag_threshold": congestion.EFlagThreshold,
		}).Error("invalid congestion configuration")
		return newValidationError("Congestion.EFlagThreshold must be between 0.0 and 1.0")
	}
	if congestion.GFlagThreshold < 0 || congestion.GFlagThreshold > 1 {
		log.WithFields(logger.Fields{
			"at":               "validateCongestionConfig",
			"reason":           "g_flag_threshold_out_of_range",
			"g_flag_threshold": congestion.GFlagThreshold,
		}).Error("invalid congestion configuration")
		return newValidationError("Congestion.GFlagThreshold must be between 0.0 and 1.0")
	}

	// Thresholds must be in ascending order: D < E < G
	if congestion.DFlagThreshold >= congestion.EFlagThreshold {
		log.WithFields(logger.Fields{
			"at":               "validateCongestionConfig",
			"reason":           "threshold_ordering_invalid",
			"d_flag_threshold": congestion.DFlagThreshold,
			"e_flag_threshold": congestion.EFlagThreshold,
		}).Error("invalid congestion configuration")
		return newValidationError("Congestion.DFlagThreshold must be less than EFlagThreshold")
	}
	if congestion.EFlagThreshold >= congestion.GFlagThreshold {
		log.WithFields(logger.Fields{
			"at":               "validateCongestionConfig",
			"reason":           "threshold_ordering_invalid",
			"e_flag_threshold": congestion.EFlagThreshold,
			"g_flag_threshold": congestion.GFlagThreshold,
		}).Error("invalid congestion configuration")
		return newValidationError("Congestion.EFlagThreshold must be less than GFlagThreshold")
	}
	return nil
}

// validateCongestionHysteresis checks that clear thresholds provide proper hysteresis.
func validateCongestionHysteresis(congestion CongestionDefaults) error {
	if err := validateClearThresholdsInRange(congestion); err != nil {
		return err
	}
	return validateClearThresholdsBelowAdvertise(congestion)
}

// validateClearThresholdsInRange checks that all clear thresholds are in [0.0, 1.0].
func validateClearThresholdsInRange(congestion CongestionDefaults) error {
	if !isValidThresholdRange(congestion.ClearDFlagThreshold) {
		return newValidationError("Congestion.ClearDFlagThreshold must be between 0.0 and 1.0")
	}
	if !isValidThresholdRange(congestion.ClearEFlagThreshold) {
		return newValidationError("Congestion.ClearEFlagThreshold must be between 0.0 and 1.0")
	}
	if !isValidThresholdRange(congestion.ClearGFlagThreshold) {
		return newValidationError("Congestion.ClearGFlagThreshold must be between 0.0 and 1.0")
	}
	return nil
}

// validateClearThresholdsBelowAdvertise ensures clear thresholds are below advertisement thresholds.
func validateClearThresholdsBelowAdvertise(congestion CongestionDefaults) error {
	if congestion.ClearDFlagThreshold >= congestion.DFlagThreshold {
		return newValidationError("Congestion.ClearDFlagThreshold must be less than DFlagThreshold for hysteresis")
	}
	if congestion.ClearEFlagThreshold >= congestion.EFlagThreshold {
		return newValidationError("Congestion.ClearEFlagThreshold must be less than EFlagThreshold for hysteresis")
	}
	if congestion.ClearGFlagThreshold >= congestion.GFlagThreshold {
		return newValidationError("Congestion.ClearGFlagThreshold must be less than GFlagThreshold for hysteresis")
	}
	return nil
}

// isValidThresholdRange checks if a threshold value is in the valid range [0.0, 1.0].
func isValidThresholdRange(value float64) bool {
	return value >= 0 && value <= 1
}

// validateCongestionCapacityMultipliers checks that capacity multipliers are valid.
func validateCongestionCapacityMultipliers(congestion CongestionDefaults) error {
	// Capacity multipliers must be in range (0.0, 1.0]
	if congestion.DFlagCapacityMultiplier <= 0 || congestion.DFlagCapacityMultiplier > 1 {
		return newValidationError("Congestion.DFlagCapacityMultiplier must be in range (0.0, 1.0]")
	}
	if congestion.EFlagCapacityMultiplier <= 0 || congestion.EFlagCapacityMultiplier > 1 {
		return newValidationError("Congestion.EFlagCapacityMultiplier must be in range (0.0, 1.0]")
	}
	if congestion.StaleEFlagCapacityMultiplier <= 0 || congestion.StaleEFlagCapacityMultiplier > 1 {
		return newValidationError("Congestion.StaleEFlagCapacityMultiplier must be in range (0.0, 1.0]")
	}

	// E flag multiplier should be less than or equal to D flag (E is more congested)
	if congestion.EFlagCapacityMultiplier > congestion.DFlagCapacityMultiplier {
		return newValidationError("Congestion.EFlagCapacityMultiplier should not exceed DFlagCapacityMultiplier")
	}
	return nil
}

// validateCongestionTiming checks that timing values are reasonable.
func validateCongestionTiming(congestion CongestionDefaults) error {
	// Averaging window must be at least 1 minute
	if congestion.AveragingWindow < 1*time.Minute {
		return newValidationError("Congestion.AveragingWindow must be at least 1 minute")
	}

	// E flag age threshold must be at least 1 minute
	if congestion.EFlagAgeThreshold < 1*time.Minute {
		return newValidationError("Congestion.EFlagAgeThreshold must be at least 1 minute")
	}
	return nil
}

// validationError is returned when configuration validation fails
type validationError struct {
	message string
}

func newValidationError(message string) error {
	return &validationError{message: message}
}

// validateMinInt is a helper that validates an integer field is at least a minimum value.
// It logs a standardized error and returns a validation error if the constraint is violated.
func validateMinInt(fieldName, section string, value, minimum int) error {
	if value >= minimum {
		return nil
	}
	reason := fieldName + "_too_low"
	log.WithFields(logger.Fields{
		"at":               "validate" + section,
		"reason":           reason,
		fieldName:          value,
		"minimum_required": minimum,
	}).Error("invalid " + section + " configuration")
	return newValidationError(section + "." + fieldName + " must be at least " + strconv.Itoa(minimum))
}

// Error returns the validation error message prefixed with a standard validation failure label.
func (e *validationError) Error() string {
	return "configuration validation failed: " + e.message
}
