package config

import (
	"fmt"
	"path/filepath"
	"sync"
	"time"
)

// DefaultI2CPPort is the standard I2CP port
const DefaultI2CPPort = 7654

// I2CPConfig holds configuration for the I2CP server
type I2CPConfig struct {
	// Enable I2CP server
	Enabled bool
	// Address to listen on (default: "localhost:7654")
	Address string
	// Network type: "tcp" or "unix"
	Network string
	// Maximum number of concurrent sessions
	MaxSessions int

	// Username for optional I2CP authentication.
	// When both Username and Password are set, clients must provide
	// matching credentials via GetDate options (i2cp.username/i2cp.password)
	// before session-mutating operations are allowed.
	// Leave empty to disable authentication (default).
	Username string

	// Password for optional I2CP authentication.
	// See Username for details.
	Password string

	// AllowInsecureCleartextAuth allows authenticated I2CP TCP binds on
	// non-loopback addresses, even though credentials are sent in cleartext
	// during handshake. Default: false (fail-closed). Enable only when an
	// external TLS/front-proxy control is in place.
	AllowInsecureCleartextAuth bool

	// MessageQueueSize is the buffer size for outbound messages per session.
	// Default: 64 messages.
	MessageQueueSize int

	// SessionTimeout is how long idle sessions stay alive.
	// Default: 0 (sessions persist until the client disconnects).
	SessionTimeout time.Duration

	// ReadTimeout is the maximum time to wait for client reads.
	// Default: 60 seconds.
	ReadTimeout time.Duration

	// WriteTimeout is the maximum time to wait for client writes.
	// Default: 30 seconds.
	WriteTimeout time.Duration
}

// RouterConfig holds the router configuration options.
type RouterConfig struct {
	// the path to the base config directory where per-system defaults are stored
	BaseDir string
	// the path to the working config directory where files are changed
	WorkingDir string
	// MaxConcurrentSessions is the maximum number of active transport sessions.
	// Contributes to the session-limit floor that derives the advertised
	// bandwidth tier (alongside MaxConnections). Default: 200.
	MaxConcurrentSessions int
	// RouterInfoRefreshInterval is how often the router re-publishes its own
	// RouterInfo to the network. Drives the publisher's RouterInfo cadence.
	// Default: 30 minutes.
	RouterInfoRefreshInterval time.Duration
	// RouterInfoFile is the path where the router writes its own RouterInfo
	// (base64) so external tooling can derive the router's ident hash. Written
	// on every RouterInfo publish. Empty disables the file.
	// Default: <working_dir>/router.info
	RouterInfoFile string
	// MessageExpirationTime is how long a freshly created outbound I2NP message
	// stays deliverable (router.message_expiration_time). It sets the TTL stamped
	// on new messages at creation. Zero falls back to the built-in default.
	// Default: 60s.
	MessageExpirationTime time.Duration
	// netdb configuration
	NetDB *NetDBConfig
	// configuration for bootstrapping into the network
	Bootstrap *BootstrapConfig
	// I2CP server configuration
	I2CP *I2CPConfig
	// I2PControl RPC server configuration
	I2PControl *I2PControlConfig
	// HTTP proxy configuration
	HTTPProxy *HTTPProxyConfig
	// MaxBandwidth is the maximum bandwidth limit in bytes per second.
	// Default: 1048576 (1 MB/s). Set to 0 for unlimited.
	MaxBandwidth uint64
	// MaxBandwidthIn is the inbound bandwidth limit in bytes per second.
	// Set to 0 to fall back to MaxBandwidth. Set to 0 with MaxBandwidth=0 for unlimited.
	MaxBandwidthIn uint64
	// MaxBandwidthOut is the outbound bandwidth limit in bytes per second.
	// Set to 0 to fall back to MaxBandwidth. Set to 0 with MaxBandwidth=0 for unlimited.
	MaxBandwidthOut uint64
	// BandwidthTier is the RouterInfo bandwidth capability letter (K/L/M/N/O/P/X).
	// Set to "X" for X-class advertising in RouterInfo caps.
	// Default: "" (auto-derived from configured bandwidth and session limits).
	BandwidthTier string
	// SharePercentage is the percentage (0–100) of bandwidth to share for transit tunnels.
	// Default: 0 (no explicit limit — router participates if AcceptTunnels is true).
	SharePercentage int
	// MaxConnections is the maximum number of concurrent transport connections.
	// Default: 200.
	MaxConnections int
	// AcceptTunnels controls whether the router participates in transit tunnels.
	// Default: true.
	AcceptTunnels bool
	// Testnet enables testnet-mode operation: the router expresses no bootstrap
	// peer floor. When true:
	//   - startup does not wait for (or retry) an initial reseed to reach a
	//     minimum RouterInfo count; I2PControl and I2CP start immediately,
	//   - the NetDB watchdog never triggers an emergency reseed, so peers are
	//     discovered in-network instead of from the public reseed servers.
	// A small test network cannot supply production-scale peer counts, and
	// pulling RouterInfos from the public network into a testnet is wrong, so
	// the floor that protects production bootstrapping must not apply here.
	// Testnet mode does not change the netId this router advertises or accepts:
	// the test network must still use RouterInfos carrying the production netId
	// (see netdb.expectedNetID).
	// Default: false.
	Testnet bool
	// Hidden enables hidden-mode operation per Java I2P semantics. When true:
	//   - the published RouterInfo caps include "H" and "U" (no "R"),
	//   - no transport addresses with host/port are published,
	//   - the router refuses to participate in transit tunnels.
	// Hidden mode is intended for client-only operation behind NAT / firewalls
	// where the router cannot be reached by other peers.
	// Default: false.
	Hidden bool
	// AlwaysZeroHopInbound forces every exploratory inbound tunnel to be built
	// as a 0-hop tunnel (we serve as both inbound gateway and inbound endpoint).
	// This bypasses the requirement that the second-to-last hop deliver build
	// replies back to us — useful when running behind a strict NAT without
	// publishing a reachable address. Hidden=true implies this behavior.
	// Default: false.
	AlwaysZeroHopInbound bool
	// AlwaysOneHopOutbound forces every exploratory outbound tunnel to be built
	// as a 1-hop tunnel. With a single hop the OBEP is the peer we directly
	// connected to, so it already has an open session to us and can deliver the
	// build reply without needing to dial a new inbound connection — critical for
	// firewalled routers that cannot accept inbound connections. Hidden=true
	// implies this behavior.
	// Default: false.
	AlwaysOneHopOutbound bool
	// UpnpEnabled controls whether the router attempts UPnP/NAT-PMP port
	// mapping on its public transport bind. When true (the default) the SSU2
	// transport asks the gateway to open a port; set false to keep a public
	// bind from requesting a port mapping, for explicit firewall control or a
	// stronger anonymity posture. This is the knob i2pcontrol reports as
	// i2p.router.net.upnp.
	// Default: true.
	UpnpEnabled bool
	// ExternalAddress is the host[:port] this router advertises in its
	// RouterInfo transport addresses, overriding auto-detection. Set it when
	// the router sits behind a NAT/firewall with no UPnP/NAT-PMP and no
	// publicly-routable interface, but the operator has port-forwarded the
	// transport ports and knows the reachable public address (e.g. a Docker
	// container with a published port on a public host). When set, NTCP2 and
	// SSU2 publish host=/port= for this address instead of a caps-only
	// address, so peers can dial back in. The port component is optional: if
	// omitted, each transport advertises its own bound port with the
	// overridden host. Leave empty (the default) to auto-detect.
	//
	// This is the operator override i2pd/Java expose as manual host=; without
	// it a router with no gateway and no public interface can never advertise
	// an inbound address. Hidden mode still wins: when Hidden is true no
	// transport addresses are published at all, override included.
	// Default: "" (auto-detect).
	ExternalAddress string
	// Tunnel configuration for tunnel pool management and building.
	Tunnel *TunnelDefaults
	// Transport configuration for NTCP2/SSU2 transports.
	Transport *TransportDefaults
	// Performance tuning configuration.
	Performance *PerformanceDefaults
	// Congestion advertisement configuration per Proposal 162.
	Congestion *CongestionDefaults
}

func defaultBase() string {
	return filepath.Join(BuildI2PDirPath(), "base")
}

func defaultConfig() string {
	return filepath.Join(BuildI2PDirPath(), "config")
}

// defaultRouterInfoFilePath is the default location of the router's own
// RouterInfo file, alongside the other runtime files in the working directory.
func defaultRouterInfoFilePath() string {
	return filepath.Join(defaultConfig(), "router.info")
}

// DefaultI2CPConfig provides default I2CP server configuration
var DefaultI2CPConfig = I2CPConfig{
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

// DefaultTransportConfig provides default transport layer configuration
var DefaultTransportConfig = buildTransportDefaults()

// defaults for router
var defaultRouterConfig = &RouterConfig{
	NetDB:                     &DefaultNetDBConfig,
	Bootstrap:                 &DefaultBootstrapConfig,
	I2CP:                      &DefaultI2CPConfig,
	I2PControl:                defaultI2PControlConfigPtr(),
	HTTPProxy:                 defaultHTTPProxyConfigPtr(),
	BaseDir:                   defaultBase(),
	WorkingDir:                defaultConfig(),
	RouterInfoFile:            defaultRouterInfoFilePath(),
	RouterInfoRefreshInterval: DefaultRouterInfoRefreshInterval,
	MaxConcurrentSessions:     DefaultMaxConcurrentSessions,
	MaxBandwidth:              DefaultMaxBandwidthBytesPerSec, // 1 MB/s
	BandwidthTier:             "",
	MaxConnections:            DefaultRouterMaxConnections,
	AcceptTunnels:             true,
	UpnpEnabled:               true,
	Tunnel:                    defaultTunnelConfigPtr(),
	Transport:                 defaultTransportConfigPtr(),
	Performance:               defaultPerformanceConfigPtr(),
	Congestion:                defaultCongestionConfigPtr(),
}

func defaultI2PControlConfigPtr() *I2PControlConfig {
	cfg := DefaultI2PControlConfig()
	return &cfg
}

// defaultHTTPProxyConfigPtr returns a pointer to a fresh default HTTPProxyConfig.
func defaultHTTPProxyConfigPtr() *HTTPProxyConfig {
	cfg := DefaultHTTPProxyConfig()
	return &cfg
}

func defaultTunnelConfigPtr() *TunnelDefaults {
	cfg := buildTunnelDefaults()
	return &cfg
}

func defaultTransportConfigPtr() *TransportDefaults {
	cfg := buildTransportDefaults()
	return &cfg
}

func defaultPerformanceConfigPtr() *PerformanceDefaults {
	cfg := buildPerformanceDefaults()
	return &cfg
}

func defaultCongestionConfigPtr() *CongestionDefaults {
	cfg := buildCongestionDefaults()
	return &cfg
}

// DefaultRouterConfig returns a deep copy of the default RouterConfig so callers cannot mutate the package-level default.
func DefaultRouterConfig() *RouterConfig {
	// Return a deep copy so callers cannot mutate the package-level default.
	cfg := copyBaseFields(defaultRouterConfig)
	copyNestedConfigs(cfg, defaultRouterConfig)
	return cfg
}

// routerConfigProperties is the internal global configuration object.
// All access must go through GetRouterConfig() (reads) or SetRouterConfig() (writes)
// which hold routerConfigMutex. Direct field access is a data race.
var routerConfigProperties = DefaultRouterConfig()

// routerConfigMutex protects routerConfigProperties from concurrent access
// during configuration updates (e.g., SIGHUP reload).
var routerConfigMutex sync.RWMutex

// GetRouterConfig returns a copy of the current router configuration.
// This is the thread-safe way to access routerConfigProperties.
// The returned copy is safe to use without holding locks.
func GetRouterConfig() *RouterConfig {
	routerConfigMutex.RLock()
	defer routerConfigMutex.RUnlock()

	currentConfig := routerConfigProperties
	if currentConfig == nil {
		log.Warn("global router configuration is nil; returning defaults")
		currentConfig = defaultRouterConfig
	}

	configCopy := copyBaseFields(currentConfig)
	copyNestedConfigs(configCopy, currentConfig)

	return configCopy
}

// copyBaseFields creates a shallow copy of the scalar fields in a RouterConfig.
func copyBaseFields(src *RouterConfig) *RouterConfig {
	if src == nil {
		return &RouterConfig{}
	}

	return &RouterConfig{
		BaseDir:                   src.BaseDir,
		WorkingDir:                src.WorkingDir,
		RouterInfoFile:            src.RouterInfoFile,
		RouterInfoRefreshInterval: src.RouterInfoRefreshInterval,
		MessageExpirationTime:     src.MessageExpirationTime,
		MaxConcurrentSessions:     src.MaxConcurrentSessions,
		MaxBandwidth:              src.MaxBandwidth,
		MaxBandwidthIn:            src.MaxBandwidthIn,
		MaxBandwidthOut:           src.MaxBandwidthOut,
		BandwidthTier:             src.BandwidthTier,
		SharePercentage:           src.SharePercentage,
		MaxConnections:            src.MaxConnections,
		AcceptTunnels:             src.AcceptTunnels,
		Testnet:                   src.Testnet,
		Hidden:                    src.Hidden,
		AlwaysZeroHopInbound:      src.AlwaysZeroHopInbound,
		AlwaysOneHopOutbound:      src.AlwaysOneHopOutbound,
		UpnpEnabled:               src.UpnpEnabled,
		ExternalAddress:           src.ExternalAddress,
	}
}

// copyPtr creates a shallow copy of a pointer value.
// Returns nil if src is nil, otherwise returns a pointer to a copy of the value.
func copyPtr[T interface{}](src *T) *T {
	if src == nil {
		return nil
	}
	v := *src
	return &v
}

// copyNestedConfigs deep-copies all nested configuration structs from src into dst.
func copyNestedConfigs(dst, src *RouterConfig) {
	if dst == nil || src == nil {
		return
	}

	dst.NetDB = copyPtr(src.NetDB)
	dst.Bootstrap = copyBootstrapConfig(src.Bootstrap)
	dst.I2CP = copyPtr(src.I2CP)
	dst.I2PControl = copyPtr(src.I2PControl)
	dst.HTTPProxy = copyPtr(src.HTTPProxy)
	dst.Tunnel = copyPtr(src.Tunnel)
	dst.Transport = copyPtr(src.Transport)
	dst.Performance = copyPtr(src.Performance)
	dst.Congestion = copyPtr(src.Congestion)
}

// copyBootstrapConfig creates a deep copy of a BootstrapConfig including its slices.
// Returns nil if src is nil.
func copyBootstrapConfig(src *BootstrapConfig) *BootstrapConfig {
	if src == nil {
		return nil
	}
	bootstrapCopy := *src

	bootstrapCopy.ReseedServers = copyReseedServers(src.ReseedServers)
	bootstrapCopy.LocalNetDBPaths = copyLocalNetDBPaths(src.LocalNetDBPaths)

	return &bootstrapCopy
}

// copyReseedServers creates a deep copy of reseed server configurations.
func copyReseedServers(src []*ReseedConfig) []*ReseedConfig {
	if src == nil {
		return nil
	}
	servers := make([]*ReseedConfig, len(src))
	for i, server := range src {
		if server != nil {
			serverCopy := *server
			servers[i] = &serverCopy
		}
	}
	return servers
}

// copyLocalNetDBPaths creates a copy of local NetDB paths.
func copyLocalNetDBPaths(src []string) []string {
	if src == nil {
		return nil
	}
	paths := make([]string, len(src))
	copy(paths, src)
	return paths
}

// SetRouterConfig atomically replaces the global router configuration with cfg.
// This is the preferred way to update the configuration after building it via
// NewRouterConfigFromViper(). Thread-safe.
func SetRouterConfig(cfg *RouterConfig) {
	routerConfigMutex.Lock()
	defer routerConfigMutex.Unlock()
	if cfg == nil {
		log.Warn("refusing to replace global router configuration with nil")
		return
	}
	log.Debug("replacing global router configuration")
	routerConfigProperties = cfg
}

// LockRouterConfigForWrite acquires an exclusive write lock on routerConfigProperties.
// This must be called before directly modifying routerConfigProperties.
// Always defer UnlockRouterConfigWrite() after acquiring the lock.
func LockRouterConfigForWrite() {
	routerConfigMutex.Lock()
}

// UnlockRouterConfigWrite releases the write lock on routerConfigProperties.
func UnlockRouterConfigWrite() {
	routerConfigMutex.Unlock()
}
