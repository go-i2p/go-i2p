package config

import (
	"os"
	"path/filepath"

	"github.com/go-i2p/go-i2p/lib/util/home"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
	"github.com/spf13/viper"
)

// CfgFile holds the path to the user-specified configuration file, overriding the default location.
var CfgFile string

// GoI2PBaseDir is the name of the base directory under the user's home directory where go-i2p stores its data.
const GoI2PBaseDir = ".go-i2p"

// InitConfig initializes the configuration subsystem: loads or creates the
// config file, sets defaults, and updates the router config.
// Returns an error if the config file cannot be read or created.
func InitConfig() error {
	if CfgFile != "" {
		// Use config file from the flag
		viper.SetConfigFile(CfgFile)
	} else {
		// Set up viper to use the default config path $HOME/.go-ip/
		viper.AddConfigPath(BuildI2PDirPath())
		viper.SetConfigName("config")
		viper.SetConfigType("yaml")
	}

	// Load defaults
	setDefaults()

	// handle config file creating it if needed
	if err := handleConfigFile(); err != nil {
		return oops.Wrapf(err, "fatal configuration error")
	}

	// Update global router config from viper settings
	cfg, err := NewRouterConfigFromViper()
	if err != nil {
		return oops.Wrapf(err, "invalid configuration: %v", err)
	}
	SetRouterConfig(cfg)

	// Validate the actual merged configuration (defaults + config file + flags),
	// not just the hardcoded defaults. This catches invalid user-provided values
	// at startup rather than allowing them to cause runtime failures.
	if err := Validate(CurrentConfig()); err != nil {
		return oops.Wrapf(err, "configuration validation failed")
	}

	// Security warning: Check for default password
	CheckDefaultPasswordWarning(viper.GetString("i2pcontrol.password"))

	return nil
}

// InitConfigOrExit initializes config and terminates the process on failure.
// This is a convenience wrapper for CLI entry points that cannot handle errors.
// Library code and tests should call InitConfig() instead.
func InitConfigOrExit() {
	if err := InitConfig(); err != nil {
		log.WithError(err).Error("fatal configuration error")
		os.Exit(1)
	}
}

// setDefaults initializes all viper configuration defaults from the defaults.go definitions.
// It delegates to category-specific helper functions for better maintainability.
func setDefaults() {
	defaults := Defaults()
	setRouterDefaults(defaults)
	setNetDBDefaults(defaults)
	setBootstrapDefaults(defaults)
	setI2CPDefaults(defaults)
	setI2PControlDefaults(defaults)
	setHTTPProxyDefaults(defaults)
	setTunnelDefaults(defaults)
	setTransportDefaults(defaults)
	setPerformanceDefaults(defaults)
	setCongestionDefaults(defaults)
}

// viperDefault pairs a configuration key with its default value.
type viperDefault struct {
	key string
	val interface{}
}

// applyViperDefaults sets multiple viper configuration defaults from a table
// of key-value pairs, consolidating repeated viper.SetDefault calls.
func applyViperDefaults(defaults []viperDefault) {
	for _, d := range defaults {
		viper.SetDefault(d.key, d.val)
	}
}

// setRouterDefaults configures router-level viper defaults.
func setRouterDefaults(defaults ConfigDefaults) {
	applyViperDefaults([]viperDefault{
		{"base_dir", defaults.Router.BaseDir},
		{"working_dir", defaults.Router.WorkingDir},
		{"router.info_refresh_interval", defaults.Router.RouterInfoRefreshInterval},
		{"router.router_info_file", defaults.Router.RouterInfoFile},
		{"router.message_expiration_time", defaults.Router.MessageExpirationTime},
		{"router.max_concurrent_sessions", defaults.Router.MaxConcurrentSessions},
		{"router.max_bandwidth", uint64(DefaultMaxBandwidthBytesPerSec)},
		{"router.max_bandwidth_in", uint64(0)},
		{"router.max_bandwidth_out", uint64(0)},
		{"router.bandwidth_tier", defaults.Router.BandwidthTier},
		{"router.share_percentage", 0},
		{"router.max_connections", DefaultRouterMaxConnections},
		{"router.accept_tunnels", true},
		{"router.testnet", false},
		{"router.hidden", false},
		{"router.always_zero_hop_inbound", false},
		{"router.always_one_hop_outbound", false},
		{"router.upnp_enabled", defaults.Router.UpnpEnabled},
		{"router.external_address", defaults.Router.ExternalAddress},
	})
}

// setNetDBDefaults configures network database viper defaults.
func setNetDBDefaults(defaults ConfigDefaults) {
	applyViperDefaults([]viperDefault{
		{"netdb.path", defaults.NetDB.Path},
		{"netdb.max_router_infos", defaults.NetDB.MaxRouterInfos},
		{"netdb.max_lease_sets", defaults.NetDB.MaxLeaseSets},
		{"netdb.expiration_check_interval", defaults.NetDB.ExpirationCheckInterval},
		{"netdb.lease_set_refresh_threshold", defaults.NetDB.LeaseSetRefreshThreshold},
		{"netdb.exploration_interval", defaults.NetDB.ExplorationInterval},
		{"netdb.floodfill_enabled", defaults.NetDB.FloodfillEnabled},
		{"netdb.strict_routerinfo_network_validation", defaults.NetDB.StrictRouterInfoNetworkValidation},
		{"netdb.net_id", defaults.NetDB.NetID},
		{"netdb.routerinfo_admission_pressure_threshold_pct", defaults.NetDB.RouterInfoAdmissionPressureThresholdPct},
	})
}

// setBootstrapDefaults configures bootstrap/reseed viper defaults.
func setBootstrapDefaults(defaults ConfigDefaults) {
	applyViperDefaults([]viperDefault{
		{"bootstrap.low_peer_threshold", defaults.Bootstrap.LowPeerThreshold},
		{"bootstrap.emergency_reseed_floor", defaults.Bootstrap.EmergencyReseedFloor},
		{"bootstrap.bootstrap_type", defaults.Bootstrap.BootstrapType},
		{"bootstrap.reseed_timeout", defaults.Bootstrap.ReseedTimeout},
		{"bootstrap.minimum_reseed_peers", defaults.Bootstrap.MinimumReseedPeers},
		{"bootstrap.reseed_retry_interval", defaults.Bootstrap.ReseedRetryInterval},
		{"bootstrap.min_reseed_servers", DefaultMinReseedServers},
		{"bootstrap.reseed_strategy", ReseedStrategyUnion},
		{"bootstrap.reseed_servers", defaults.Bootstrap.ReseedServers},
		{"bootstrap.peer_cache_enabled", defaults.Bootstrap.PeerCacheEnabled},
		{"bootstrap.peer_cache_path", defaults.Bootstrap.PeerCachePath},
		{"bootstrap.peer_cache_max_size", defaults.Bootstrap.PeerCacheMaxSize},
	})
}

// setI2CPDefaults configures I2CP protocol viper defaults.
func setI2CPDefaults(defaults ConfigDefaults) {
	applyViperDefaults([]viperDefault{
		{"i2cp.enabled", defaults.I2CP.Enabled},
		{"i2cp.address", defaults.I2CP.Address},
		{"i2cp.network", defaults.I2CP.Network},
		{"i2cp.max_sessions", defaults.I2CP.MaxSessions},
		{"i2cp.message_queue_size", defaults.I2CP.MessageQueueSize},
		{"i2cp.session_timeout", defaults.I2CP.SessionTimeout},
		{"i2cp.read_timeout", defaults.I2CP.ReadTimeout},
		{"i2cp.write_timeout", defaults.I2CP.WriteTimeout},
		{"i2cp.username", ""},
		{"i2cp.password", ""},
		{"i2cp.allow_insecure_cleartext_auth", defaults.I2CP.AllowInsecureCleartextAuth},
	})
}

// setI2PControlDefaults configures I2PControl RPC interface viper defaults.
func setI2PControlDefaults(defaults ConfigDefaults) {
	applyViperDefaults([]viperDefault{
		{"i2pcontrol.enabled", defaults.I2PControl.Enabled},
		{"i2pcontrol.address", defaults.I2PControl.Address},
		{"i2pcontrol.password", defaults.I2PControl.Password},
		{"i2pcontrol.use_https", defaults.I2PControl.UseHTTPS},
		{"i2pcontrol.cert_file", defaults.I2PControl.CertFile},
		{"i2pcontrol.key_file", defaults.I2PControl.KeyFile},
		{"i2pcontrol.token_expiration", defaults.I2PControl.TokenExpiration},
		{"i2pcontrol.allow_plaintext_non_loopback", defaults.I2PControl.AllowPlaintextNonLoopback},
		{"i2pcontrol.allow_default_password_non_loopback", defaults.I2PControl.AllowDefaultPasswordNonLoopback},
		{"i2pcontrol.cors_allowed_origins", defaults.I2PControl.CORSAllowedOrigins},
	})
}

// setHTTPProxyDefaults configures HTTP proxy viper defaults.
func setHTTPProxyDefaults(defaults ConfigDefaults) {
	applyViperDefaults([]viperDefault{
		{"httpproxy.enabled", defaults.HTTPProxy.Enabled},
		{"httpproxy.address", defaults.HTTPProxy.Address},
		{"httpproxy.outproxy", defaults.HTTPProxy.Outproxy},
	})
}

// setTunnelDefaults configures tunnel management viper defaults.
func setTunnelDefaults(defaults ConfigDefaults) {
	applyViperDefaults([]viperDefault{
		{"tunnel.min_pool_size", defaults.Tunnel.MinPoolSize},
		{"tunnel.max_pool_size", defaults.Tunnel.MaxPoolSize},
		{"tunnel.length", defaults.Tunnel.TunnelLength},
		{"tunnel.lifetime", defaults.Tunnel.TunnelLifetime},
		{"tunnel.test_interval", defaults.Tunnel.TunnelTestInterval},
		{"tunnel.test_timeout", defaults.Tunnel.TunnelTestTimeout},
		{"tunnel.build_timeout", defaults.Tunnel.BuildTimeout},
		{"tunnel.build_retries", defaults.Tunnel.BuildRetries},
		{"tunnel.replace_before_expiration", defaults.Tunnel.ReplaceBeforeExpiration},
		{"tunnel.maintenance_interval", defaults.Tunnel.MaintenanceInterval},
		{"tunnel.max_participating_tunnels", defaults.Tunnel.MaxParticipatingTunnels},
		{"tunnel.participating_limits_enabled", defaults.Tunnel.ParticipatingLimitsEnabled},
		{"tunnel.per_source_rate_limit_enabled", defaults.Tunnel.PerSourceRateLimitEnabled},
		{"tunnel.max_build_requests_per_minute", defaults.Tunnel.MaxBuildRequestsPerMinute},
		{"tunnel.build_request_burst_size", defaults.Tunnel.BuildRequestBurstSize},
		{"tunnel.source_ban_duration", defaults.Tunnel.SourceBanDuration},
	})
}

// setTransportDefaults configures transport layer viper defaults.
func setTransportDefaults(defaults ConfigDefaults) {
	applyViperDefaults([]viperDefault{
		{"transport.ntcp2_enabled", defaults.Transport.NTCP2Enabled},
		{"transport.ntcp2_port", defaults.Transport.NTCP2Port},
		{"transport.ntcp2_max_connections", defaults.Transport.NTCP2MaxConnections},
		{"transport.ntcp2_max_inflight_handshakes", defaults.Transport.NTCP2MaxInflightHandshakes},
		{"transport.ntcp2_max_handshakes_per_source", defaults.Transport.NTCP2MaxHandshakesPerSource},
		{"transport.ssu2_enabled", defaults.Transport.SSU2Enabled},
		{"transport.ssu2_port", defaults.Transport.SSU2Port},
		{"transport.ssu2_max_connections", defaults.Transport.SSU2MaxConnections},
		{"transport.ssu2_max_inflight_handshakes", defaults.Transport.SSU2MaxInflightHandshakes},
		{"transport.ssu2_max_handshakes_per_source", defaults.Transport.SSU2MaxHandshakesPerSource},
		{"transport.ssu2_require_retry", defaults.Transport.SSU2RequireRetry},
		{"transport.connection_timeout", defaults.Transport.ConnectionTimeout},
		{"transport.idle_timeout", defaults.Transport.IdleTimeout},
		{"transport.max_message_size", defaults.Transport.MaxMessageSize},
	})
}

// setPerformanceDefaults configures performance tuning viper defaults.
func setPerformanceDefaults(defaults ConfigDefaults) {
	applyViperDefaults([]viperDefault{
		{"performance.message_queue_size", defaults.Performance.MessageQueueSize},
		{"performance.worker_pool_size", defaults.Performance.WorkerPoolSize},
		{"performance.garlic_encryption_cache_size", defaults.Performance.GarlicEncryptionCacheSize},
		{"performance.fragment_cache_size", defaults.Performance.FragmentCacheSize},
		{"performance.cleanup_interval", defaults.Performance.CleanupInterval},
	})
}

// setCongestionDefaults configures congestion control viper defaults per Prop 162.
func setCongestionDefaults(defaults ConfigDefaults) {
	applyViperDefaults([]viperDefault{
		{"router.congestion.d_flag_threshold", defaults.Congestion.DFlagThreshold},
		{"router.congestion.e_flag_threshold", defaults.Congestion.EFlagThreshold},
		{"router.congestion.g_flag_threshold", defaults.Congestion.GFlagThreshold},
		{"router.congestion.clear_d_flag_threshold", defaults.Congestion.ClearDFlagThreshold},
		{"router.congestion.clear_e_flag_threshold", defaults.Congestion.ClearEFlagThreshold},
		{"router.congestion.clear_g_flag_threshold", defaults.Congestion.ClearGFlagThreshold},
		{"router.congestion.averaging_window", defaults.Congestion.AveragingWindow},
		{"router.congestion.e_flag_age_threshold", defaults.Congestion.EFlagAgeThreshold},
		{"router.congestion.d_flag_capacity_multiplier", defaults.Congestion.DFlagCapacityMultiplier},
		{"router.congestion.e_flag_capacity_multiplier", defaults.Congestion.EFlagCapacityMultiplier},
		{"router.congestion.stale_e_flag_capacity_multiplier", defaults.Congestion.StaleEFlagCapacityMultiplier},
	})
}

// NewRouterConfigFromViper creates a new RouterConfig from current viper settings.
// This is the preferred way to get config instead of using the global RouterConfigProperties.
// Returns an error if the configuration is invalid (e.g., custom reseed servers fail to parse).
func NewRouterConfigFromViper() (*RouterConfig, error) {
	bootstrap, err := buildBootstrapConfig("NewRouterConfigFromViper")
	if err != nil {
		return nil, err
	}

	return &RouterConfig{
		BaseDir:                   viper.GetString("base_dir"),
		WorkingDir:                viper.GetString("working_dir"),
		RouterInfoFile:            viper.GetString("router.router_info_file"),
		RouterInfoRefreshInterval: viper.GetDuration("router.info_refresh_interval"),
		MessageExpirationTime:     viper.GetDuration("router.message_expiration_time"),
		NetDB:                     buildNetDBConfig(),
		Bootstrap:                 bootstrap,
		I2CP:                      buildI2CPConfig(),
		I2PControl:                buildI2PControlConfig(),
		HTTPProxy:                 buildHTTPProxyConfig(),
		MaxBandwidth:              viper.GetUint64("router.max_bandwidth"),
		MaxBandwidthIn:            viper.GetUint64("router.max_bandwidth_in"),
		MaxBandwidthOut:           viper.GetUint64("router.max_bandwidth_out"),
		BandwidthTier:             viper.GetString("router.bandwidth_tier"),
		SharePercentage:           viper.GetInt("router.share_percentage"),
		MaxConnections:            viper.GetInt("router.max_connections"),
		MaxConcurrentSessions:     viper.GetInt("router.max_concurrent_sessions"),
		AcceptTunnels:             viper.GetBool("router.accept_tunnels"),
		Testnet:                   viper.GetBool("router.testnet"),
		Hidden:                    viper.GetBool("router.hidden"),
		AlwaysZeroHopInbound:      viper.GetBool("router.always_zero_hop_inbound"),
		AlwaysOneHopOutbound:      viper.GetBool("router.always_one_hop_outbound"),
		UpnpEnabled:               viper.GetBool("router.upnp_enabled"),
		ExternalAddress:           viper.GetString("router.external_address"),
		Tunnel:                    buildTunnelConfig(),
		Transport:                 buildTransportConfig(),
		Performance:               buildPerformanceConfig(),
		Congestion:                buildCongestionConfig(),
	}, nil
}

// CurrentConfig builds a ConfigDefaults from the current viper settings (which
// reflect defaults + config file + flags). This is used for validation to catch
// invalid user-provided values at startup, unlike Defaults() which only returns
// the hardcoded defaults.
func CurrentConfig() ConfigDefaults {
	return ConfigDefaults{
		Router:      currentRouterConfig(),
		NetDB:       currentNetDBConfig(),
		Bootstrap:   currentBootstrapConfig(),
		I2CP:        currentI2CPConfig(),
		I2PControl:  currentI2PControlConfig(),
		HTTPProxy:   *buildHTTPProxyConfig(),
		Tunnel:      *buildTunnelConfig(),
		Transport:   *buildTransportConfig(),
		Performance: *buildPerformanceConfig(),
		Congestion:  *buildCongestionConfig(),
	}
}

func currentRouterConfig() RouterDefaults {
	return RouterDefaults{
		BaseDir:                   viper.GetString("base_dir"),
		WorkingDir:                viper.GetString("working_dir"),
		RouterInfoRefreshInterval: viper.GetDuration("router.info_refresh_interval"),
		RouterInfoFile:            viper.GetString("router.router_info_file"),
		MessageExpirationTime:     viper.GetDuration("router.message_expiration_time"),
		MaxConcurrentSessions:     viper.GetInt("router.max_concurrent_sessions"),
		BandwidthTier:             viper.GetString("router.bandwidth_tier"),
		UpnpEnabled:               viper.GetBool("router.upnp_enabled"),
		ExternalAddress:           viper.GetString("router.external_address"),
	}
}

func currentNetDBConfig() NetDBDefaults {
	return NetDBDefaults{
		Path:                                    viper.GetString("netdb.path"),
		MaxRouterInfos:                          viper.GetInt("netdb.max_router_infos"),
		MaxLeaseSets:                            viper.GetInt("netdb.max_lease_sets"),
		ExpirationCheckInterval:                 viper.GetDuration("netdb.expiration_check_interval"),
		LeaseSetRefreshThreshold:                viper.GetDuration("netdb.lease_set_refresh_threshold"),
		ExplorationInterval:                     viper.GetDuration("netdb.exploration_interval"),
		FloodfillEnabled:                        viper.GetBool("netdb.floodfill_enabled"),
		StrictRouterInfoNetworkValidation:       viper.GetBool("netdb.strict_routerinfo_network_validation"),
		NetID:                                   viper.GetString("netdb.net_id"),
		RouterInfoAdmissionPressureThresholdPct: viper.GetInt("netdb.routerinfo_admission_pressure_threshold_pct"),
	}
}

func currentBootstrapConfig() BootstrapDefaults {
	return BootstrapDefaults{
		LowPeerThreshold:     viper.GetInt("bootstrap.low_peer_threshold"),
		EmergencyReseedFloor: viper.GetInt("bootstrap.emergency_reseed_floor"),
		BootstrapType:        viper.GetString("bootstrap.bootstrap_type"),
		ReseedTimeout:        viper.GetDuration("bootstrap.reseed_timeout"),
		MinimumReseedPeers:   viper.GetInt("bootstrap.minimum_reseed_peers"),
		ReseedRetryInterval:  viper.GetDuration("bootstrap.reseed_retry_interval"),
		ReseedStrategy:       viper.GetString("bootstrap.reseed_strategy"),
	}
}

func currentI2CPConfig() I2CPDefaults {
	return I2CPDefaults{
		Enabled:          viper.GetBool("i2cp.enabled"),
		Address:          viper.GetString("i2cp.address"),
		Network:          viper.GetString("i2cp.network"),
		MaxSessions:      viper.GetInt("i2cp.max_sessions"),
		MessageQueueSize: viper.GetInt("i2cp.message_queue_size"),
		SessionTimeout:   viper.GetDuration("i2cp.session_timeout"),
		ReadTimeout:      viper.GetDuration("i2cp.read_timeout"),
		WriteTimeout:     viper.GetDuration("i2cp.write_timeout"),
	}
}

func currentI2PControlConfig() I2PControlDefaults {
	return I2PControlDefaults{
		Enabled:                         viper.GetBool("i2pcontrol.enabled"),
		Address:                         viper.GetString("i2pcontrol.address"),
		Password:                        viper.GetString("i2pcontrol.password"),
		UseHTTPS:                        viper.GetBool("i2pcontrol.use_https"),
		CertFile:                        viper.GetString("i2pcontrol.cert_file"),
		KeyFile:                         viper.GetString("i2pcontrol.key_file"),
		TokenExpiration:                 viper.GetDuration("i2pcontrol.token_expiration"),
		AllowPlaintextNonLoopback:       viper.GetBool("i2pcontrol.allow_plaintext_non_loopback"),
		AllowDefaultPasswordNonLoopback: viper.GetBool("i2pcontrol.allow_default_password_non_loopback"),
		CORSAllowedOrigins:              viper.GetStringSlice("i2pcontrol.cors_allowed_origins"),
	}
}

// buildNetDBConfig creates a NetDBConfig from current viper settings.
func buildNetDBConfig() *NetDBConfig {
	return &NetDBConfig{
		Path:                                    viper.GetString("netdb.path"),
		MaxRouterInfos:                          viper.GetInt("netdb.max_router_infos"),
		MaxLeaseSets:                            viper.GetInt("netdb.max_lease_sets"),
		ExpirationCheckInterval:                 viper.GetDuration("netdb.expiration_check_interval"),
		LeaseSetRefreshThreshold:                viper.GetDuration("netdb.lease_set_refresh_threshold"),
		ExplorationInterval:                     viper.GetDuration("netdb.exploration_interval"),
		FloodfillEnabled:                        viper.GetBool("netdb.floodfill_enabled"),
		StrictRouterInfoNetworkValidation:       viper.GetBool("netdb.strict_routerinfo_network_validation"),
		NetID:                                   viper.GetString("netdb.net_id"),
		RouterInfoAdmissionPressureThresholdPct: viper.GetInt("netdb.routerinfo_admission_pressure_threshold_pct"),
	}
}

// buildBootstrapConfig creates a BootstrapConfig from current viper settings.
// The caller parameter identifies the calling function for log context.
// Returns an error if custom reseed servers are configured but fail to parse,
// preventing silent fallback to public servers (anonymity leak).
func buildBootstrapConfig(caller string) (*BootstrapConfig, error) {
	reseedServers, err := parseReseedServers(caller)
	if err != nil {
		return nil, err
	}
	localNetDBPaths := parseLocalNetDBPaths(caller)

	return &BootstrapConfig{
		LowPeerThreshold:     viper.GetInt("bootstrap.low_peer_threshold"),
		EmergencyReseedFloor: viper.GetInt("bootstrap.emergency_reseed_floor"),
		ReseedTimeout:        viper.GetDuration("bootstrap.reseed_timeout"),
		MinimumReseedPeers:   viper.GetInt("bootstrap.minimum_reseed_peers"),
		ReseedRetryInterval:  viper.GetDuration("bootstrap.reseed_retry_interval"),
		BootstrapType:        viper.GetString("bootstrap.bootstrap_type"),
		ReseedFilePath:       viper.GetString("bootstrap.reseed_file_path"),
		ReseedServers:        reseedServers,
		LocalNetDBPaths:      localNetDBPaths,
		MinReseedServers:     viper.GetInt("bootstrap.min_reseed_servers"),
		ReseedStrategy:       viper.GetString("bootstrap.reseed_strategy"),
		PeerCacheEnabled:     viper.GetBool("bootstrap.peer_cache_enabled"),
		PeerCachePath:        viper.GetString("bootstrap.peer_cache_path"),
		PeerCacheMaxSize:     viper.GetInt("bootstrap.peer_cache_max_size"),
	}, nil
}

// buildI2CPConfig creates an I2CPConfig from current viper settings.
func buildI2CPConfig() *I2CPConfig {
	return &I2CPConfig{
		Enabled:                    viper.GetBool("i2cp.enabled"),
		Address:                    viper.GetString("i2cp.address"),
		Network:                    viper.GetString("i2cp.network"),
		MaxSessions:                viper.GetInt("i2cp.max_sessions"),
		Username:                   viper.GetString("i2cp.username"),
		Password:                   viper.GetString("i2cp.password"),
		AllowInsecureCleartextAuth: viper.GetBool("i2cp.allow_insecure_cleartext_auth"),
		MessageQueueSize:           viper.GetInt("i2cp.message_queue_size"),
		SessionTimeout:             viper.GetDuration("i2cp.session_timeout"),
		ReadTimeout:                viper.GetDuration("i2cp.read_timeout"),
		WriteTimeout:               viper.GetDuration("i2cp.write_timeout"),
	}
}

// buildI2PControlConfig creates an I2PControlConfig from current viper settings.
func buildI2PControlConfig() *I2PControlConfig {
	return &I2PControlConfig{
		Enabled:                         viper.GetBool("i2pcontrol.enabled"),
		Address:                         viper.GetString("i2pcontrol.address"),
		Password:                        viper.GetString("i2pcontrol.password"),
		UseHTTPS:                        viper.GetBool("i2pcontrol.use_https"),
		CertFile:                        viper.GetString("i2pcontrol.cert_file"),
		KeyFile:                         viper.GetString("i2pcontrol.key_file"),
		TokenExpiration:                 viper.GetDuration("i2pcontrol.token_expiration"),
		AllowPlaintextNonLoopback:       viper.GetBool("i2pcontrol.allow_plaintext_non_loopback"),
		AllowDefaultPasswordNonLoopback: viper.GetBool("i2pcontrol.allow_default_password_non_loopback"),
		CORSAllowedOrigins:              viper.GetStringSlice("i2pcontrol.cors_allowed_origins"),
	}
}

// buildHTTPProxyConfig creates an HTTPProxyConfig from current viper settings.
func buildHTTPProxyConfig() *HTTPProxyConfig {
	return &HTTPProxyConfig{
		Enabled:  viper.GetBool("httpproxy.enabled"),
		Address:  viper.GetString("httpproxy.address"),
		Outproxy: viper.GetString("httpproxy.outproxy"),
	}
}

// buildTunnelConfig creates a TunnelDefaults from current viper settings.
func buildTunnelConfig() *TunnelDefaults {
	return &TunnelDefaults{
		MinPoolSize:                viper.GetInt("tunnel.min_pool_size"),
		MaxPoolSize:                viper.GetInt("tunnel.max_pool_size"),
		TunnelLength:               viper.GetInt("tunnel.length"),
		TunnelLifetime:             viper.GetDuration("tunnel.lifetime"),
		TunnelTestInterval:         viper.GetDuration("tunnel.test_interval"),
		TunnelTestTimeout:          viper.GetDuration("tunnel.test_timeout"),
		BuildTimeout:               viper.GetDuration("tunnel.build_timeout"),
		BuildRetries:               viper.GetInt("tunnel.build_retries"),
		ReplaceBeforeExpiration:    viper.GetDuration("tunnel.replace_before_expiration"),
		MaintenanceInterval:        viper.GetDuration("tunnel.maintenance_interval"),
		MaxParticipatingTunnels:    viper.GetInt("tunnel.max_participating_tunnels"),
		ParticipatingLimitsEnabled: viper.GetBool("tunnel.participating_limits_enabled"),
		PerSourceRateLimitEnabled:  viper.GetBool("tunnel.per_source_rate_limit_enabled"),
		MaxBuildRequestsPerMinute:  viper.GetInt("tunnel.max_build_requests_per_minute"),
		BuildRequestBurstSize:      viper.GetInt("tunnel.build_request_burst_size"),
		SourceBanDuration:          viper.GetDuration("tunnel.source_ban_duration"),
	}
}

// buildTransportConfig creates a TransportDefaults from current viper settings.
func buildTransportConfig() *TransportDefaults {
	return &TransportDefaults{
		NTCP2Enabled:                viper.GetBool("transport.ntcp2_enabled"),
		NTCP2Port:                   viper.GetInt("transport.ntcp2_port"),
		NTCP2MaxConnections:         viper.GetInt("transport.ntcp2_max_connections"),
		NTCP2MaxInflightHandshakes:  viper.GetInt("transport.ntcp2_max_inflight_handshakes"),
		NTCP2MaxHandshakesPerSource: viper.GetInt("transport.ntcp2_max_handshakes_per_source"),
		SSU2Enabled:                 viper.GetBool("transport.ssu2_enabled"),
		SSU2Port:                    viper.GetInt("transport.ssu2_port"),
		SSU2MaxConnections:          viper.GetInt("transport.ssu2_max_connections"),
		SSU2MaxInflightHandshakes:   viper.GetInt("transport.ssu2_max_inflight_handshakes"),
		SSU2MaxHandshakesPerSource:  viper.GetInt("transport.ssu2_max_handshakes_per_source"),
		SSU2RequireRetry:            viper.GetBool("transport.ssu2_require_retry"),
		ConnectionTimeout:           viper.GetDuration("transport.connection_timeout"),
		IdleTimeout:                 viper.GetDuration("transport.idle_timeout"),
		MaxMessageSize:              viper.GetInt("transport.max_message_size"),
	}
}

// buildPerformanceConfig creates a PerformanceDefaults from current viper settings.
func buildPerformanceConfig() *PerformanceDefaults {
	return &PerformanceDefaults{
		MessageQueueSize:          viper.GetInt("performance.message_queue_size"),
		WorkerPoolSize:            viper.GetInt("performance.worker_pool_size"),
		GarlicEncryptionCacheSize: viper.GetInt("performance.garlic_encryption_cache_size"),
		FragmentCacheSize:         viper.GetInt("performance.fragment_cache_size"),
		CleanupInterval:           viper.GetDuration("performance.cleanup_interval"),
	}
}

// buildCongestionConfig creates a CongestionDefaults from current viper settings.
func buildCongestionConfig() *CongestionDefaults {
	return &CongestionDefaults{
		DFlagThreshold:               viper.GetFloat64("router.congestion.d_flag_threshold"),
		EFlagThreshold:               viper.GetFloat64("router.congestion.e_flag_threshold"),
		GFlagThreshold:               viper.GetFloat64("router.congestion.g_flag_threshold"),
		ClearDFlagThreshold:          viper.GetFloat64("router.congestion.clear_d_flag_threshold"),
		ClearEFlagThreshold:          viper.GetFloat64("router.congestion.clear_e_flag_threshold"),
		ClearGFlagThreshold:          viper.GetFloat64("router.congestion.clear_g_flag_threshold"),
		AveragingWindow:              viper.GetDuration("router.congestion.averaging_window"),
		EFlagAgeThreshold:            viper.GetDuration("router.congestion.e_flag_age_threshold"),
		DFlagCapacityMultiplier:      viper.GetFloat64("router.congestion.d_flag_capacity_multiplier"),
		EFlagCapacityMultiplier:      viper.GetFloat64("router.congestion.e_flag_capacity_multiplier"),
		StaleEFlagCapacityMultiplier: viper.GetFloat64("router.congestion.stale_e_flag_capacity_multiplier"),
	}
}

// parseReseedServers reads reseed server configuration from viper, returning an error
// if the key exists but fails to parse (indicating a config error), and falling back
// to known servers only when the key is not explicitly configured.
//
// This prevents silent anonymity leaks: a user who configured private reseed servers
// but makes a YAML typo will get an error instead of unknowingly contacting public servers.
func parseReseedServers(caller string) ([]*ReseedConfig, error) {
	var reseedServers []*ReseedConfig

	// Check if the reseed_servers key is explicitly configured
	reseedServersConfig := viper.Get("bootstrap.reseed_servers")

	if reseedServersConfig != nil {
		// Key is explicitly configured; if UnmarshalKey fails, it's a configuration error
		if err := viper.UnmarshalKey("bootstrap.reseed_servers", &reseedServers); err != nil {
			return nil, oops.Errorf("invalid bootstrap.reseed_servers configuration: %v", err)
		}
		return reseedServers, nil
	}

	// Key not configured; fall back to known servers
	log.WithFields(logger.Fields{
		"at":     caller,
		"reason": "using_known_reseed_servers",
		"phase":  "startup",
		"count":  len(KnownReseedServers),
	}).Info("no custom reseed servers configured, using known servers")

	return KnownReseedServers, nil
}

// parseLocalNetDBPaths reads local netdb paths from viper, returning an empty
// slice when none are configured.
func parseLocalNetDBPaths(caller string) []string {
	var localNetDBPaths []string
	if err := viper.UnmarshalKey("bootstrap.local_netdb_paths", &localNetDBPaths); err != nil {
		log.WithFields(logger.Fields{
			"at":     caller,
			"reason": "no_local_netdb_paths_configured",
			"phase":  "startup",
		}).Debug("using default netDb paths")
		localNetDBPaths = []string{}
	}
	return localNetDBPaths
}

func createDefaultConfig(defaultConfigDir string) error {
	defaultConfigFile := filepath.Join(defaultConfigDir, "config.yaml")
	// Ensure directory exists with secure permissions (config may contain passwords)
	if err := CreateSecureDirectory(defaultConfigDir); err != nil {
		return oops.Wrapf(err, "could not create config directory")
	}

	// Generate a random I2PControl password for the new config file
	// so it is not left at the insecure default "itoopie".
	randomPassword, err := GenerateRandomPassword()
	if err != nil {
		log.WithError(err).Warn("could not generate random I2PControl password, falling back to default")
	} else {
		viper.Set("i2pcontrol.password", randomPassword)
		log.WithFields(logger.Fields{
			"at":     "createDefaultConfig",
			"reason": "random_password_generated",
		}).Info("generated random I2PControl password for new config file")
	}

	// Write current config file
	if err := viper.SafeWriteConfig(); err != nil {
		return oops.Wrapf(err, "could not write default config file")
	}

	// Secure the config file (may contain sensitive data like I2PControl password)
	if err := SecureExistingPath(defaultConfigFile, false); err != nil {
		log.WithFields(logger.Fields{
			"at":     "createDefaultConfig",
			"reason": "config_file_permission_warning",
			"path":   defaultConfigFile,
			"error":  err.Error(),
		}).Warn("could not secure config file permissions")
	}

	log.WithFields(logger.Fields{
		"at":          "createDefaultConfig",
		"reason":      "default_config_created",
		"phase":       "startup",
		"config_file": defaultConfigFile,
		"config_dir":  defaultConfigDir,
	}).Info("created default configuration")
	return nil
}

func handleConfigFile() error {
	if err := viper.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			if CfgFile != "" {
				return oops.Wrapf(err, "config file %s is not found", CfgFile)
			} else {
				if err := createDefaultConfig(BuildI2PDirPath()); err != nil {
					return err
				}
			}
		} else {
			return oops.Wrapf(err, "error reading config file")
		}
	} else {
		log.WithFields(logger.Fields{
			"at":          "handleConfigFile",
			"reason":      "config_file_loaded",
			"phase":       "startup",
			"config_file": viper.ConfigFileUsed(),
		}).Info("using config file")
	}
	return nil
}

// BuildI2PDirPath returns the absolute path to the go-i2p data directory under the user's home directory.
func BuildI2PDirPath() string {
	return filepath.Join(home.UserHome(), GoI2PBaseDir)
}
