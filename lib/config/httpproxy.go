package config

import (
	"net"
	"strings"
)

// HTTPProxyConfig holds configuration for the HTTP proxy for web browsers.
type HTTPProxyConfig struct {
	// Enabled determines if the HTTP proxy should start.
	// Default: false
	Enabled bool

	// Address is the listen address (host:port). Anyone who can reach it can
	// use the proxy, so it should be a loopback address.
	// Default: "localhost:4444" (standard port of I2P HTTP proxies)
	Address string

	// Outproxy is the .i2p host of the proxy for sites outside of I2P.
	// Default: "" (only .i2p sites can be opened)
	Outproxy string
}

// DefaultHTTPProxyConfig returns the default HTTP proxy configuration.
func DefaultHTTPProxyConfig() HTTPProxyConfig {
	return HTTPProxyConfig{Address: "localhost:4444"}
}

// validateHTTPProxy validates HTTP proxy configuration settings.
func validateHTTPProxy(cfg ConfigDefaults) error {
	if !cfg.HTTPProxy.Enabled {
		return nil
	}
	if _, _, err := net.SplitHostPort(cfg.HTTPProxy.Address); err != nil {
		return newValidationError("HTTPProxy.Address must be host:port")
	}
	if outproxy := cfg.HTTPProxy.Outproxy; outproxy != "" && !strings.HasSuffix(outproxy, ".i2p") {
		return newValidationError("HTTPProxy.Outproxy must be a .i2p host")
	}
	if !cfg.I2CP.Enabled || cfg.I2CP.Network != "tcp" {
		return newValidationError("HTTPProxy needs I2CP to be enabled, with network tcp")
	}
	return nil
}
