package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidateHTTPProxy(t *testing.T) {
	tests := []struct {
		name   string
		change func(*ConfigDefaults)
		valid  bool
	}{
		{"defaults", func(c *ConfigDefaults) {}, true},
		{"with outproxy", func(c *ConfigDefaults) { c.HTTPProxy.Outproxy = "outproxy.i2p" }, true},
		{"address without port", func(c *ConfigDefaults) { c.HTTPProxy.Address = "localhost" }, false},
		{"outproxy outside of I2P", func(c *ConfigDefaults) { c.HTTPProxy.Outproxy = "example.com" }, false},
		{"I2CP disabled", func(c *ConfigDefaults) { c.I2CP.Enabled = false }, false},
		{"I2CP on a unix socket", func(c *ConfigDefaults) { c.I2CP.Network = "unix" }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.HTTPProxy.Enabled = true
			tt.change(&cfg)
			assert.Equal(t, tt.valid, validateHTTPProxy(cfg) == nil)

			cfg.HTTPProxy.Enabled = false
			assert.NoError(t, validateHTTPProxy(cfg))
		})
	}
}

// TestHTTPProxySurvivesDeepCopy verifies that the router gets the configured
// values, since it uses a copy of the global configuration.
func TestHTTPProxySurvivesDeepCopy(t *testing.T) {
	src := &RouterConfig{HTTPProxy: &HTTPProxyConfig{Enabled: true, Address: "localhost:4445", Outproxy: "outproxy.i2p"}}
	dst := &RouterConfig{}
	copyNestedConfigs(dst, src)

	assert.Equal(t, src.HTTPProxy, dst.HTTPProxy)
	assert.NotSame(t, src.HTTPProxy, dst.HTTPProxy)
}
