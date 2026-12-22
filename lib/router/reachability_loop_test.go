package router

import (
	"testing"

	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/stretchr/testify/assert"
)

// TestConfiguredExternalAddr verifies that collectBestExternalAddr's authoritative
// operator override is normalized correctly and that an unset or invalid value
// yields "" so the auto-detection sources below it still run.
func TestConfiguredExternalAddr(t *testing.T) {
	tests := []struct {
		name     string
		override string
		want     string
	}{
		{name: "unset", override: "", want: ""},
		{name: "private ipv4 host only", override: "172.28.0.6", want: "172.28.0.6"},
		{name: "ipv4 with port", override: "172.28.0.6:8080", want: "172.28.0.6:8080"},
		{name: "public ipv4", override: "8.8.8.8", want: "8.8.8.8"},
		{name: "ipv6", override: "2001:4860:4860::8888", want: "2001:4860:4860::8888"},
		{name: "bracketed ipv6 with port", override: "[2001:db8::1]:8080", want: "2001:db8::1:8080"},
		{name: "hostname rejected", override: "example.com", want: ""},
		{name: "garbage rejected", override: "172.28.0.999", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &Router{cfg: &config.RouterConfig{ExternalAddress: tt.override}}
			assert.Equal(t, tt.want, r.configuredExternalAddr())
		})
	}
}

// TestConfiguredExternalAddrNilCfg guards against a nil config.
func TestConfiguredExternalAddrNilCfg(t *testing.T) {
	r := &Router{cfg: nil}
	assert.Equal(t, "", r.configuredExternalAddr())
}

// TestCollectBestExternalAddr_PrefersConfiguredOverride verifies that when the
// operator sets router.external_address, collectBestExternalAddr returns it even
// though the host is a private bridge IP that every auto-detection source would
// reject. This is the N5 fix: without it the loop treats the address as "lost"
// and republishes a caps-only RouterInfo (caps 'U') that peers reject.
func TestCollectBestExternalAddr_PrefersConfiguredOverride(t *testing.T) {
	// No transports / no RouterInfo provider, so sources 1-3 all return "".
	// Only the configured override can produce a non-empty result.
	r := &Router{cfg: &config.RouterConfig{ExternalAddress: "172.28.0.6"}}
	assert.Equal(t, "172.28.0.6", r.collectBestExternalAddr(),
		"configured external_address must be authoritative over the public-routability gate")

	// With no override and no transports, the result stays empty (prior behavior).
	r = &Router{cfg: &config.RouterConfig{}}
	assert.Equal(t, "", r.collectBestExternalAddr())
}
