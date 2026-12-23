package router

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/go-i2p/go-i2p/lib/keys"
	"github.com/go-i2p/go-i2p/lib/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// routerInfoRecorder is a transport that keeps the last RouterInfo it was given.
type routerInfoRecorder struct {
	transport.Transport
	last atomic.Pointer[router_info.RouterInfo]
}

func (t *routerInfoRecorder) UpdateLocalRouterInfo(ri router_info.RouterInfo) { t.last.Store(&ri) }

func (t *routerInfoRecorder) Close() error { return nil }

// TestReachabilityLoop_KeepsHandshakeRouterInfoFresh verifies that the transports
// never hold a RouterInfo older than the 90 minutes peers accept, even when the
// external address does not change.
func TestReachabilityLoop_KeepsHandshakeRouterInfoFresh(t *testing.T) {
	ks, err := keys.NewRouterInfoKeystore(t.TempDir(), "test-router")
	require.NoError(t, err)

	synctest.Test(t, func(t *testing.T) {
		recorder := &routerInfoRecorder{}
		ctx, cancel := context.WithCancel(t.Context())
		r := &Router{
			cfg:      &config.RouterConfig{ExternalAddress: "8.8.8.8"},
			keystore: ks,
			ctx:      ctx,
		}
		r.routerInfoProv = newRouterInfoProvider(r)
		muxer := transport.Mux(recorder)
		r.transports.Store(muxer)
		r.startReachabilityLoop()

		time.Sleep(reachabilityInitialDelay)
		for range 24 {
			time.Sleep(10 * time.Minute)
			synctest.Wait()
			ri := recorder.last.Load()
			require.NotNil(t, ri)
			assert.Less(t, time.Since(ri.Published().Time()), 90*time.Minute)
		}

		cancel()
		r.wg.Wait()
		require.NoError(t, muxer.Close())
	})
}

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
