// Tests for the RouterInfo provider. Validates that the router builds its
// RouterInfo and applies the publicly routable host policy correctly.
package router

import (
	"testing"
	"time"

	"github.com/go-i2p/common/router_address"
	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRouterInfoOptionsFromConfig_NetID verifies the RouterInfo options used to
// build the RouterInfo the transports advertise (NTCP2 msg3 / SSU2 handshake)
// carry the configured netdb.net_id. Without this, a testnet router would still
// advertise the production netId "2" and peers on the test network would reject
// its RouterInfo right after the handshake.
func TestRouterInfoOptionsFromConfig_NetID(t *testing.T) {
	cfg := &config.RouterConfig{
		NetDB: &config.NetDBConfig{NetID: "3"},
	}
	opts := routerInfoOptionsFromConfig(cfg)
	assert.Equal(t, "3", opts.NetID, "advertised RouterInfo must carry configured netId")

	// A nil NetDB must not panic and leaves the default (empty → keystore uses "2").
	opts = routerInfoOptionsFromConfig(&config.RouterConfig{})
	assert.Empty(t, opts.NetID, "unset NetID stays empty so the keystore default applies")
}

// TestRouterInfoProvider_BuildOptions_NetID verifies the periodic-publish
// provider path also propagates the configured netId, so both the initial
// transport RouterInfo and later republished ones stay on the same network.
func TestRouterInfoProvider_BuildOptions_NetID(t *testing.T) {
	provider := &routerInfoProvider{
		router: &Router{cfg: &config.RouterConfig{
			NetDB: &config.NetDBConfig{NetID: "3"},
		}},
	}
	opts := provider.buildRouterInfoOptions()
	assert.Equal(t, "3", opts.NetID, "provider must advertise configured netId")
}

// mockCongestionStateProvider implements CongestionStateProvider for testing
type mockCongestionStateProviderRI struct {
	flag      config.CongestionFlag
	level     int
	shouldAdv bool
	callCount int
}

func (m *mockCongestionStateProviderRI) GetCongestionFlag() config.CongestionFlag {
	m.callCount++
	return m.flag
}

func (m *mockCongestionStateProviderRI) GetCongestionLevel() int {
	return m.level
}

func (m *mockCongestionStateProviderRI) ShouldAdvertiseCongestion() bool {
	return m.shouldAdv
}

// newTestRouterInfoProvider creates a router + keystore + provider for testing.
// Reduces repeated setup across routerinfo_provider tests.
func newTestRouterInfoProvider(t *testing.T) *routerInfoProvider {
	t.Helper()
	tempDir := t.TempDir()
	cfg := &config.RouterConfig{
		WorkingDir: tempDir,
	}
	router, err := FromConfig(cfg)
	require.NoError(t, err)
	require.NotNil(t, router)
	err = initializeRouterKeystore(router, cfg)
	require.NoError(t, err)
	provider := newRouterInfoProvider(router)
	require.NotNil(t, provider)
	return provider
}

// TestRouterInfoProvider_GetRouterInfo tests retrieving RouterInfo from the provider
func TestRouterInfoProvider_GetRouterInfo(t *testing.T) {
	provider := newTestRouterInfoProvider(t)

	ri, err := provider.GetRouterInfo()

	require.NoError(t, err)
	require.NotNil(t, ri)
	assert.NotNil(t, ri, "RouterInfo should be constructed")
}

// TestRouterInfoProvider_InterfaceCompliance tests interface implementation
func TestRouterInfoProvider_InterfaceCompliance(t *testing.T) {
	provider := newTestRouterInfoProvider(t)
	assert.NotNil(t, provider)
}

// TestRouterInfoProvider_MultipleCallsReturnValid tests calling GetRouterInfo multiple times
func TestRouterInfoProvider_MultipleCallsReturnValid(t *testing.T) {
	provider := newTestRouterInfoProvider(t)

	for i := 0; i < 3; i++ {
		ri, err := provider.GetRouterInfo()
		require.NoError(t, err)
		require.NotNil(t, ri)
	}
}

// TestRouterInfoProvider_BuildRouterInfoOptions tests options building with congestion
func TestRouterInfoProvider_BuildRouterInfoOptions(t *testing.T) {
	tests := []struct {
		name         string
		monitor      CongestionStateProvider
		expectedFlag string
	}{
		{
			name:         "nil monitor - empty flag",
			monitor:      nil,
			expectedFlag: "",
		},
		{
			name: "no congestion",
			monitor: &mockCongestionStateProviderRI{
				flag: config.CongestionFlagNone,
			},
			expectedFlag: "",
		},
		{
			name: "D flag",
			monitor: &mockCongestionStateProviderRI{
				flag: config.CongestionFlagD,
			},
			expectedFlag: "D",
		},
		{
			name: "E flag",
			monitor: &mockCongestionStateProviderRI{
				flag: config.CongestionFlagE,
			},
			expectedFlag: "E",
		},
		{
			name: "G flag",
			monitor: &mockCongestionStateProviderRI{
				flag: config.CongestionFlagG,
			},
			expectedFlag: "G",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := &routerInfoProvider{
				router:            nil, // Not needed for this test
				congestionMonitor: tt.monitor,
			}

			opts := provider.buildRouterInfoOptions()

			if opts.CongestionFlag != tt.expectedFlag {
				t.Errorf("CongestionFlag = %q, want %q", opts.CongestionFlag, tt.expectedFlag)
			}
		})
	}
}

// TestRouterInfoProvider_GetCongestionFlag tests the GetCongestionFlag helper method
func TestRouterInfoProvider_GetCongestionFlag(t *testing.T) {
	tests := []struct {
		name         string
		monitor      CongestionStateProvider
		expectedFlag string
	}{
		{
			name:         "nil monitor",
			monitor:      nil,
			expectedFlag: "",
		},
		{
			name: "D flag",
			monitor: &mockCongestionStateProviderRI{
				flag: config.CongestionFlagD,
			},
			expectedFlag: "D",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := &routerInfoProvider{
				congestionMonitor: tt.monitor,
			}

			flag := provider.GetCongestionFlag()

			if flag != tt.expectedFlag {
				t.Errorf("GetCongestionFlag() = %q, want %q", flag, tt.expectedFlag)
			}
		})
	}
}

// TestRouterInfoProvider_SetCongestionMonitor tests setting the congestion monitor
func TestRouterInfoProvider_SetCongestionMonitor(t *testing.T) {
	provider := &routerInfoProvider{}

	if provider.congestionMonitor != nil {
		t.Error("Initial congestion monitor should be nil")
	}

	monitor := &mockCongestionStateProviderRI{
		flag: config.CongestionFlagE,
	}

	provider.SetCongestionMonitor(monitor)

	if provider.congestionMonitor == nil {
		t.Error("Congestion monitor should be set")
	}

	if provider.GetCongestionFlag() != "E" {
		t.Errorf("Expected flag 'E', got %q", provider.GetCongestionFlag())
	}
}

// TestRouterInfoProvider_CongestionFlagChangeTracking tests that flag changes are tracked
func TestRouterInfoProvider_CongestionFlagChangeTracking(t *testing.T) {
	monitor := &mockCongestionStateProviderRI{
		flag: config.CongestionFlagNone,
	}

	provider := &routerInfoProvider{
		congestionMonitor: monitor,
	}

	// First call - should set lastCongestionFlag
	opts := provider.buildRouterInfoOptions()
	if opts.CongestionFlag != "" {
		t.Errorf("First call: expected empty flag, got %q", opts.CongestionFlag)
	}
	if flag, _ := provider.lastCongestionFlag.Load().(string); flag != "" {
		t.Errorf("First call: lastCongestionFlag should be empty, got %q", flag)
	}

	// Change the flag
	monitor.flag = config.CongestionFlagD

	// Second call - should update lastCongestionFlag
	opts = provider.buildRouterInfoOptions()
	if opts.CongestionFlag != "D" {
		t.Errorf("Second call: expected 'D', got %q", opts.CongestionFlag)
	}
	if flag, _ := provider.lastCongestionFlag.Load().(string); flag != "D" {
		t.Errorf("Second call: lastCongestionFlag should be 'D', got %q", flag)
	}

	// Change to E
	monitor.flag = config.CongestionFlagE

	// Third call - should detect change from D to E
	opts = provider.buildRouterInfoOptions()
	if opts.CongestionFlag != "E" {
		t.Errorf("Third call: expected 'E', got %q", opts.CongestionFlag)
	}
	if flag, _ := provider.lastCongestionFlag.Load().(string); flag != "E" {
		t.Errorf("Third call: lastCongestionFlag should be 'E', got %q", flag)
	}
}

// TestRouterInfoProvider_WithCongestionIntegration tests full integration with congestion monitor
func TestRouterInfoProvider_WithCongestionIntegration(t *testing.T) {
	provider := newTestRouterInfoProvider(t)

	// Set a mock congestion monitor with D flag
	monitor := &mockCongestionStateProviderRI{
		flag: config.CongestionFlagD,
	}
	provider.SetCongestionMonitor(monitor)

	// Get RouterInfo - should include congestion flag
	ri, err := provider.GetRouterInfo()
	require.NoError(t, err)
	require.NotNil(t, ri)

	// Check that the caps include the D flag
	// RouterCapabilities may include I2P length prefix, so use Contains.
	caps := ri.RouterCapabilities()
	assert.Contains(t, caps, "D", "RouterInfo caps should contain D flag")
	assert.Contains(t, caps, "U", "RouterInfo caps should contain unreachable flag when no publishable address exists")
}

// TestRouterInfoProvider_CongestionFlagTransitions tests RouterInfo with changing congestion
func TestRouterInfoProvider_CongestionFlagTransitions(t *testing.T) {
	provider := newTestRouterInfoProvider(t)
	monitor := &mockCongestionStateProviderRI{
		flag: config.CongestionFlagNone,
	}
	provider.SetCongestionMonitor(monitor)

	// Test None -> D -> E -> G transitions
	flagTests := []struct {
		flag         config.CongestionFlag
		expectedFlag string
	}{
		{config.CongestionFlagNone, ""},
		{config.CongestionFlagD, "D"},
		{config.CongestionFlagE, "E"},
		{config.CongestionFlagG, "G"},
		{config.CongestionFlagNone, ""}, // Back to none
	}

	for _, tt := range flagTests {
		monitor.flag = tt.flag

		ri, err := provider.GetRouterInfo()
		require.NoError(t, err)

		// RouterCapabilities may include I2P length prefix, so use Contains
		caps := ri.RouterCapabilities()
		assert.Contains(t, caps, "U", "Caps should contain unreachable flag when no publishable address exists")
		if tt.expectedFlag != "" {
			assert.Contains(t, caps, tt.expectedFlag, "Caps should contain congestion flag %q", tt.expectedFlag)
		}
	}
}

// TestRouterInfoProvider_ExternalAddressForcesReachable verifies that when the
// operator configures router.external_address, the RouterInfo advertises 'R'
// (reachable) even though the published host is a private (e.g. Docker bridge)
// IP that the public-routability policy would otherwise reject as 'U'. This is
// the N5 fix: peers' tunnel peer-selector rejects caps 'U', so a router that
// knows its reachable address must advertise 'R'.
func TestRouterInfoProvider_ExternalAddressForcesReachable(t *testing.T) {
	tempDir := t.TempDir()
	cfg := &config.RouterConfig{
		WorkingDir:      tempDir,
		ExternalAddress: "172.28.0.6", // private bridge IP, operator-asserted reachable
	}
	router, err := FromConfig(cfg)
	require.NoError(t, err)
	require.NoError(t, initializeRouterKeystore(router, cfg))
	provider := newRouterInfoProvider(router)

	ri, err := provider.GetRouterInfo()
	require.NoError(t, err)
	require.NotNil(t, ri)

	caps := ri.RouterCapabilities()
	assert.Contains(t, caps, "R", "configured external_address must advertise reachable 'R'")
	assert.NotContains(t, caps, "U", "configured external_address must not advertise unreachable 'U'")
}

// TestRouterInfoProvider_ExternalAddressInvalidKeepsUnreachable verifies that an
// invalid (non-IP) external_address does NOT force 'R'; the router falls back to
// the normal public-routability decision and stays 'U' with no publishable host.
func TestRouterInfoProvider_ExternalAddressInvalidKeepsUnreachable(t *testing.T) {
	tempDir := t.TempDir()
	cfg := &config.RouterConfig{
		WorkingDir:      tempDir,
		ExternalAddress: "not-an-ip",
	}
	router, err := FromConfig(cfg)
	require.NoError(t, err)
	require.NoError(t, initializeRouterKeystore(router, cfg))
	provider := newRouterInfoProvider(router)

	ri, err := provider.GetRouterInfo()
	require.NoError(t, err)
	require.NotNil(t, ri)

	caps := ri.RouterCapabilities()
	assert.Contains(t, caps, "U", "invalid external_address must not force reachable; stays 'U'")
}

// TestExternalAddressConfigured verifies the provider's external-address
// validation matches the IP-literal rules used by the transports.
func TestExternalAddressConfigured(t *testing.T) {
	tests := []struct {
		name      string
		override  string
		want      bool
	}{
		{name: "empty", override: "", want: false},
		{name: "private ipv4", override: "172.28.0.6", want: true},
		{name: "public ipv4", override: "8.8.8.8", want: true},
		{name: "ipv4 with port", override: "172.28.0.6:8080", want: true},
		{name: "ipv6", override: "2001:4860:4860::8888", want: true},
		{name: "bracketed ipv6 with port", override: "[2001:db8::1]:8080", want: true},
		{name: "hostname", override: "example.com", want: false},
		{name: "garbage", override: "172.28.0.999", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &routerInfoProvider{router: &Router{cfg: &config.RouterConfig{ExternalAddress: tt.override}}}
			assert.Equal(t, tt.want, p.externalAddressConfigured())
		})
	}
}

// TestIsPubliclyRoutableHost verifies the policy that decides whether a host address
// is publicly routable, which controls what the router advertises in its RouterInfo.
func TestIsPubliclyRoutableHost(t *testing.T) {
	tests := []struct {
		name string
		host string
		want bool
	}{
		{name: "empty", host: "", want: false},
		{name: "hostname", host: "example.com", want: false},
		{name: "private ipv4", host: "192.168.1.10", want: false},
		{name: "loopback ipv4", host: "127.0.0.1", want: false},
		{name: "link local ipv4", host: "169.254.1.1", want: false},
		{name: "loopback ipv6", host: "::1", want: false},
		{name: "link local ipv6", host: "fe80::1", want: false},
		{name: "unique local ipv6", host: "fc00::1", want: false},
		{name: "cgnat ipv4", host: "100.64.1.1", want: false},
		{name: "test-net-1 ipv4", host: "192.0.2.10", want: false},
		{name: "test-net-2 ipv4", host: "198.51.100.10", want: false},
		{name: "test-net-3 ipv4", host: "203.0.113.10", want: false},
		{name: "public ipv4", host: "8.8.8.8", want: true},
		{name: "public ipv6", host: "2001:4860:4860::8888", want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isPubliclyRoutableHost(tt.host))
		})
	}
}

// TestHasReachableAddress_UsesPublicRoutableHostPolicy verifies that the reachable
// address check uses the publicly routable host policy.
func TestHasReachableAddress_UsesPublicRoutableHostPolicy(t *testing.T) {
	makeAddr := func(host string) *router_address.RouterAddress {
		opts := map[string]string{
			router_address.PORT_OPTION_KEY: "12345",
		}
		if host != "" {
			opts[router_address.HOST_OPTION_KEY] = host
		}
		addr, err := router_address.NewRouterAddress(10, time.Time{}, "NTCP2", opts)
		require.NoError(t, err)
		return addr
	}

	tests := []struct {
		name  string
		hosts []string
		want  bool
	}{
		{name: "nil address list", hosts: nil, want: false},
		{name: "no host option", hosts: []string{""}, want: false},
		{name: "private only", hosts: []string{"10.0.0.3", "192.168.1.2"}, want: false},
		{name: "loopback only", hosts: []string{"127.0.0.1", "::1"}, want: false},
		{name: "link local only", hosts: []string{"169.254.2.2", "fe80::2"}, want: false},
		{name: "special-use only", hosts: []string{"100.64.5.5", "192.0.2.7", "198.51.100.8", "203.0.113.9"}, want: false},
		{name: "public ipv4 present", hosts: []string{"10.0.0.3", "8.8.8.8"}, want: true},
		{name: "public ipv6 present", hosts: []string{"fc00::2", "2001:4860:4860::8888"}, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addresses := make([]*router_address.RouterAddress, 0, len(tt.hosts)+1)
			addresses = append(addresses, nil) // Ensure nil entries are ignored.
			for _, host := range tt.hosts {
				addresses = append(addresses, makeAddr(host))
			}
			assert.Equal(t, tt.want, hasReachableAddress(addresses))
		})
	}
}
