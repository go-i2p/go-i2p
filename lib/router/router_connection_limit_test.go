package router

import (
	"testing"

	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/go-i2p/go-i2p/lib/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCreateRouter_ConnectionLimit verifies that the limit for all transports
// together leaves room for transport.ntcp2_max_connections and
// transport.ssu2_max_connections.
func TestCreateRouter_ConnectionLimit(t *testing.T) {
	tests := []struct {
		name        string
		ntcp2, ssu2 int
		want        int
	}{
		{"defaults", 512, 0, transport.DefaultMaxConnections},
		{"raised", 1500, 2000, 3500},
		{"only one raised", 1500, 0, 2012},
		{"lowered", 100, 100, transport.DefaultMaxConnections},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := createTestRouterConfig(t.TempDir())
			cfg.Transport = &config.TransportDefaults{
				NTCP2Enabled:        true,
				SSU2Enabled:         true,
				NTCP2MaxConnections: tt.ntcp2,
				SSU2MaxConnections:  tt.ssu2,
			}

			r, err := CreateRouter(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { r.Stop() })

			assert.Equal(t, tt.want, r.transports.Load().MaxConnections)
		})
	}
}
