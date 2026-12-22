// End-to-end check that the SSU2 transport holds the dual-address RouterInfo
// after router construction.
//
// The SSU2 transport is built with a RouterInfo snapshot taken before the SSU2
// address is added, so unless publishSSU2Address pushes the re-signed RI back
// into the transport it embeds a stale NTCP2-only RI in every outbound
// SessionConfirmed. i2pd reads the expected static key from the SSU2 address of
// the RouterInfo in that message, so a stale RI makes i2pd log "Wrong static key
// in SessionConfirmed" and drop the session. This test pins that, after
// CreateRouter with both transports enabled, the SSU2 transport's local RI used
// for SessionConfirmed carries both the NTCP2 and SSU2 addresses.

package router

import (
	"strings"
	"testing"

	"github.com/go-i2p/go-i2p/lib/config"
	ssu2 "github.com/go-i2p/go-i2p/lib/transport/ssu2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCreateRouter_SSU2TransportHoldsDualAddressRI verifies the SSU2 transport's
// local RouterInfo (the one embedded in SessionConfirmed) includes the SSU2
// address, not just the NTCP2 address it was constructed with.
func TestCreateRouter_SSU2TransportHoldsDualAddressRI(t *testing.T) {
	cfg := createTestRouterConfig(t.TempDir())
	cfg.Transport = &config.TransportDefaults{
		NTCP2Enabled: true,
		SSU2Enabled:  true,
	}

	r, err := CreateRouter(cfg)
	require.NoError(t, err, "CreateRouter should succeed with both transports enabled")
	t.Cleanup(func() { r.Stop() })

	muxer := r.transports.Load()
	require.NotNil(t, muxer)

	var ssu2Transport *ssu2.SSU2Transport
	for _, tr := range muxer.GetTransports() {
		if st, ok := tr.(*ssu2.SSU2Transport); ok {
			ssu2Transport = st
			break
		}
	}
	require.NotNil(t, ssu2Transport, "SSU2 transport must be present when transport.ssu2_enabled=true")

	ri := ssu2Transport.LocalRouterInfo()

	// The transport must hold the dual-address RI, not the 1-address snapshot
	// it was constructed with.
	assert.GreaterOrEqual(t, ri.RouterAddressCount(), 2,
		"SSU2 transport local RI must carry both NTCP2 and SSU2 addresses")

	var sawNTCP2, sawSSU2 bool
	for _, addr := range ri.RouterAddresses() {
		style, err := addr.TransportStyle().Data()
		require.NoError(t, err)
		switch strings.ToUpper(style) {
		case "NTCP2":
			sawNTCP2 = true
		case "SSU2":
			sawSSU2 = true
		}
	}
	assert.True(t, sawNTCP2, "SSU2 transport local RI must still carry the NTCP2 address")
	assert.True(t, sawSSU2, "SSU2 transport local RI must carry the SSU2 address (the fix)")
}
