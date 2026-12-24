package transport

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestIsPublicIPv6 verifies that private addresses, such as those a VPN
// assigns, do not count as IPv6 connectivity.
func TestIsPublicIPv6(t *testing.T) {
	tests := map[string]bool{
		"2606:4700::1":      true,
		"fd7a:115c:a1e0::1": false,
		"fc00::1":           false,
		"fe80::1":           false,
		"::1":               false,
		"192.0.2.1":         false,
		"::ffff:192.0.2.1":  false,
	}
	for addr, want := range tests {
		assert.Equal(t, want, isPublicIPv6(net.ParseIP(addr)), addr)
	}
	assert.False(t, isPublicIPv6(nil))
}
