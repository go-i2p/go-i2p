package transport

import (
	"sync"
	"testing"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// openTransport is a transport that already has a session to every peer.
type openTransport struct{ mockTransportWithOrder }

func (*openTransport) HasSession(common.Hash) bool { return true }

// TestGetSession_UsesOpenSession verifies that a peer we have a session with is
// not dialed over another transport first.
func TestGetSession_UsesOpenSession(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	mock := func(name string) mockTransportWithOrder {
		return mockTransportWithOrder{name: name, compatible: true, callOrder: &calls, mu: &mu}
	}
	idle := mock("idle")
	muxer := Mux(&idle, &openTransport{mock("open")})

	_, err := muxer.GetSession(router_info.RouterInfo{})

	require.NoError(t, err)
	assert.Contains(t, calls, "open-GetSession")
	assert.NotContains(t, calls, "idle-GetSession")
}
