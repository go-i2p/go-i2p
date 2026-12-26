package httpproxy

import (
	"context"
	"net"
	"testing"
	"time"

	go_i2cp "github.com/go-i2p/go-i2cp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientStopsWithoutRouter(t *testing.T) {
	router, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	router.Close()

	client := NewClient(ClientConfig{Address: router.Addr().String()})
	client.Start()
	waiting := make(chan error, 1)
	go func() {
		_, err := client.Dial(context.Background(), "site.i2p", 80)
		waiting <- err
	}()
	client.Stop()

	select {
	case err := <-waiting:
		assert.ErrorIs(t, err, ErrNotReady)
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for a session")
	}
}

func TestClientRemembersHosts(t *testing.T) {
	dest, err := go_i2cp.NewDestination(go_i2cp.NewCrypto())
	require.NoError(t, err)
	client := NewClient(ClientConfig{})
	client.remember("site.i2p", dest)

	for _, host := range []string{"site.i2p", dest.Base32()} {
		b32, err := client.Lookup(context.Background(), host)
		require.NoError(t, err)
		assert.Equal(t, dest.Base32(), b32)
	}
}

func TestLocalPortsStayInRange(t *testing.T) {
	client := NewClient(ClientConfig{})
	for range 1 << 16 {
		assert.GreaterOrEqual(t, client.nextLocalPort(), uint16(firstLocalPort))
	}
}
