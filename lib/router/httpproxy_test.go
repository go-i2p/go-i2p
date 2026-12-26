package router

import (
	"net"
	"testing"

	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPProxyStartsAndStops(t *testing.T) {
	r := &Router{cfg: &config.RouterConfig{
		I2CP:      &config.I2CPConfig{Address: "127.0.0.1:1"},
		HTTPProxy: &config.HTTPProxyConfig{Enabled: true, Address: "127.0.0.1:0"},
	}}
	require.NoError(t, r.startHTTPProxy())
	address := r.httpProxy.Addr().String()
	conn, err := net.Dial("tcp", address)
	require.NoError(t, err)
	conn.Close()

	r.stopHTTPProxy()
	_, err = net.Dial("tcp", address)
	assert.Error(t, err)
}

func TestHTTPProxyIsOffByDefault(t *testing.T) {
	r := &Router{cfg: config.DefaultRouterConfig()}
	require.NoError(t, r.startHTTPProxy())
	assert.Nil(t, r.httpProxy)
	r.stopHTTPProxy()
}
