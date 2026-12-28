package ssu2

import (
	"testing"

	"github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRegisterSession_PeerAlreadyConnected verifies that a dial which finds its
// peer already connected gives back its own slot and not that of the connection.
func TestRegisterSession_PeerAlreadyConnected(t *testing.T) {
	peer := data.Hash{1}
	for name, existing := range map[string]func(*SSU2Transport) interface{}{
		"accepted connection": func(*SSU2Transport) interface{} {
			return &transport.AcceptedConn{Value: newUnestablishedSSU2Conn(t, "127.0.0.1:9001")}
		},
		"session": func(tr *SSU2Transport) interface{} {
			return NewSSU2SessionDeferred(newUnestablishedSSU2Conn(t, "127.0.0.1:9001"), tr.ctx, tr.logger)
		},
	} {
		t.Run(name, func(t *testing.T) {
			tr := makeMinimalTransport()
			defer tr.Close()
			require.NoError(t, tr.checkSessionLimit())
			tr.sessionRegistry.LoadOrStore(peer, existing(tr))

			_, _ = tr.registerCharlieSession(newUnestablishedSSU2Conn(t, "127.0.0.1:9002"), peer)

			assert.EqualValues(t, 1, tr.GetSessionCount())
			tr.sessionRegistry.Remove(peer)
			assert.Zero(t, tr.GetSessionCount())
		})
	}
}
