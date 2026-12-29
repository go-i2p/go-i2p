package i2cp

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHostLookup_DoesNotBlockConnection checks that a client is served while one
// of its lookups is still waiting for the network.
func TestHostLookup_DoesNotBlockConnection(t *testing.T) {
	config := DefaultServerConfig()
	config.ListenAddr = "localhost:0"
	server, err := NewServer(config)
	require.NoError(t, err)

	found := make(chan struct{})
	server.SetHostnameResolver(hostnameResolverFunc(func(hostname string) ([]byte, error) {
		if hostname == "slow.i2p" {
			<-found
		}
		return []byte(hostname), nil
	}))
	require.NoError(t, server.Start())
	defer server.Stop()
	release := sync.OnceFunc(func() { close(found) })
	defer release()

	conn, err := dialI2CPClient(server.listener.Addr().String())
	require.NoError(t, err)
	defer conn.Close()

	lookup := func(id uint32, hostname string) {
		payload, err := (&HostLookupPayload{RequestID: id, LookupType: HostLookupTypeHostname, Query: hostname}).MarshalBinary()
		require.NoError(t, err)
		require.NoError(t, WriteMessage(conn, &Message{Type: MessageTypeHostLookup, Payload: payload}))
	}
	reply := func() *HostReplyPayload {
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
		msg, err := ReadMessage(context.Background(), conn, time.Second)
		require.NoError(t, err)
		require.Equal(t, MessageTypeHostReply, msg.Type)
		payload, err := ParseHostReplyPayload(msg.Payload)
		require.NoError(t, err)
		return payload
	}

	lookup(1, "slow.i2p")
	lookup(2, "fast.i2p")
	first := reply()
	release()
	second := reply()

	assert.Equal(t, uint32(2), first.RequestID)
	assert.Equal(t, uint32(1), second.RequestID)
}
