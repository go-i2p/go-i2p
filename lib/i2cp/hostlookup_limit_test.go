package i2cp

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-i2p/common/base32"
	common "github.com/go-i2p/common/data"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHostLookup_FromMemoryIsNotLimited checks that only lookups that can search
// the network count towards the limit of a client.
func TestHostLookup_FromMemoryIsNotLimited(t *testing.T) {
	session, leaseSet := createTestSessionWithLeaseSet(t)
	defer session.Stop()
	server, known := newHostLookupTestServer(t, session, leaseSet)
	unknown := common.Hash{1}

	byHash := func(hash common.Hash) HostLookupPayload {
		return HostLookupPayload{LookupType: HostLookupTypeHash, Hash: hash[:]}
	}
	byAddress := func(hash common.Hash) HostLookupPayload {
		return HostLookupPayload{
			LookupType: HostLookupTypeHostname,
			Query:      base32.EncodeToStringNoPadding(hash[:]) + ".b32.i2p",
		}
	}
	tests := []struct {
		name    string
		lookup  HostLookupPayload
		limited bool
	}{
		{"name", HostLookupPayload{LookupType: HostLookupTypeHostname, Query: "forum.i2p"}, false},
		{"known hash", byHash(known), false},
		{"known address", byAddress(known), false},
		{"unknown hash", byHash(unknown), true},
		{"unknown address", byAddress(unknown), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload, err := tt.lookup.MarshalBinary()
			require.NoError(t, err)
			msg := &Message{Type: MessageTypeHostLookup, Payload: payload}
			conn, peer := net.Pipe()
			defer conn.Close()
			defer peer.Close()

			refused := 0
			for range hostLookupBurst * 2 {
				if _, allowed := server.allowHostLookup(conn, msg); !allowed {
					refused++
				}
			}
			assert.Equal(t, tt.limited, refused > 0, "%d lookups refused", refused)
		})
	}
}

// TestHostLookup_LimitedAtOnce checks that a client can't have any number of
// lookups answered at the same time.
func TestHostLookup_LimitedAtOnce(t *testing.T) {
	config := DefaultServerConfig()
	config.ListenAddr = "localhost:0"
	server, err := NewServer(config)
	require.NoError(t, err)

	var running atomic.Int32
	found := make(chan struct{})
	server.SetHostnameResolver(hostnameResolverFunc(func(hostname string) ([]byte, error) {
		running.Add(1)
		<-found
		return []byte(hostname), nil
	}))
	require.NoError(t, server.Start())
	defer server.Stop()
	release := sync.OnceFunc(func() { close(found) })
	defer release()

	conn, err := dialI2CPClient(server.listener.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	go func() { _, _ = io.Copy(io.Discard, conn) }()

	const extra = 20
	payload, err := (&HostLookupPayload{LookupType: HostLookupTypeHostname, Query: "slow.i2p"}).MarshalBinary()
	require.NoError(t, err)
	for range maxLookupsAtOnce + extra {
		require.NoError(t, WriteMessage(conn, &Message{Type: MessageTypeHostLookup, Payload: payload}))
	}

	require.Eventually(t, func() bool { return running.Load() >= maxLookupsAtOnce }, 10*time.Second, 10*time.Millisecond)
	time.Sleep(1200 * time.Millisecond) // the message limit allows the rest by then
	assert.Equal(t, int32(maxLookupsAtOnce), running.Load())

	release()
	assert.Eventually(t, func() bool { return running.Load() == maxLookupsAtOnce+extra }, 5*time.Second, 10*time.Millisecond)
}
