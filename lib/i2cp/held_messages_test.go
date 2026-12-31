package i2cp

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newSessionWithoutTunnels returns a session whose tunnels are still being built.
func newSessionWithoutTunnels(t *testing.T) (session *Session, inbound, outbound *tunnel.Pool) {
	t.Helper()
	session, err := NewSession(1, nil, nil)
	require.NoError(t, err)
	inbound, outbound = tunnel.NewTunnelPool(&mockPeerSelector{}), tunnel.NewTunnelPool(&mockPeerSelector{})
	session.SetInboundPool(inbound)
	session.SetOutboundPool(outbound)
	t.Cleanup(session.Stop)
	return session, inbound, outbound
}

// TestMessageWaitsForTunnels verifies that a message sent right after the session
// was created goes out once there are tunnels and a LeaseSet.
func TestMessageWaitsForTunnels(t *testing.T) {
	session, _, outbound := newSessionWithoutTunnels(t)
	server := newTestI2CPServer(t, "")
	server.SetMessageRouter(NewMessageRouter(nil, nil))

	status := make(chan uint8, 1)
	go server.dispatchToMessageRouter("test", session, 1, common.Hash{9}, [32]byte{}, []byte("hi"), 0, 1, 0, time.Now(),
		func(_ uint32, code uint8, _, _ uint32) { status <- code })
	waits := func(reason string) {
		t.Helper()
		select {
		case <-status:
			t.Fatal(reason)
		case <-time.After(3 * tunnelWaitInterval):
		}
	}

	waits("sent without a tunnel")
	addTestTunnelsToPool(t, outbound, 1, "gateway", 1)
	waits("sent without a LeaseSet for the answer")
	session.SetCurrentLeaseSet([]byte{1})
	select {
	case code := <-status:
		// There is no lease of the destination here.
		assert.Equal(t, uint8(MessageStatusFailure), code)
	case <-time.After(5 * time.Second):
		t.Fatal("the message still waits")
	}
}

func TestAwaitTunnels_GivesUp(t *testing.T) {
	returns := func(t *testing.T, session *Session, expirationMs uint64) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			session.awaitTunnels(time.Now(), expirationMs)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("still waiting")
		}
		assert.Zero(t, session.held.Load())
	}

	t.Run("message expired", func(t *testing.T) {
		session, _, _ := newSessionWithoutTunnels(t)
		returns(t, session, uint64(time.Now().Add(100*time.Millisecond).UnixMilli()))
	})
	t.Run("waited in the queue", func(t *testing.T) {
		session, _, _ := newSessionWithoutTunnels(t)
		start := time.Now()
		session.awaitTunnels(start.Add(-tunnelWait), 0)
		assert.Less(t, time.Since(start), time.Second)
	})
	t.Run("session stopped", func(t *testing.T) {
		session, _, _ := newSessionWithoutTunnels(t)
		time.AfterFunc(100*time.Millisecond, session.Stop)
		returns(t, session, 0)
	})
	t.Run("too many messages", func(t *testing.T) {
		session, _, _ := newSessionWithoutTunnels(t)
		session.held.Store(maxHeldMessages)
		start := time.Now()
		session.awaitTunnels(time.Now(), 0)
		assert.Less(t, time.Since(start), time.Second)
		assert.Equal(t, int32(maxHeldMessages), session.held.Load())
	})
	t.Run("client without a LeaseSet", func(t *testing.T) {
		session, _, outbound := newSessionWithoutTunnels(t)
		addTestTunnelsToPool(t, outbound, 1, "gateway", 1)
		session.createdAt = time.Now().Add(-tunnelWait)
		returns(t, session, 0)
	})
}
