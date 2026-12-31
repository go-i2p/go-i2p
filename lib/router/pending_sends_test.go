package router

import (
	"context"
	"errors"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/common/session_key"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/netdb"
	"github.com/go-i2p/go-i2p/lib/transport"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slowTransport connects once connect is closed.
type slowTransport struct {
	transport.Transport
	connect chan struct{}
	err     error
	sent    chan i2np.Message
}

func (s *slowTransport) Name() string                           { return "slow" }
func (s *slowTransport) Compatible(router_info.RouterInfo) bool { return true }
func (s *slowTransport) HasSession(common.Hash) bool            { return false }
func (s *slowTransport) GetSession(router_info.RouterInfo) (transport.TransportSession, error) {
	<-s.connect
	if s.err != nil {
		return nil, s.err
	}
	return &recordingSession{sent: s.sent}, nil
}

type recordingSession struct {
	transport.TransportSession
	sent chan i2np.Message
}

func (s *recordingSession) QueueSendI2NP(msg i2np.Message) error { s.sent <- msg; return nil }

// newSlowRouter returns a router that knows one peer it has no session with.
func newSlowRouter(t *testing.T, err error) (*Router, *slowTransport, common.Hash) {
	t.Helper()
	ri, _, readErr := router_info.ReadRouterInfo(ssu2IntegBuildSSU2RouterInfo(t, make([]byte, 32), "127.0.0.1", 12345))
	require.NoError(t, readErr)
	peer, hashErr := ri.IdentHash()
	require.NoError(t, hashErr)

	slow := &slowTransport{connect: make(chan struct{}), err: err, sent: make(chan i2np.Message, 8)}
	r := &Router{
		running:        true,
		netdb:          netdb.NewStdNetDB(t.TempDir()),
		activeSessions: make(map[common.Hash]transport.TransportSession),
	}
	r.netdb.StoreRouterInfo(ri)
	r.transports.Store(transport.Mux(slow))
	return r, slow, peer
}

// within fails the test if f takes longer than a second.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal(what)
	}
}

// TestBuildRequestDoesNotWaitForConnection verifies that relaying build requests
// returns before the next hop is connected, and that they are sent in order then.
func TestBuildRequestDoesNotWaitForConnection(t *testing.T) {
	r, slow, peer := newSlowRouter(t, nil)
	f := &transportBuildReplyForwarder{sessionProvider: r}

	within(t, "relaying waited for the connection", func() {
		for id := 1; id <= 3; id++ {
			assert.NoError(t, f.ForwardBuildRequestToRouter(peer, id, []byte{1}))
		}
	})
	assert.Empty(t, slow.sent)

	close(slow.connect)
	for id := 1; id <= 3; id++ {
		select {
		case msg := <-slow.sent:
			assert.Equal(t, id, msg.MessageID())
		case <-time.After(5 * time.Second):
			t.Fatalf("message %d was not sent", id)
		}
	}
}

// TestTransitDoesNotWaitForConnection verifies that relaying tunnel data returns
// before the next hop is connected, and that the tunnel fails if it can't be.
func TestTransitDoesNotWaitForConnection(t *testing.T) {
	r, slow, peer := newSlowRouter(t, errors.New("unreachable"))
	pm := tunnel.NewManager()
	defer pm.Stop()
	require.NoError(t, pm.RegisterParticipant(1, common.Hash{1}, time.Now().Add(time.Minute), session_key.SessionKey{1}, session_key.SessionKey{2}, peer, 2, 0))
	participant := pm.GetParticipant(1)
	h := &InboundMessageHandler{sessionProvider: r}

	within(t, "relaying waited for the connection", func() {
		for range 2 {
			assert.NoError(t, h.relayToNextHop(1, participant, 2, make([]byte, tunnelMessageSize)))
		}
	})
	assert.False(t, participant.IsFailed())

	close(slow.connect)
	assert.Eventually(t, participant.IsFailed, 5*time.Second, 10*time.Millisecond)
}

// TestPendingSends_Limits verifies that only so many messages wait for a peer
// and for all peers together, and that taking them makes room again.
func TestPendingSends_Limits(t *testing.T) {
	var p pendingSends
	for i := range maxPendingSends {
		first, err := p.add(common.Hash{byte(i / maxPendingPerPeer)}, pendingSend{})
		require.NoError(t, err)
		assert.Equal(t, i%maxPendingPerPeer == 0, first)
	}
	_, err := p.add(common.Hash{0xff}, pendingSend{})
	assert.Error(t, err, "total limit")

	assert.Len(t, p.take(common.Hash{0}), maxPendingPerPeer)
	_, err = p.add(common.Hash{1}, pendingSend{})
	assert.Error(t, err, "limit per peer")
	first, err := p.add(common.Hash{0}, pendingSend{})
	assert.NoError(t, err)
	assert.True(t, first)
}

// stalledSession is a session whose peer takes no data.
type stalledSession struct{ *transport.SessionCore }

func (s stalledSession) Close() error { s.Cancel(); return nil }

// TestTransitDoesNotWaitForStalledPeer verifies that tunnel data for a peer that
// takes nothing does not hold up the messages for other peers.
func TestTransitDoesNotWaitForStalledPeer(t *testing.T) {
	stalled, healthy := common.Hash{1}, common.Hash{2}
	session := stalledSession{transport.NewSessionCore(context.Background(), log.WithField("test", t.Name()))}
	defer session.Close()
	other := &fakeTransportSession{alive: true}
	r := &Router{activeSessions: map[common.Hash]transport.TransportSession{stalled: session, healthy: other}}
	pm := tunnel.NewManager()
	defer pm.Stop()
	h := &InboundMessageHandler{sessionProvider: r}
	relay := func(id tunnel.TunnelID, peer common.Hash) {
		require.NoError(t, pm.RegisterParticipant(id, common.Hash{3}, time.Now().Add(time.Minute), session_key.SessionKey{1}, session_key.SessionKey{2}, peer, 2, 0))
		for range 300 {
			assert.NoError(t, h.relayToNextHop(id, pm.GetParticipant(id), 2, make([]byte, tunnelMessageSize)))
		}
	}

	within(t, "relaying waited for the stalled peer", func() {
		relay(1, stalled)
		relay(2, healthy)
	})
	assert.Len(t, other.queued, 300)
}
