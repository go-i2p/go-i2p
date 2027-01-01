package router

import (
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

// assertNoPendingReplies verifies that soon no reply is counted as waiting.
func assertNoPendingReplies(t *testing.T, r *Router) {
	t.Helper()
	assert.Eventually(t, func() bool {
		r.pendingReplies.mu.Lock()
		defer r.pendingReplies.mu.Unlock()
		return r.pendingReplies.total == 0 && len(r.pendingReplies.bySource) == 0
	}, 5*time.Second, 10*time.Millisecond)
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

// TestRepliesDoNotWaitForConnection verifies that floodfill replies and acks
// return before the peer is connected, that they are sent in order then, and that
// the connection keeps no slot of the pool.
func TestRepliesDoNotWaitForConnection(t *testing.T) {
	r, slow, peer := newSlowRouter(t, nil)
	floodfill := &floodfillTransportAdapter{router: r, db: r.netdb}
	garlic := NewGarlicMessageRouter(newNetDBAdapter(r.netdb), func(peer common.Hash, ri router_info.RouterInfo, msg i2np.Message) error {
		return r.sendReply(common.Hash{}, peer, ri, msg)
	}, nil, common.Hash{1})
	defer garlic.Stop()

	within(t, "replying waited for the connection", func() {
		assert.NoError(t, floodfill.SendI2NPMessage(t.Context(), peer, i2np.NewDeliveryStatusMessage(1, time.Now())))
		assert.NoError(t, garlic.ForwardToRouter(peer, i2np.NewDeliveryStatusMessage(2, time.Now())))
	})
	assert.Empty(t, slow.sent)

	close(slow.connect)
	for id := 1; id <= 2; id++ {
		select {
		case msg := <-slow.sent:
			assert.Equal(t, id, msg.(i2np.StatusReporter).GetStatusMessageID())
		case <-time.After(5 * time.Second):
			t.Fatalf("reply %d was not sent", id)
		}
	}
	assert.Zero(t, r.transports.Load().ActiveSessionCount())
}

// TestRepliesOfOnePeerAreLimited verifies that a peer that asks for too many
// replies has to wait, that others don't, and that no reply is lost.
func TestRepliesOfOnePeerAreLimited(t *testing.T) {
	r, slow, peer := newSlowRouter(t, nil)
	floodfill := netdb.NewFloodfillServer(r.netdb, nil, netdb.FloodfillConfig{Enabled: true})
	defer floodfill.Stop()
	msg := i2np.NewBaseI2NPMessage(i2np.I2NPMessageTypeDatabaseLookup)
	data, err := i2np.NewDatabaseLookup(common.Hash{3}, peer, i2np.DatabaseLookupFlagTypeRI, nil).MarshalBinary()
	require.NoError(t, err)
	msg.SetData(data)
	busy, other := common.Hash{1}, common.Hash{2}
	replies := &floodfillTransportAdapter{router: r, db: r.netdb, source: busy}

	within(t, "replying waited for the connection", func() {
		for range maxRepliesPerSource {
			assert.NoError(t, replies.SendI2NPMessage(t.Context(), peer, msg))
		}
	})
	waited := make(chan error, 1)
	go func() { waited <- r.routeDatabaseLookup(msg, floodfill, busy) }()
	select {
	case <-waited:
		t.Fatal("no limit for one peer")
	case <-time.After(100 * time.Millisecond):
	}
	within(t, "another peer or a tunnel message had to wait", func() {
		assert.NoError(t, r.routeDatabaseLookup(msg, floodfill, other))
		assert.NoError(t, r.sendWhenConnected(peer, msg, func(error) {}))
	})

	close(slow.connect)
	for range maxRepliesPerSource + 3 {
		select {
		case <-slow.sent:
		case <-time.After(5 * time.Second):
			t.Fatal("a message was lost")
		}
	}
	assert.NoError(t, <-waited)
	assertNoPendingReplies(t, r)
}

// TestLookupWhileStopping verifies that a lookup can arrive while the router lets
// go of its NetDB. It is of use with the race detector only.
func TestLookupWhileStopping(t *testing.T) {
	r, slow, peer := newSlowRouter(t, nil)
	close(slow.connect)
	floodfill := netdb.NewFloodfillServer(r.netdb, nil, netdb.FloodfillConfig{Enabled: true})
	defer floodfill.Stop()
	msg := i2np.NewBaseI2NPMessage(i2np.I2NPMessageTypeDatabaseLookup)
	data, err := i2np.NewDatabaseLookup(common.Hash{3}, peer, i2np.DatabaseLookupFlagTypeRI, nil).MarshalBinary()
	require.NoError(t, err)
	msg.SetData(data)

	stopped := make(chan struct{})
	go func() { defer close(stopped); r.clearRoutingComponents() }()
	for range 5 {
		_ = r.routeDatabaseLookup(msg, floodfill, common.Hash{1})
	}
	<-stopped
	assert.Error(t, r.routeDatabaseLookup(msg, floodfill, common.Hash{1}), "NetDB is gone")
}

// TestPendingReplies_Limits verifies the limit for all peers together, and that
// replies that are done make room again.
func TestPendingReplies_Limits(t *testing.T) {
	var p pendingReplies
	for i := range maxPendingReplies {
		assert.True(t, p.add(common.Hash{byte(i)}))
	}
	assert.False(t, p.add(common.Hash{100}))
	p.remove(common.Hash{100})
	p.remove(common.Hash{0})
	assert.True(t, p.add(common.Hash{100}))
}

// TestReplyNotSentAfterStop verifies that no connection is made for a reply once
// the router is stopping.
func TestReplyNotSentAfterStop(t *testing.T) {
	r, slow, peer := newSlowRouter(t, nil)
	close(slow.connect)
	r.running = false
	floodfill := &floodfillTransportAdapter{router: r, db: r.netdb}
	require.NoError(t, floodfill.SendI2NPMessage(t.Context(), peer, i2np.NewDeliveryStatusMessage(1, time.Now())))

	assertNoPendingReplies(t, r)
	assert.Empty(t, slow.sent)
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
