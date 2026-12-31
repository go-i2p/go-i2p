package router

import (
	"context"
	"net"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/netdb"
	"github.com/go-i2p/go-i2p/lib/transport"
	ntcp "github.com/go-i2p/go-i2p/lib/transport/ntcp2"
	"github.com/go-i2p/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// singleSessionTransport returns the same session for every peer.
type singleSessionTransport struct {
	transport.Transport
	session transport.TransportSession
}

func (s *singleSessionTransport) Name() string                           { return "test" }
func (s *singleSessionTransport) Compatible(router_info.RouterInfo) bool { return true }
func (s *singleSessionTransport) HasSession(common.Hash) bool            { return false }
func (s *singleSessionTransport) GetSession(router_info.RouterInfo) (transport.TransportSession, error) {
	return s.session, nil
}

// TestLookupReplyOnDialedSession verifies that a lookup gets the reply its peer
// sends on the session the lookup opened, and that using the session again does
// not start another reader.
func TestLookupReplyOnDialedSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	local, peer := net.Pipe()
	defer peer.Close()
	session := ntcp.NewNTCP2Session(local, ctx, logger.WithField("test", t.Name()))

	r := &Router{
		ctx:            ctx,
		running:        true,
		activeSessions: make(map[common.Hash]transport.TransportSession),
		messageRouter:  i2np.NewI2NPMessageDispatcher(i2np.I2NPMessageDispatcherConfig{MaxRetries: 3, DefaultTimeout: time.Second}),
	}
	muxer := transport.Mux(&singleSessionTransport{session: session})
	muxer.SetSessionHandler(r.readDialedSession)
	client := netdb.NewDatabaseLookupClient(&publisherTransportAdapter{muxer: muxer})
	r.messageRouter.GetProcessor().SetLookupReplyDeliverer(client)

	peerRI, _, err := router_info.ReadRouterInfo(ssu2IntegBuildSSU2RouterInfo(t, make([]byte, 32), "127.0.0.1", 12345))
	require.NoError(t, err)
	peerHash, err := peerRI.IdentHash()
	require.NoError(t, err)

	target := common.Hash{1, 2, 3}
	payload, err := i2np.NewDatabaseSearchReply(target, peerHash, []common.Hash{{4}}).MarshalPayload()
	require.NoError(t, err)
	go func() {
		buf := make([]byte, 64*1024)
		for {
			if _, err := peer.Read(buf); err != nil {
				return
			}
			reply := i2np.NewBaseI2NPMessage(i2np.I2NPMessageTypeDatabaseSearchReply)
			reply.SetData(payload)
			frame, err := ntcp.FrameI2NPMessageAsBlock(reply)
			if err != nil {
				return
			}
			if _, err := peer.Write(frame); err != nil {
				return
			}
		}
	}()

	for range 2 {
		lookupCtx, stop := context.WithTimeout(ctx, 3*time.Second)
		_, msgType, err := client.SendDatabaseLookup(lookupCtx, peerRI, i2np.NewDatabaseLookup(target, common.Hash{9}, i2np.DatabaseLookupFlagTypeRI, nil))
		stop()
		require.NoError(t, err)
		assert.Equal(t, i2np.I2NPMessageTypeDatabaseSearchReply, msgType)
	}
	assert.False(t, r.startSessionReader(peerHash, session), "session should already have a reader")

	require.NoError(t, session.Close())
	r.awaitSessionReaders(5 * time.Second)
	_, err = r.getSessionByHash(peerHash)
	assert.Error(t, err, "closed session should be gone")
}

// TestDialedSessionHoldsOneSlot verifies that a session several callers dialed
// at the same time takes one slot of the connection limit, until it closes.
func TestDialedSessionHoldsOneSlot(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	local, peer := net.Pipe()
	defer peer.Close()
	session := ntcp.NewNTCP2Session(local, ctx, logger.WithField("test", t.Name()))

	r := &Router{ctx: ctx, running: true, activeSessions: make(map[common.Hash]transport.TransportSession)}
	muxer := transport.Mux(&singleSessionTransport{session: session})
	r.transports.Store(muxer)

	peerRI, _, err := router_info.ReadRouterInfo(ssu2IntegBuildSSU2RouterInfo(t, make([]byte, 32), "127.0.0.1", 12345))
	require.NoError(t, err)
	peerHash, err := peerRI.IdentHash()
	require.NoError(t, err)

	for range 3 {
		dialed, err := r.establishOutboundSession(peerHash, &peerRI)
		require.NoError(t, err)
		r.registerNewSession(peerHash, dialed, muxer)
	}
	assert.Equal(t, 1, muxer.ActiveSessionCount())

	require.NoError(t, session.Close())
	r.awaitSessionReaders(5 * time.Second)
	assert.Equal(t, 0, muxer.ActiveSessionCount())
}
