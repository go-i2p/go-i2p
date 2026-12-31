package router

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	i2pbase64 "github.com/go-i2p/common/base64"
	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/go-i2p/go-i2p/lib/transport"
	ntcp "github.com/go-i2p/go-i2p/lib/transport/ntcp2"
	"github.com/go-i2p/go-i2p/lib/transport/ssu2"
	ssu2noise "github.com/go-i2p/go-noise/ssu2"
	"github.com/go-i2p/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newLoopbackSSU2 returns a transport listening on loopback and a RouterInfo for it.
func newLoopbackSSU2(t *testing.T, r *Router) (*ssu2.SSU2Transport, router_info.RouterInfo) {
	t.Helper()
	cfg, err := ssu2.NewConfig("127.0.0.1:0")
	require.NoError(t, err)
	cfg.WorkingDir = t.TempDir()
	cfg.RequireRetry = false
	tr, err := ssu2.NewSSU2Transport(*testutil.CreateSignedTestRouterInfo(t, nil, nil), cfg, r.keystore)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	addr, ok := tr.Addr().(*ssu2noise.SSU2Addr)
	require.True(t, ok)
	_, port, err := net.SplitHostPort(addr.UnderlyingAddr().String())
	require.NoError(t, err)
	ri := testutil.CreateSignedTestRouterInfo(t, nil, &testutil.RouterAddressConfig{
		Cost:       3,
		Expiration: time.Now().Add(24 * time.Hour),
		Transport:  "SSU2",
		Options: map[string]string{
			"host": "127.0.0.1",
			"port": port,
			"v":    "2",
			"s":    i2pbase64.EncodeToString(ssu2IntegDerivePublicKey(r.keystore.GetEncryptionPrivateKey().Bytes())),
			"i":    i2pbase64.EncodeToString(tr.GetIntroKey()),
		},
	})
	require.NoError(t, tr.SetIdentity(*ri))
	return tr, *ri
}

type deliveredReplies chan common.Hash

func (d deliveredReplies) DeliverLookupReply(key common.Hash, _ int, _ []byte) bool {
	d <- key
	return true
}

// TestNATDetectionSessionIsRead verifies that the router reads what a peer sends
// on a session the SSU2 transport opened for itself.
func TestNATDetectionSessionIsRead(t *testing.T) {
	r, err := CreateRouter(createTestRouterConfig(t.TempDir()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })
	replies := make(deliveredReplies, 1)
	r.ctx, r.running = t.Context(), true
	r.activeSessions = make(map[common.Hash]transport.TransportSession)
	r.messageRouter = i2np.NewI2NPMessageDispatcher(i2np.I2NPMessageDispatcherConfig{MaxRetries: 3, DefaultTimeout: time.Second})
	r.messageRouter.GetProcessor().SetLookupReplyDeliverer(replies)

	local, _ := newLoopbackSSU2(t, r)
	muxer := transport.Mux(local)
	muxer.SetSessionHandler(r.readDialedSession)
	bob, bobRI := newLoopbackSSU2(t, r)
	_, charlieRI := newLoopbackSSU2(t, r)

	target := common.Hash{1, 2, 3}
	go answerOnFirstSession(t, bob, target)
	local.StartNATDetection([]router_info.RouterInfo{bobRI, charlieRI}, nil)

	select {
	case got := <-replies:
		assert.Equal(t, target, got)
	case <-time.After(15 * time.Second):
		t.Fatal("message was not read")
	}
	bobHash, err := bobRI.IdentHash()
	require.NoError(t, err)
	session, err := r.getSessionByHash(bobHash)
	require.NoError(t, err)
	assert.False(t, r.startSessionReader(bobHash, session.(i2npReader)), "session should have one reader")
	assert.Zero(t, muxer.ActiveSessionCount(), "the transport's own session takes no slot of the muxer")
}

func answerOnFirstSession(t *testing.T, tr *ssu2.SSU2Transport, target common.Hash) {
	muxer := transport.Mux(tr)
	conn, err := muxer.AcceptWithTimeout(10 * time.Second)
	if !assert.NoError(t, err) {
		return
	}
	session := ssu2.NewSSU2Session(transport.UnwrapTrackedConn(conn).(*ssu2noise.SSU2Conn), t.Context(), logger.WithField("test", t.Name()))
	payload, err := i2np.NewDatabaseSearchReply(target, common.Hash{9}, []common.Hash{{4}}).MarshalPayload()
	if !assert.NoError(t, err) {
		return
	}
	reply := i2np.NewBaseI2NPMessage(i2np.I2NPMessageTypeDatabaseSearchReply)
	reply.SetData(payload)
	assert.NoError(t, session.QueueSendI2NP(reply))
}

// TestReadDialedSession_WhileStopping verifies that every reader started while
// the router stops is waited for, and that closed sessions leave nothing behind.
func TestReadDialedSession_WhileStopping(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Router{ctx: ctx, running: true, activeSessions: make(map[common.Hash]transport.TransportSession)}

	var wg sync.WaitGroup
	for i := range 50 {
		local, peer := net.Pipe()
		defer peer.Close()
		session := ntcp.NewNTCP2SessionDeferred(local, ctx, logger.WithField("test", t.Name()))
		wg.Go(func() { r.readDialedSession(common.Hash{byte(i)}, session) })
		wg.Go(func() {
			session.Cancel()
			session.CallCleanupCallback()
		})
	}
	r.runMux.Lock()
	r.running = false
	r.runMux.Unlock()
	r.wg.Wait()
	wg.Wait()

	r.sessionMutex.RLock()
	defer r.sessionMutex.RUnlock()
	assert.Empty(t, r.activeSessions)
}
