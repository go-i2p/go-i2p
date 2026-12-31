package i2np

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildForClientPool(t *testing.T) (*TunnelManager, *tunnel.Pool, *captureBuildRequestBuilder, *buildRequest) {
	t.Helper()
	tm := newManagerWithRealPeers(t)
	cfg := tunnel.DefaultPoolConfig()
	cfg.IsInbound, cfg.IsClientPool = true, true
	pool := tunnel.NewTunnelPoolWithConfig(tm.peerSelector, cfg)
	t.Cleanup(pool.Stop)
	retries := &captureBuildRequestBuilder{}
	pool.SetTunnelBuilder(retries)
	pool.SetClientSessionID(7)

	us := common.Hash{9}
	id, _, err := tm.BuildTunnelFromRequest(tunnel.BuildTunnelRequest{
		HopCount: 3, IsInbound: true, IsClientTunnel: true, ClientSessionID: 7,
		OwnerPool: pool, OurIdentity: us, ReplyGateway: us, UseShortBuild: true,
	})
	require.NoError(t, err)
	for _, req := range tm.pendingBuilds {
		if req.tunnelID == id {
			return tm, pool, retries, req
		}
	}
	t.Fatal("build is not pending")
	return nil, nil, nil, nil
}

func TestClientBuildExpiry_FailsInOwnerPool(t *testing.T) {
	tm, pool, _, req := buildForClientPool(t)
	req.createdAt = time.Now().Add(-2 * time.Minute)
	tm.removeExpiredBuildRequests()

	state, ok := pool.GetTunnel(req.tunnelID)
	require.True(t, ok)
	assert.Equal(t, tunnel.TunnelFailed, state.GetState())
	assert.Equal(t, 1.0, tm.clientBuildExpireWindow.countInWindow(60_000))
}

func TestClientBuildRetry_UsesOwnerPool(t *testing.T) {
	tm, pool, retries, req := buildForClientPool(t)
	tm.replyProcessor.mutex.RLock()
	pending := tm.replyProcessor.pendingBuilds[req.tunnelID]
	tm.replyProcessor.mutex.RUnlock()
	require.NotNil(t, pending.retry)

	require.NoError(t, pending.retry(req.tunnelID, true, 3))
	require.True(t, retries.called)
	assert.Same(t, pool, retries.lastReq.OwnerPool)
	assert.Equal(t, uint16(7), retries.lastReq.ClientSessionID)
	assert.Zero(t, retries.lastReq.ReplyTunnelID, "an inbound tunnel must end at this router")

	retries.called = false
	pool.Stop()
	require.Error(t, pending.retry(req.tunnelID, true, 3))
	assert.False(t, retries.called, "a closed session must not build tunnels")
}

func TestClientBuild_StartsWhenReplyTunnelIsReady(t *testing.T) {
	tm := newManagerWithRealPeers(t)
	cfg := tunnel.DefaultPoolConfig()
	cfg.IsClientPool, cfg.MinTunnels, cfg.BuildRetryDelay = true, 1, time.Hour
	pool := tunnel.NewTunnelPoolWithConfig(tm.peerSelector, cfg)
	t.Cleanup(pool.Stop)
	pool.SetTunnelBuilder(tm)
	pool.SetRouterHash(common.Hash{9})
	require.NoError(t, pool.StartMaintenance())

	waiting := func() bool {
		tm.awaitingMutex.Lock()
		defer tm.awaitingMutex.Unlock()
		return len(tm.awaitingReplyTunnel) == 1
	}
	require.Eventually(t, waiting, time.Second, time.Millisecond)
	require.Zero(t, pool.GetPoolStats().Building)

	reply := &tunnel.TunnelState{ID: 1, Hops: []common.Hash{{1}}, State: tunnel.TunnelBuilding, CreatedAt: time.Now(), IsInbound: true}
	tm.inboundPool.AddTunnel(reply)
	tm.handleSuccessfulBuild(reply, 1)

	assert.Eventually(t, func() bool { return pool.GetPoolStats().Building == 1 }, time.Second, time.Millisecond)
}

func newManagerWithRealPeers(t *testing.T) *TunnelManager {
	t.Helper()
	peers := &realPeerSelector{}
	for i := 0; i < 3; i++ {
		peers.peers = append(peers.peers, *testutil.CreateSignedTestRouterInfo(t, nil, nil))
	}
	tm := NewTunnelManager(peers)
	t.Cleanup(tm.Stop)
	tm.SetSessionProvider(NewMockSessionProvider())
	return tm
}
