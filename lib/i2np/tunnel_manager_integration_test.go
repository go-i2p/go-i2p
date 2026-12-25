// Integration tests for the tunnel manager's build and reply flow.
package i2np

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type captureBuildRequestBuilder struct {
	lastReq tunnel.BuildTunnelRequest
	called  bool
}

func (b *captureBuildRequestBuilder) BuildTunnel(req tunnel.BuildTunnelRequest) (*tunnel.BuildTunnelResult, error) {
	b.lastReq = req
	b.called = true
	return &tunnel.BuildTunnelResult{TunnelID: tunnel.TunnelID(999)}, nil
}

// TestTunnelManager_ProcessTunnelReply_WithPool tests the enhanced ProcessTunnelReply with pool integration
func TestTunnelManager_ProcessTunnelReply_WithPool(t *testing.T) {
	// Create TunnelManager with pool
	peerSelector := &SimpleMockPeerSelector{}
	tm := NewTunnelManager(peerSelector)

	// Create a successful tunnel build reply
	reply := createSuccessfulTunnelBuildReply()

	// Process the reply
	err := tm.ProcessTunnelReply(reply, 12345)

	// Should succeed (even without tunnel correlation, the ProcessReply method should work)
	assert.NoError(t, err, "ProcessTunnelReply should succeed with successful reply")
}

// TestTunnelManager_ProcessTunnelReply_WithFailure tests ProcessTunnelReply with failed reply
func TestTunnelManager_ProcessTunnelReply_WithFailure(t *testing.T) {
	// Create TunnelManager with pool
	peerSelector := &SimpleMockPeerSelector{}
	tm := NewTunnelManager(peerSelector)

	// Create a failed tunnel build reply
	reply := createRejectedTunnelBuildReply()

	// Process the reply
	err := tm.ProcessTunnelReply(reply, 23456)

	// Should fail due to rejections
	assert.Error(t, err, "ProcessTunnelReply should fail with rejected reply")
	assert.Contains(t, err.Error(), "tunnel build failed")
}

// TestTunnelManager_ProcessTunnelReply_VariableTunnel tests ProcessTunnelReply with variable tunnel
func TestTunnelManager_ProcessTunnelReply_VariableTunnel(t *testing.T) {
	// Create TunnelManager with pool
	peerSelector := &SimpleMockPeerSelector{}
	tm := NewTunnelManager(peerSelector)

	// Create a successful variable tunnel build reply
	reply := createSuccessfulOutboundTunnelBuildReply(3)

	// Process the reply
	err := tm.ProcessTunnelReply(reply, 34567)

	// Should succeed
	assert.NoError(t, err, "ProcessTunnelReply should succeed with successful variable reply")
}

// TestTunnelManager_ProcessTunnelReply_NoPool tests ProcessTunnelReply without pool
func TestTunnelManager_ProcessTunnelReply_NoPool(t *testing.T) {
	// Create TunnelManager without pool (nil peerSelector results in nil pool)
	tm := NewTunnelManager(nil)

	// Create a successful tunnel build reply
	reply := createSuccessfulTunnelBuildReply()

	// Process the reply
	err := tm.ProcessTunnelReply(reply, 45678)

	// Should succeed (ProcessReply still works without pool)
	assert.NoError(t, err, "ProcessTunnelReply should succeed even without pool")
}

// TestTunnelManager_UpdateTunnelStatesFromReply tests tunnel state update logic
func TestTunnelManager_UpdateTunnelStatesFromReply(t *testing.T) {
	// Create TunnelManager with pool
	peerSelector := &SimpleMockPeerSelector{}
	tm := NewTunnelManager(peerSelector)

	// Create test records
	records := []BuildResponseRecord{
		createValidResponseRecord(),
		createValidResponseRecord(),
	}

	// Test with successful reply (no error)
	tm.updateTunnelStatesFromReply(11111, records, nil)
	// This should not panic even without matching tunnel

	// Test with failed reply (error)
	tm.updateTunnelStatesFromReply(22222, records, assert.AnError)
	// This should not panic even without matching tunnel
}

// TestTunnelManager_FindMatchingBuildingTunnel tests tunnel matching logic
func TestTunnelManager_FindMatchingBuildingTunnel(t *testing.T) {
	// Create TunnelManager with pool
	peerSelector := &SimpleMockPeerSelector{}
	tm := NewTunnelManager(peerSelector)

	// Test finding matching tunnel with no pending builds - should return nil
	// Correlation is implemented via pendingBuilds map in trackPendingBuild/findMatchingBuildingTunnel
	matchingTunnel := tm.findMatchingBuildingTunnel(3)
	assert.Nil(t, matchingTunnel, "Should return nil when no pending build exists for message ID")
}

// TestTunnelManager_CleanupFailedTunnel tests failed tunnel cleanup
func TestTunnelManager_CleanupFailedTunnel(t *testing.T) {
	// Create TunnelManager with pool
	peerSelector := &SimpleMockPeerSelector{}
	tm := NewTunnelManager(peerSelector)

	// Test cleanup for both inbound and outbound tunnels (should not panic)
	testTunnelID := tunnel.TunnelID(12345)
	go tm.cleanupFailedTunnel(tm.GetOutboundPool(), testTunnelID)
	go tm.cleanupFailedTunnel(tm.GetInboundPool(), testTunnelID)

	// Give goroutines time to execute (this is primarily a no-panic test)
	// In practice, we can't easily verify the tunnel was removed without
	// better pool access methods
}

func TestTunnelManager_UpdateTunnelStatesFromReply_FallbackRejectWhenTunnelMissing(t *testing.T) {
	peerSelector := &SimpleMockPeerSelector{}
	tm := NewTunnelManager(peerSelector)

	messageID := 777
	tm.pendingBuilds[messageID] = &buildRequest{
		tunnelID:      tunnel.TunnelID(4242),
		messageID:     messageID,
		createdAt:     time.Now(),
		isInbound:     false,
		hopCount:      3,
		useShortBuild: false,
	}

	tm.updateTunnelStatesFromReply(messageID, nil, assert.AnError)

	assert.Equal(t, 1.0, tm.buildRejectWindow.countInWindow(60_000))
	assert.Equal(t, 0.0, tm.buildSuccessWindow.countInWindow(60_000))
}

func TestNewTunnelManager_WiresExploratoryReplyTunnelProvider(t *testing.T) {
	tm := NewTunnelManager(&SimpleMockPeerSelector{})
	builder := &captureBuildRequestBuilder{}
	inboundPool := tm.GetInboundPool()
	require.NotNil(t, inboundPool)
	inboundPool.SetTunnelBuilder(builder)

	const replyTunnelID = tunnel.TunnelID(31337)
	inboundPool.AddTunnel(&tunnel.TunnelState{
		ID:        replyTunnelID,
		State:     tunnel.TunnelReady,
		CreatedAt: time.Now(),
		IsInbound: true,
	})

	err := inboundPool.RetryTunnelBuild(tunnel.TunnelID(7), true, 2)
	require.NoError(t, err)
	require.True(t, builder.called)
	assert.Equal(t, replyTunnelID, builder.lastReq.ReplyTunnelID)
}

type hopRecorder struct {
	SimpleMockPeerSelector
	accepted map[common.Hash]bool
}

func (r *hopRecorder) RecordTunnelBuild(hash common.Hash, accepted bool) {
	r.accepted[hash] = accepted
}

// TestTunnelManager_RecordsHopResults verifies that the peer selector learns which
// hops accepted a tunnel, from a reply and from a build without one.
func TestTunnelManager_RecordsHopResults(t *testing.T) {
	recorder := &hopRecorder{accepted: map[common.Hash]bool{}}
	tm := NewTunnelManager(recorder)
	hops := []common.Hash{{1}, {2}, {3}}
	add := func(id int) {
		tm.GetOutboundPool().AddTunnel(&tunnel.TunnelState{
			ID: tunnel.TunnelID(id), Hops: hops, State: tunnel.TunnelBuilding, CreatedAt: time.Now(),
		})
		tm.pendingBuilds[id] = &buildRequest{tunnelID: tunnel.TunnelID(id), messageID: id, createdAt: time.Now(), hopCount: 3}
	}

	add(1)
	records := []BuildResponseRecord{createValidResponseRecord(), createValidResponseRecord(), createValidResponseRecord()}
	records[1].Reply = TunnelBuildReplyBandwidth
	tm.updateTunnelStatesFromReply(1, records, assert.AnError)
	assert.Equal(t, map[common.Hash]bool{{1}: true, {2}: false, {3}: true}, recorder.accepted)

	add(2)
	tm.handleExpiredRequest(tm.pendingBuilds[2], 2, time.Now())
	assert.Equal(t, map[common.Hash]bool{{1}: false, {2}: false, {3}: false}, recorder.accepted)

	recorder.accepted = map[common.Hash]bool{}
	tm.RecordDeadTunnel(hops[:1])
	assert.Equal(t, map[common.Hash]bool{{1}: false}, recorder.accepted)
}
