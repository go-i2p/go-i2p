package transport

import (
	"errors"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/samber/oops"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockTransportDial is a compatible transport whose dials can be made to fail.
type mockTransportDial struct {
	mockTransport
	dials      int
	dialErr    error
	hasSession bool
}

func (m *mockTransportDial) GetSession(router_info.RouterInfo) (TransportSession, error) {
	m.dials++
	if m.dialErr != nil {
		return nil, m.dialErr
	}
	return &mockSession{}, nil
}

func (m *mockTransportDial) HasSession(common.Hash) bool { return m.hasSession }

// agePeerFailures makes the recorded failures look older.
func agePeerFailures(tmux *TransportMuxer, by time.Duration) {
	tmux.peerCooldownMu.Lock()
	defer tmux.peerCooldownMu.Unlock()
	for hash, failure := range tmux.failedPeers {
		failure.last = failure.last.Add(-by)
		tmux.failedPeers[hash] = failure
	}
}

func TestGetSession_CooldownGrowsWithEachFailure(t *testing.T) {
	transport := &mockTransportDial{dialErr: errors.New("connection timed out")}
	muxer := Mux(transport)
	defer muxer.Close()

	for i, cooldown := range []time.Duration{
		time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 10 * time.Minute, 10 * time.Minute,
	} {
		_, err := muxer.GetSession(router_info.RouterInfo{})
		require.ErrorIs(t, err, ErrNoTransportAvailable)
		require.Equal(t, i+1, transport.dials)

		agePeerFailures(muxer, cooldown-10*time.Second)
		muxer.cleanupExpiredPeers()
		_, err = muxer.GetSession(router_info.RouterInfo{})
		require.ErrorIs(t, err, ErrNoTransportAvailable)
		require.Equal(t, i+1, transport.dials, "dialed again within %s", cooldown)

		agePeerFailures(muxer, 10*time.Second)
	}
}

func TestGetSession_SuccessResetsCooldown(t *testing.T) {
	transport := &mockTransportDial{dialErr: errors.New("connection timed out")}
	muxer := Mux(transport)
	defer muxer.Close()

	for range 3 {
		_, err := muxer.GetSession(router_info.RouterInfo{})
		require.Error(t, err)
		agePeerFailures(muxer, maxPeerCooldown)
	}
	transport.dialErr = nil
	_, err := muxer.GetSession(router_info.RouterInfo{})
	require.NoError(t, err)

	transport.dialErr = errors.New("connection timed out")
	_, err = muxer.GetSession(router_info.RouterInfo{})
	require.Error(t, err)
	agePeerFailures(muxer, peerCooldown)
	_, err = muxer.GetSession(router_info.RouterInfo{})
	require.Error(t, err)
	assert.Equal(t, 6, transport.dials)
}

func TestGetSession_UsesPeersOwnConnectionDuringCooldown(t *testing.T) {
	transport := &mockTransportDial{dialErr: errors.New("connection timed out")}
	muxer := Mux(transport)
	defer muxer.Close()

	_, err := muxer.GetSession(router_info.RouterInfo{})
	require.Error(t, err)

	transport.hasSession, transport.dialErr = true, nil
	_, err = muxer.GetSession(router_info.RouterInfo{})
	assert.NoError(t, err)
}

func TestRecordPeerFailure_SimultaneousAttemptsCountOnce(t *testing.T) {
	muxer := Mux(&mockTransportDial{})
	defer muxer.Close()

	peer := common.Hash{1}
	for range 5 {
		assert.Equal(t, peerCooldown, muxer.recordPeerFailure(peer, true))
	}
	agePeerFailures(muxer, peerCooldown)
	assert.Equal(t, 2*peerCooldown, muxer.recordPeerFailure(peer, true))
}

func TestGetSession_FullPoolDoesNotGrowCooldown(t *testing.T) {
	transport := &mockTransportDial{dialErr: oops.Wrapf(ErrConnectionPoolFull, "mock")}
	muxer := Mux(transport)
	defer muxer.Close()

	for i := range 4 {
		_, err := muxer.GetSession(router_info.RouterInfo{})
		require.Error(t, err)
		require.Equal(t, i+1, transport.dials)
		agePeerFailures(muxer, peerCooldown)
	}
}

func TestCleanupExpiredPeers_ForgetsOldFailures(t *testing.T) {
	muxer := Mux(&mockTransportDial{dialErr: errors.New("connection timed out")})
	defer muxer.Close()

	_, err := muxer.GetSession(router_info.RouterInfo{})
	require.Error(t, err)
	agePeerFailures(muxer, 2*maxPeerCooldown)
	muxer.cleanupExpiredPeers()
	assert.Empty(t, muxer.failedPeers)
}
