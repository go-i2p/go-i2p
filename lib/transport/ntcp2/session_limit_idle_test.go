package ntcp2

import (
	"sync/atomic"
	"testing"
	"time"

	data "github.com/go-i2p/common/data"
	router_info "github.com/go-i2p/common/router_info"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCreateOutboundSession_PoolFullReplacesIdlest verifies that a full pool
// makes room for an outbound session by closing the one idle the longest, and
// leaves sessions in use alone.
func TestCreateOutboundSession_PoolFullReplacesIdlest(t *testing.T) {
	tr := newNilListenerTestTransport(t, 3)
	add := func(id byte, addr string, idle time.Duration) *NTCP2Session {
		require.NoError(t, tr.checkSessionLimit())
		session := registerTestSession(t, tr, newLiveMockConn(addr), data.Hash{id})
		last := time.Now().Add(-idle).UnixNano()
		atomic.StoreInt64(&session.lastSendUnixNano, last)
		atomic.StoreInt64(&session.lastRecvUnixNano, last)
		return session
	}
	idlest := add(1, "10.0.0.1:6000", time.Minute)
	idle := add(2, "10.0.0.2:6000", 30*time.Second)
	active := add(3, "10.0.0.3:6000", 0)

	_, err := tr.createOutboundSession(router_info.RouterInfo{}, data.Hash{9})
	require.Error(t, err, "an empty RouterInfo cannot be dialed")
	assert.NotErrorIs(t, err, ErrConnectionPoolFull)
	assert.Error(t, idlest.GetContext().Err(), "the idlest session must make room")
	assert.NoError(t, idle.GetContext().Err())
	assert.Equal(t, int32(2), tr.GetSessionCount())

	require.NoError(t, idle.Close())
	add(4, "10.0.0.4:6000", 0)
	add(5, "10.0.0.5:6000", 0)
	_, err = tr.createOutboundSession(router_info.RouterInfo{}, data.Hash{9})
	assert.ErrorIs(t, err, ErrConnectionPoolFull, "sessions in use must not be closed")
	assert.NoError(t, active.GetContext().Err())
	tr.closeAllActiveSessions()
}
