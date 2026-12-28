package ssu2

import (
	"testing"
	"time"

	"github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFindExistingSession_SkipsClosingSession verifies that a session is not used
// again while it closes, and that it leaves the session replacing it registered.
func TestFindExistingSession_SkipsClosingSession(t *testing.T) {
	tr := makeMinimalTransport()
	defer tr.Close()
	peer := data.Hash{1}
	require.NoError(t, tr.checkSessionLimit())
	closing := NewSSU2SessionDeferred(newUnestablishedSSU2Conn(t, "127.0.0.1:9001"), tr.ctx, tr.logger)
	closing.SetCleanupCallback(func() { tr.removeSession(peer, closing) })
	tr.sessionRegistry.LoadOrStore(peer, closing)

	// Without workers the queued message holds the close up until the drain times out.
	require.NoError(t, closing.QueueSendI2NP(i2np.NewDeliveryStatusMessage(1, time.Now())))
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = closing.Close()
	}()

	require.Eventually(t, func() bool { return !tr.HasSession(peer) }, time.Second, 5*time.Millisecond)
	_, found := tr.findExistingSession(peer)
	assert.False(t, found)
	assert.Zero(t, tr.GetSessionCount(), "the slot is free for the next session")

	require.NoError(t, tr.checkSessionLimit())
	next := NewSSU2SessionDeferred(newUnestablishedSSU2Conn(t, "127.0.0.1:9002"), tr.ctx, tr.logger)
	tr.sessionRegistry.LoadOrStore(peer, next)
	<-closed
	assert.True(t, tr.HasSession(peer))
	assert.EqualValues(t, 1, tr.GetSessionCount())
}
