package ssu2

import (
	"context"
	"testing"
	"time"

	ssu2noise "github.com/go-i2p/go-noise/ssu2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSendWorker_TicksOnlyWhilePending verifies that the send worker ignores the
// retransmission tick while no message waits for an ACK, and takes it otherwise.
func TestSendWorker_TicksOnlyWhilePending(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s := NewSSU2SessionDeferred(livenessConn(t), ctx, newTestLogger("tick"))
	tick := make(chan time.Time, 1)
	ticker := &time.Ticker{C: tick}

	s.trackPending([]byte("not acknowledged"))
	tick <- time.Now()
	require.False(t, s.processSendWorkerEvents(ticker))
	require.Empty(t, tick, "a pending message needs the tick")

	s.pendingMsgs = make(map[uint64]*pendingI2NP)
	tick <- time.Now()
	s.Cancel()
	for i := 0; i < 50; i++ {
		require.True(t, s.processSendWorkerEvents(ticker), "an idle worker must only wait for messages and the end")
	}
	assert.Len(t, tick, 1)
}

// TestSendWorker_RetransmitsAfterIdle verifies that a message sent after an idle
// time is sent again, more than once, while nothing else is sent.
func TestSendWorker_RetransmitsAfterIdle(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping loopback test in short mode")
	}
	server, client, cancel := makeTestSession(t)
	defer cancel()
	defer server.Close()
	defer client.Close()
	server.SetTransportCallbacks(&BlockCallbackConfig{
		OnACK: func(*ssu2noise.SSU2Block) error { return nil }, // the message stays unacknowledged
	})
	time.Sleep(3 * retransmitTickInterval)

	require.NoError(t, server.QueueSendI2NP(newTestI2NPMessage([]byte("lost"))))
	require.Eventually(t, func() bool { sent, _ := server.GetBandwidthStats(); return sent > 0 },
		time.Second, time.Millisecond)
	once, _ := server.GetBandwidthStats()
	assert.Eventually(t, func() bool { sent, _ := server.GetBandwidthStats(); return sent >= 3*once },
		8*time.Second, 10*time.Millisecond, "the message was not sent again twice")
}
