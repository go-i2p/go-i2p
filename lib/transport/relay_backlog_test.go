package transport

import (
	"context"
	"testing"
	"time"

	"github.com/go-i2p/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-i2p/go-i2p/lib/i2np"
)

// newStalledCore returns a session whose peer takes nothing, with a full send
// queue. The queued messages have the IDs from 0.
func newStalledCore(t *testing.T) *SessionCore {
	t.Helper()
	sc := NewSessionCore(context.Background(), logger.WithField("test", t.Name()))
	t.Cleanup(func() {
		sc.Cancel()
		waitUntilDrained(t, sc)
	})
	for id := range defaultSessionQueueDepth {
		require.NoError(t, sc.QueueRelayI2NP(messageWithID(id)))
	}
	return sc
}

func waitUntilDrained(t *testing.T, sc *SessionCore) {
	t.Helper()
	assert.Eventually(t, func() bool {
		sc.relayBacklog.mu.Lock()
		defer sc.relayBacklog.mu.Unlock()
		return !sc.relayBacklog.draining
	}, 5*time.Second, time.Millisecond)
}

func messageWithID(id int) i2np.Message {
	msg := i2np.NewBaseI2NPMessage(i2np.I2NPMessageTypeTunnelData)
	msg.SetMessageID(id)
	return msg
}

func relay(t *testing.T, sc *SessionCore, from, to int) {
	t.Helper()
	for id := from; id < to; id++ {
		require.NoError(t, sc.QueueRelayI2NP(messageWithID(id)))
	}
}

// send takes one message from the send queue like a send worker.
func send(t *testing.T, sc *SessionCore) i2np.Message {
	t.Helper()
	select {
	case msg := <-sc.SendQueue():
		sc.AddToSendQueueSize(-1)
		return msg
	case <-time.After(5 * time.Second):
		require.FailNow(t, "nothing to send")
		return nil
	}
}

func TestQueueRelayI2NP_KeepsBurstInOrder(t *testing.T) {
	const burst = 1000
	sc := newStalledCore(t)
	relay(t, sc, defaultSessionQueueDepth, burst)
	assert.Equal(t, burst, sc.SendQueueSize())

	for id := range burst {
		require.Equal(t, id, send(t, sc).MessageID())
	}
	assert.Zero(t, sc.SendQueueSize())
	waitUntilDrained(t, sc)
}

func TestQueueRelayI2NP_Limits(t *testing.T) {
	first, second, third := newStalledCore(t), newStalledCore(t), newStalledCore(t)
	fill := func(sc *SessionCore) (n int) {
		// The first one leaves the backlog and waits for the send queue.
		relay(t, sc, 0, 1)
		require.Eventually(t, func() bool {
			sc.relayBacklog.mu.Lock()
			defer sc.relayBacklog.mu.Unlock()
			return len(sc.relayBacklog.waiting) == 0
		}, 5*time.Second, time.Millisecond)
		for sc.QueueRelayI2NP(messageWithID(n)) == nil {
			n++
		}
		return n
	}
	assert.Equal(t, maxRelayBacklog, fill(first))
	assert.ErrorIs(t, first.QueueRelayI2NP(messageWithID(0)), ErrRelayBacklogFull)
	assert.Equal(t, maxRelayBacklogs-maxRelayBacklog, fill(second))
	assert.ErrorIs(t, third.QueueRelayI2NP(messageWithID(0)), ErrRelayBacklogFull)

	first.Cancel()
	assert.Eventually(t, func() bool { return third.QueueRelayI2NP(messageWithID(0)) == nil }, 5*time.Second, time.Millisecond)
}

func TestQueueRelayI2NP_DropsStaleMessages(t *testing.T) {
	const fresh = 1 << 20
	sc := newStalledCore(t)
	relay(t, sc, defaultSessionQueueDepth, defaultSessionQueueDepth+10)
	sc.relayBacklog.mu.Lock()
	for i := range sc.relayBacklog.waiting {
		sc.relayBacklog.waiting[i].since = time.Now().Add(-maxRelayWait - time.Second)
	}
	sc.relayBacklog.mu.Unlock()
	relay(t, sc, fresh, fresh+1)

	last := 0
	for last != fresh {
		last = send(t, sc).MessageID()
		assert.True(t, last <= defaultSessionQueueDepth+1 || last == fresh, "stale message %d was sent", last)
	}
	assert.Zero(t, sc.SendQueueSize())
}

func TestQueueRelayI2NP_OwnMessagesPassBacklog(t *testing.T) {
	const own = 1 << 20
	sc := newStalledCore(t)
	relay(t, sc, defaultSessionQueueDepth, 1000)
	sent := make(chan error, 1)
	go func() { sent <- sc.QueueSendI2NP(messageWithID(own)) }()

	for n := 0; send(t, sc).MessageID() != own; n++ {
		require.Less(t, n, 1000, "the message waited for the whole backlog")
	}
	assert.NoError(t, <-sent)
}

func TestQueueRelayI2NP_ClosedSession(t *testing.T) {
	sc := newStalledCore(t)
	relay(t, sc, defaultSessionQueueDepth, 1000)
	sc.Cancel()

	assert.Error(t, sc.QueueRelayI2NP(messageWithID(0)))
	waitUntilDrained(t, sc)
	assert.Zero(t, relayBacklogs.Load())
	assert.Equal(t, defaultSessionQueueDepth, sc.SendQueueSize())
	sc.DiscardRemaining()
	assert.Zero(t, sc.SendQueueSize())
}
