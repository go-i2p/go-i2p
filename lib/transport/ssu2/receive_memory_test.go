package ssu2

import (
	"context"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestReceiveWorker_HoldsNoMessageBuffer verifies that a session waiting for a
// message has no buffer for the largest message on its stack.
func TestReceiveWorker_HoldsNoMessageBuffer(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping loopback test in short mode")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stacks := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.StackInuse
	}

	const pairs = 10
	before := stacks()
	for i := 0; i < pairs; i++ {
		establishedSessionPair(t, ctx, "memory")
	}
	assert.Less(t, stacks()-before, uint64(2*pairs*(100<<10)), "stack of %d idle sessions", 2*pairs)
}

// TestReceiveWorker_EndsWithConnection verifies that a session closes when its
// connection does, although it is waiting for a message.
func TestReceiveWorker_EndsWithConnection(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping loopback test in short mode")
	}
	server, client, cancel := makeTestSession(t)
	defer cancel()
	defer client.Close()
	closed := make(chan struct{})
	server.SetCleanupCallback(func() { close(closed) })

	require.NoError(t, server.Conn().Close())
	select {
	case <-closed:
	case <-server.GetContext().Done():
	}
	assert.Error(t, server.GetContext().Err())
}
