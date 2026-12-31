package ssu2

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSession_BusyPeerIsHeldBack verifies that a peer that sends more than its
// limit loses neither messages nor its session.
func TestSession_BusyPeerIsHeldBack(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping loopback test in short mode")
	}
	server, client, cancel := makeTestSession(t)
	defer cancel()
	defer server.Close()
	defer client.Close()

	for id := range 600 { // more than the burst
		msg := newTestI2NPMessage([]byte("busy"))
		msg.SetMessageID(id + 1)
		frame, err := FrameI2NPForSSU2(msg)
		require.NoError(t, err)
		require.NoError(t, client.dispatchReceived(frame), "message %d", id+1)

		got, err := client.ReadNextI2NP()
		require.NoError(t, err)
		require.Equal(t, id+1, got.MessageID())
	}
	assert.True(t, client.IsAlive())
}
