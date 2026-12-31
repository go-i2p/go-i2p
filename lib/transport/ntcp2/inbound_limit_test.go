package ntcp2

import (
	"context"
	"testing"
	"time"

	"github.com/go-i2p/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSession_BusyPeerIsHeldBack verifies that a peer that sends more than its
// limit loses neither messages nor its session.
func TestSession_BusyPeerIsHeldBack(t *testing.T) {
	const messages = 600 // more than the burst
	conn := newFrameSource()
	for id := range messages {
		conn.queue(SerializeBlocks(i2npBlockWithID(t, uint32(id+1), "busy")))
	}
	session := NewNTCP2Session(conn, context.Background(), logger.WithField("test", t.Name()))
	defer session.Close()

	for id := range messages {
		msg, err := session.ReadNextI2NP()
		require.NoError(t, err, "message %d", id+1)
		require.Equal(t, id+1, msg.MessageID())
	}
	assert.True(t, session.IsAlive())
}

// TestSession_BusyPeerCanTerminate verifies that the end of the session is seen
// behind messages that were held back.
func TestSession_BusyPeerCanTerminate(t *testing.T) {
	const messages = 600
	conn := newFrameSource()
	for id := range messages {
		conn.queue(SerializeBlocks(i2npBlockWithID(t, uint32(id+1), "busy")))
	}
	conn.queue(BuildTerminationBlock(TerminationNormalClose))
	session := NewNTCP2Session(conn, context.Background(), logger.WithField("test", t.Name()))
	defer session.Close()

	for id := range messages {
		_, err := session.ReadNextI2NP()
		require.NoError(t, err, "message %d", id+1)
	}
	waitUntil(t, 5*time.Second, "the socket to be closed", conn.isClosed)
}
