package ntcp2

import (
	"testing"

	"github.com/go-i2p/go-i2p/lib/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// frameConn returns whole frames and must not be read any other way.
type frameConn struct {
	mockConn
	frame []byte
}

func (c *frameConn) ReadFrame() ([]byte, error) { return c.frame, nil }

func (c *frameConn) Read([]byte) (int, error) {
	panic("Read called on a connection that returns whole frames")
}

// TestBlockUnframer_ReadsWholeFrames checks that ReadFrame is also found on
// accepted connections, which are wrapped by the transport and by the muxer.
func TestBlockUnframer_ReadsWholeFrames(t *testing.T) {
	conn := &frameConn{frame: SerializeBlocks(NewI2NPBlock(make([]byte, 20)))}
	inbound := &trackedConn{Conn: conn, onClose: func() {}}

	for _, u := range []*BlockUnframer{
		NewBlockUnframer(conn),
		NewBlockUnframer(inbound),
		NewBlockUnframer(transport.NewTrackedConn(inbound, nil)),
	} {
		msg, err := u.ReadNextMessage()
		require.NoError(t, err)
		assert.NotNil(t, msg)
		assert.Equal(t, len(conn.frame), u.BytesRead())
	}
}
