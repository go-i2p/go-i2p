package transport

import (
	"context"
	"testing"
	"time"

	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/logger"
	"github.com/stretchr/testify/assert"
	"golang.org/x/time/rate"
)

// TestInboundCost verifies what a message uses up of a peer's inbound limit.
func TestInboundCost(t *testing.T) {
	var data [i2np.TunnelDataPayloadSize]byte
	for name, tc := range map[string]struct {
		msg  i2np.Message
		want int
	}{
		"tunnel data":    {i2np.NewTunnelDataMessage(1, data), 1},
		"small gateway":  {i2np.NewTunnelGatewayMessage(1, make([]byte, 500)), 1},
		"large gateway":  {i2np.NewTunnelGatewayMessage(1, make([]byte, 30*tunnelMessageSize)), 31},
		"build request":  {i2np.NewBaseI2NPMessage(i2np.I2NPMessageTypeShortTunnelBuild), inboundCostOther},
		"database store": {i2np.NewBaseI2NPMessage(i2np.I2NPMessageTypeDatabaseStore), inboundCostOther},
	} {
		assert.Equal(t, tc.want, inboundCost(tc.msg), name)
	}
}

// TestWaitInbound_EndsWhenSessionCloses verifies that a held back receive worker
// does not keep a closing session waiting.
func TestWaitInbound_EndsWhenSessionCloses(t *testing.T) {
	sc := NewSessionCore(context.Background(), logger.WithField("test", "wait_inbound"))
	sc.inboundLimiter = rate.NewLimiter(rate.Every(time.Hour), inboundCostOther)
	msg := i2np.NewBaseI2NPMessage(i2np.I2NPMessageTypeData)
	assert.NoError(t, sc.WaitInbound(msg))

	done := make(chan error, 1)
	go func() { done <- sc.WaitInbound(msg) }()
	select {
	case <-done:
		t.Fatal("a peer over its limit was not held back")
	case <-time.After(20 * time.Millisecond):
	}

	sc.Cancel()
	select {
	case err := <-done:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting after the session closed")
	}
}
