package tunnel

import (
	"errors"
	"testing"
	"time"
)

// dialingBuilder stands for a build whose first hop doesn't answer the dial.
type dialingBuilder struct {
	dialing chan struct{}
	release chan struct{}
}

func (b *dialingBuilder) BuildTunnel(BuildTunnelRequest) (*BuildTunnelResult, error) {
	b.dialing <- struct{}{}
	<-b.release
	return nil, errors.New("no answer")
}

// TestPoolStopDoesNotWaitForDials verifies that Stop returns while a build is
// still dialing a peer.
func TestPoolStopDoesNotWaitForDials(t *testing.T) {
	builder := &dialingBuilder{dialing: make(chan struct{}, 10), release: make(chan struct{})}
	defer close(builder.release)

	config := DefaultPoolConfig()
	pool := NewTunnelPoolWithConfig(&MockPeerSelector{}, config)
	pool.SetTunnelBuilder(builder)
	pool.launchAsyncBuild(2)
	<-builder.dialing

	stopped := make(chan struct{})
	go func() {
		pool.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop waited for the dial")
	}
}
