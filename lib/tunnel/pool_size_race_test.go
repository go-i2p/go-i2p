package tunnel

import (
	"errors"
	"testing"
)

// TestLogBuildFailureWhilePoolChanges verifies that a failed build can be logged
// while another one changes the pool. Run with -race.
func TestLogBuildFailureWhilePoolChanges(t *testing.T) {
	pool := NewTunnelPool(nil)
	defer pool.Stop()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for id := range TunnelID(100) {
			pool.AddTunnel(&TunnelState{ID: id})
		}
	}()
	for range 100 {
		pool.logBuildFailure(errors.New("no route"), 0, 3, &BuildTunnelRequest{HopCount: 3})
	}
	<-done
}
