package embedded

import (
	"context"
	"testing"
	"time"
)

// startSignalRouter reports when Start has been called.
type startSignalRouter struct {
	MockRouter
	started chan struct{}
}

func (r *startSignalRouter) Start() error {
	close(r.started)
	return nil
}

func waitFor(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// TestRun_StartsWhileNetworkCheckIsPending uses a check that only ends with its
// context: the router has to start anyway, and Run must not leave the check
// behind, whether the context ends or the router is stopped.
func TestRun_StartsWhileNetworkCheckIsPending(t *testing.T) {
	stops := map[string]func(*StandardEmbeddedRouter, context.CancelFunc){
		"context cancelled": func(_ *StandardEmbeddedRouter, cancel context.CancelFunc) { cancel() },
		"router stopped":    func(e *StandardEmbeddedRouter, _ context.CancelFunc) { _ = e.Stop() },
	}
	for name, stop := range stops {
		t.Run(name, func(t *testing.T) {
			checkEnded := make(chan struct{})
			original := networkCheck
			networkCheck = func(ctx context.Context) error {
				defer close(checkEnded)
				<-ctx.Done()
				return ctx.Err()
			}
			defer func() { networkCheck = original }()

			mock := &startSignalRouter{started: make(chan struct{})}
			e, err := NewStandardEmbeddedRouterWith(mock, embeddedStopTestConfig())
			if err != nil {
				t.Fatalf("NewStandardEmbeddedRouterWith: %v", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var runErr error
			returned := make(chan struct{})
			go func() {
				defer close(returned)
				runErr = e.Run(ctx)
			}()

			waitFor(t, mock.started, "the router to start while the check is pending")
			for !e.IsRunning() {
				time.Sleep(time.Millisecond)
			}
			stop(e, cancel)
			waitFor(t, returned, "Run to return")
			if runErr != nil {
				t.Errorf("Run: %v", runErr)
			}
			select {
			case <-checkEnded:
			default:
				t.Error("network check still running after Run returned")
			}
		})
	}
}
