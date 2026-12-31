package embedded

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-i2p/go-i2p/lib/router"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slowRouter is a router.Lifecycle that, like *router.Router without a
// network, does not finish its start until it is stopped.
type slowRouter struct {
	MockRouter
	starting chan struct{}
	stop     chan struct{}
}

func newSlowRouter() *slowRouter {
	return &slowRouter{starting: make(chan struct{}, 1), stop: make(chan struct{}, 1)}
}

func (s *slowRouter) Start() error { return s.StartWithContext(context.Background()) }

func (s *slowRouter) StartWithContext(ctx context.Context) error {
	s.starting <- struct{}{}
	select {
	case <-ctx.Done():
	case <-s.stop:
	}
	return router.ErrStartInterrupted
}

// Stop is what the I2PControl shutdown calls directly.
func (s *slowRouter) Stop() { s.stop <- struct{}{} }

func requireSoon(t *testing.T, done <-chan error, what string) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		require.Fail(t, what+" did not return")
		return nil
	}
}

func async(f func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	return done
}

func TestStart_InterruptedByStop(t *testing.T) {
	for name, stop := range map[string]func(*StandardEmbeddedRouter) error{
		"Stop":     (*StandardEmbeddedRouter).Stop,
		"HardStop": func(e *StandardEmbeddedRouter) error { e.HardStop(); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			slow := newSlowRouter()
			e, err := NewStandardEmbeddedRouterWith(slow, embeddedStopTestConfig())
			require.NoError(t, err)

			// The second round is a start after an interrupted start.
			for range 2 {
				started := async(e.Start)
				<-slow.starting
				assert.False(t, e.IsRunning())
				assert.Error(t, e.Close(), "Close needs a Stop first")
				assert.Error(t, e.Start(), "only one start at a time")
				waited := async(func() error { e.Wait(); return nil })

				first := async(func() error { return stop(e) })
				second := async(func() error { return stop(e) })
				assert.NoError(t, requireSoon(t, first, name))
				assert.NoError(t, requireSoon(t, second, "second "+name))
				assert.ErrorIs(t, requireSoon(t, started, "Start"), router.ErrStartInterrupted)
				assert.NoError(t, requireSoon(t, waited, "Wait"))
				assert.False(t, e.IsRunning())
			}
			assert.NoError(t, e.Close())
			assert.True(t, slow.closeCalled)
		})
	}
}

func TestRun_InterruptedDuringStart(t *testing.T) {
	for name, stop := range map[string]func(*StandardEmbeddedRouter, *slowRouter, context.CancelFunc){
		"context":    func(_ *StandardEmbeddedRouter, _ *slowRouter, cancel context.CancelFunc) { cancel() },
		"signal":     func(e *StandardEmbeddedRouter, _ *slowRouter, _ context.CancelFunc) { e.handleInterruptSignal() },
		"I2PControl": func(_ *StandardEmbeddedRouter, slow *slowRouter, _ context.CancelFunc) { slow.Stop() },
	} {
		t.Run(name, func(t *testing.T) {
			slow := newSlowRouter()
			e, err := NewStandardEmbeddedRouterWith(slow, embeddedStopTestConfig())
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			ran := async(func() error { return e.Run(ctx) })
			<-slow.starting
			stop(e, slow, cancel)

			assert.NoError(t, requireSoon(t, ran, "Run"), "a requested stop is not an error")
			assert.True(t, slow.closeCalled)
		})
	}
}

// failingRouter is a router.Lifecycle whose start fails.
type failingRouter struct {
	MockRouter
	err error
}

func (f *failingRouter) Start() error { return f.err }

func TestRun_ReportsFailedStart(t *testing.T) {
	failure := errors.New("no port")
	e, err := NewStandardEmbeddedRouterWith(&failingRouter{err: failure}, embeddedStopTestConfig())
	require.NoError(t, err)

	assert.ErrorIs(t, e.Run(context.Background()), failure)
	assert.False(t, e.IsRunning())
}
