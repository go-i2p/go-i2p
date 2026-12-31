// Tests that a start can be stopped at any moment without leaving anything
// behind.

package router

import (
	"context"
	"math/rand"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// silentReseedServer accepts connections and never answers.
func silentReseedServer(t *testing.T) *config.ReseedConfig {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	return &config.ReseedConfig{URL: "https://" + listener.Addr().String() + "/"}
}

func requireStartResult(t *testing.T, started <-chan error) error {
	t.Helper()
	select {
	case err := <-started:
		return err
	case <-time.After(20 * time.Second):
		require.Fail(t, "Start did not return after the stop request")
		return nil
	}
}

func TestRouterStart_InterruptedDuringReseed(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(r *Router, cancel context.CancelFunc)
	}{
		{"context", func(_ *Router, cancel context.CancelFunc) { cancel() }},
		{"Stop", func(r *Router, _ context.CancelFunc) { r.Stop() }},
		{"Close", func(r *Router, _ context.CancelFunc) { _ = r.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := createTestRouterConfig(t.TempDir())
			cfg.Testnet = false
			cfg.Bootstrap.BootstrapType = "reseed"
			cfg.Bootstrap.ReseedServers = []*config.ReseedConfig{silentReseedServer(t)}
			r, err := CreateRouter(cfg)
			require.NoError(t, err)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			started := make(chan error, 1)
			go func() { started <- r.StartWithContext(ctx) }()
			require.Eventually(t, r.IsReseeding, 10*time.Second, time.Millisecond)

			tc.stop(r, cancel)
			assert.ErrorIs(t, requireStartResult(t, started), ErrStartInterrupted)
			assert.False(t, r.IsRunning())
			assert.Nil(t, r.i2pcontrolServer, "nothing may start after the stop")
			assert.NoError(t, r.Close())
		})
	}
}

func TestRouterStart_CancelledBefore(t *testing.T) {
	r, err := CreateRouter(createTestRouterConfig(t.TempDir()))
	require.NoError(t, err)
	defer r.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	assert.ErrorIs(t, r.StartWithContext(ctx), ErrStartInterrupted)
	assert.Nil(t, r.Stopped(), "the run must not have begun")
}

// A failed start used to leave its mainloop goroutine waiting for itself.
func TestRouterStart_FailureEndsRun(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer taken.Close()
	cfg := createTestRouterConfig(t.TempDir())
	cfg.I2CP = &config.I2CPConfig{Enabled: true, Network: "tcp", Address: taken.Addr().String(), MaxSessions: 10}
	r, err := CreateRouter(cfg)
	require.NoError(t, err)
	defer r.Close()

	err = r.Start()
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrStartInterrupted)
	assert.False(t, r.IsRunning())

	joined := make(chan struct{})
	go func() {
		r.Wait()
		close(joined)
	}()
	select {
	case <-joined:
	case <-time.After(10 * time.Second):
		assert.Fail(t, "goroutines of the failed start are still running")
	}
}

// TestRouterStart_InterruptedAtRandomMoments stops routers all over their
// start. Every second one must then start again.
func TestRouterStart_InterruptedAtRandomMoments(t *testing.T) {
	newRouter := func() *Router {
		cfg := createTestRouterConfig(t.TempDir())
		cfg.I2CP = &config.I2CPConfig{Enabled: true, Network: "tcp", Address: "127.0.0.1:0", MaxSessions: 10}
		cfg.I2PControl = &config.I2PControlConfig{Enabled: true, Address: "127.0.0.1:0", Password: "test"}
		r, err := CreateRouter(cfg)
		require.NoError(t, err)
		return r
	}

	r := newRouter()
	begin := time.Now()
	require.NoError(t, r.Start())
	startTime := time.Since(begin)
	r.Stop()
	require.NoError(t, r.Close())
	before := settledGoroutines(0)

	for i := range 10 {
		r := newRouter()
		ctx, cancel := context.WithCancel(context.Background())
		started := make(chan error, 1)
		go func() { started <- r.StartWithContext(ctx) }()
		time.Sleep(time.Duration(rand.Int63n(int64(startTime) * 5 / 4)))
		if i%3 != 0 {
			cancel()
		}
		if i%3 != 1 {
			r.Stop()
		}
		// Without cancel, a Stop that came before the start does not count.
		cancel()
		if err := requireStartResult(t, started); err != nil {
			require.ErrorIs(t, err, ErrStartInterrupted)
			require.False(t, r.IsRunning())
		}
		r.Stop()

		if i%2 == 0 {
			require.NoError(t, r.Start(), "start after an interrupted start")
			require.True(t, r.IsRunning())
			r.Stop()
		}
		require.NoError(t, r.Close())
	}
	assert.LessOrEqual(t, settledGoroutines(before), before, "goroutines left behind")
}

// settledGoroutines returns the number of goroutines once it is down to target
// or no longer falls.
func settledGoroutines(target int) int {
	count := runtime.NumGoroutine()
	for unchanged := 0; count > target && unchanged < 30; unchanged++ {
		time.Sleep(100 * time.Millisecond)
		if now := runtime.NumGoroutine(); now != count {
			count, unchanged = now, 0
		}
	}
	return count
}
