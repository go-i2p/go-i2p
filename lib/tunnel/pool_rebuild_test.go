package tunnel

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-i2p/common/data"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rebuildTestPool starts a pool of two tunnels and records when builds start.
func rebuildTestPool(t *testing.T, build func(p *Pool, n int) error) (*Pool, func() []time.Duration) {
	config := DefaultPoolConfig()
	config.MinTunnels, config.MaxTunnels = 2, 4
	config.BuildRetryDelay = 2 * time.Second
	pool := NewTunnelPoolWithConfig(&MockPeerSelector{}, config)

	start := time.Now()
	var mu sync.Mutex
	var started []time.Duration
	pool.SetTunnelBuilder(&callbackBuilder{callback: func(BuildTunnelRequest) (*BuildTunnelResult, error) {
		mu.Lock()
		started = append(started, time.Since(start))
		n := len(started)
		mu.Unlock()
		if err := build(pool, n); err != nil {
			return nil, err
		}
		pool.AddTunnel(&TunnelState{ID: TunnelID(n), Hops: []data.Hash{{byte(n)}}, State: TunnelBuilding, CreatedAt: time.Now()})
		return &BuildTunnelResult{TunnelID: TunnelID(n)}, nil
	}})
	require.NoError(t, pool.StartMaintenance())
	return pool, func() []time.Duration {
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		return append([]time.Duration(nil), started...)
	}
}

func setTunnelState(p *Pool, id TunnelID, state TunnelBuildState) {
	tunnel, _ := p.GetTunnel(id)
	tunnel.SetState(state)
}

func TestPoolRebuild_WaitsForReplyTunnel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		pool, started := rebuildTestPool(t, func(*Pool, int) error {
			if time.Since(start) < 21*time.Second {
				return ErrNoReplyTunnel
			}
			return nil
		})
		defer pool.Stop()

		time.Sleep(23 * time.Second)
		builds := started()
		assert.Len(t, builds, 13, "one attempt every 2 seconds, then two builds")
		assert.Equal(t, 22*time.Second, builds[len(builds)-1])
	})
}

func TestPoolRebuild_ReplacesRejectedBuild(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool, started := rebuildTestPool(t, func(*Pool, int) error { return nil })
		defer pool.Stop()

		require.Len(t, started(), 2)
		pool.config.BuildRetryDelay = time.Second
		time.Sleep(500 * time.Millisecond)
		setTunnelState(pool, 1, TunnelFailed)
		pool.RemoveTunnel(1)

		time.Sleep(time.Second)
		assert.Equal(t, []time.Duration{0, 0, time.Second}, started(), "the build still running is not replaced")
	})
}

func TestPoolRebuild_ReplacesUnansweredBuild(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool, started := rebuildTestPool(t, func(*Pool, int) error { return nil })
		defer pool.Stop()

		require.Len(t, started(), 2)
		setTunnelState(pool, 1, TunnelReady)
		time.Sleep(6 * time.Second)
		assert.Equal(t, []time.Duration{0, 0, 5 * time.Second}, started())

		setTunnelState(pool, 3, TunnelReady)
		time.Sleep(20 * time.Second)
		assert.Len(t, started(), 3, "no builds are started once the pool is full")
	})
}

func TestPoolRebuild_SecondSetTogether(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool, started := rebuildTestPool(t, func(_ *Pool, n int) error {
			if n == 1 {
				time.Sleep(200 * time.Millisecond)
			}
			return nil
		})
		defer pool.Stop()

		time.Sleep(3 * time.Second)
		second := time.Second
		assert.Equal(t, []time.Duration{0, second / 5, 2 * second, 2 * second}, started())
	})
}

func TestPoolRebuild_FirstTunnelsWaitLess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool, started := rebuildTestPool(t, func(*Pool, int) error { return nil })
		defer pool.Stop()

		time.Sleep(8 * time.Second)
		second := time.Second
		assert.Equal(t, []time.Duration{0, 0, 2 * second, 2 * second, 7 * second, 7 * second}, started())
	})
}

func TestPoolRebuild_ReplacesRemovedTunnel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool, started := rebuildTestPool(t, func(*Pool, int) error { return nil })
		defer pool.Stop()

		require.Len(t, started(), 2)
		setTunnelState(pool, 1, TunnelReady)
		setTunnelState(pool, 2, TunnelReady)
		time.Sleep(10 * time.Second)
		pool.RemoveTunnel(1)
		assert.Equal(t, []time.Duration{0, 0, 10 * time.Second}, started())
	})
}

func TestPoolBuild_SlowDialDoesNotHoldUpOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool, started := rebuildTestPool(t, func(p *Pool, n int) error {
			if n == 1 {
				p.AddTunnel(&TunnelState{ID: 1, State: TunnelBuilding, CreatedAt: time.Now()})
				time.Sleep(20 * time.Second)
			}
			return nil
		})
		defer pool.Stop()

		time.Sleep(1500 * time.Millisecond)
		setTunnelState(pool, 2, TunnelReady)
		time.Sleep(8 * time.Second)
		assert.Equal(t, []time.Duration{0, time.Second, 5 * time.Second}, started(),
			"the stuck build is replaced like an unanswered one")
		time.Sleep(12 * time.Second)
	})
}

func TestPoolRebuild_BacksOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool, started := rebuildTestPool(t, func(*Pool, int) error { return assert.AnError })
		defer pool.Stop()

		time.Sleep(29 * time.Second)
		var batches []time.Duration
		for _, at := range started() {
			if len(batches) == 0 || batches[len(batches)-1] != at {
				batches = append(batches, at)
			}
		}
		assert.Equal(t, []time.Duration{0, 4 * time.Second, 12 * time.Second, 28 * time.Second}, batches)
	})
}
