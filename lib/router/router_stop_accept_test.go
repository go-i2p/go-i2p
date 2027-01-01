// Tests that a stop ends the wait for inbound connections at once.

package router

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRouterStop_WakesAccept(t *testing.T) {
	r, err := CreateRouter(createTestRouterConfig(t.TempDir()))
	require.NoError(t, err)
	defer r.Close()
	for range 2 {
		require.NoError(t, r.Start())
		time.Sleep(100 * time.Millisecond) // until it waits for connections

		stopping := time.Now()
		r.Stop()
		assert.Less(t, time.Since(stopping), 2*time.Second)
	}
}
