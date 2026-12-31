// Tests that a stopping publisher does not wait for unfinished publishes.

package netdb

import (
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lateDialer finishes connecting when released.
type lateDialer struct {
	release  chan struct{}
	released chan struct{}
	session  *mockTransportSession
}

func (d *lateDialer) GetSession(router_info.RouterInfo) (I2NPSender, error) {
	<-d.release
	return d.session, nil
}

func (d *lateDialer) ReleaseSession() { close(d.released) }

func TestPublisherStop_DoesNotWaitForPublishes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		storeType byte
	}{
		{"waiting for a tunnel", i2np.DatabaseStoreTypeLeaseSet2},
		{"connecting to a floodfill", i2np.DatabaseStoreTypeRouterInfo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dialer := &lateDialer{
				release:  make(chan struct{}),
				released: make(chan struct{}),
				session:  newMockTransportSession(),
			}
			pool := tunnel.NewTunnelPool(&mockPeerSelector{})
			publisher := NewPublisher(newMockNetDB(), pool, dialer, nil, DefaultPublisherConfig())
			floodfills := []router_info.RouterInfo{createValidRouterInfo(t)}

			publisher.wg.Add(1)
			go func() {
				defer publisher.wg.Done()
				_ = publisher.sendDatabaseStoreMessages(common.Hash{1}, []byte("data"), tc.storeType, floodfills)
			}()
			time.Sleep(50 * time.Millisecond)

			stopped := make(chan struct{})
			go func() {
				publisher.Stop()
				close(stopped)
			}()
			select {
			case <-stopped:
			case <-time.After(time.Second):
				assert.Fail(t, "Stop waited for the publish")
			}

			close(dialer.release)
			<-stopped
			if tc.storeType == i2np.DatabaseStoreTypeRouterInfo {
				select {
				case <-dialer.released:
				case <-time.After(5 * time.Second):
					require.Fail(t, "the connection was never released")
				}
			}
			assert.Empty(t, dialer.session.GetSentMessages(), "nothing may be sent after Stop")
		})
	}
}
