// Tests that a router with open connections can be stopped and closed.

package router

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2np"
	ntcp "github.com/go-i2p/go-i2p/lib/transport/ntcp2"
	"github.com/go-i2p/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// watchedSession tells when the router waits for its next message.
type watchedSession struct {
	*ntcp.NTCP2Session
	reading chan struct{}
	once    sync.Once
}

func (s *watchedSession) ReadNextI2NP() (i2np.Message, error) {
	s.once.Do(func() { close(s.reading) })
	return s.NTCP2Session.ReadNextI2NP()
}

// startRouterWithSession starts a router with one open session. Like one that
// a transport dialed, the session does not end with the router's context.
func startRouterWithSession(t *testing.T) (*Router, *watchedSession) {
	t.Helper()
	r, err := CreateRouter(createTestRouterConfig(t.TempDir()))
	require.NoError(t, err)
	require.NoError(t, r.Start())

	local, peer := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	session := &watchedSession{
		NTCP2Session: ntcp.NewNTCP2Session(local, context.Background(), logger.WithField("test", t.Name())),
		reading:      make(chan struct{}),
	}
	t.Cleanup(func() {
		session.Close()
		peer.Close()
	})
	r.registerTypedSession(common.Hash{1}, session, "NTCP2", nil)
	<-session.reading
	return r, session
}

func TestRouterStop_WithOpenSession(t *testing.T) {
	for name, stop := range map[string]func(t *testing.T, r *Router){
		"Close": func(*testing.T, *Router) {},
		"Stop":  func(_ *testing.T, r *Router) { r.Stop(); r.Stop() },
		"StopWithContext": func(t *testing.T, r *Router) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			assert.NoError(t, r.StopWithContext(ctx))
		},
		"several at once": func(_ *testing.T, r *Router) {
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(r.Stop)
			}
			wg.Wait()
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, session := startRouterWithSession(t)
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				stop(t, r)
				assert.NoError(t, r.Close())
			}()
			select {
			case <-ended:
			case <-time.After(20 * time.Second):
				require.Fail(t, "router waits for a session that only Close ends")
			}

			assert.False(t, session.IsAlive())
			_, reading := r.sessionReaders.Load(session)
			assert.False(t, reading, "the session reader must have ended")
			_, err := r.GetSessionByHash(common.Hash{1})
			assert.Error(t, err, "no session may be opened after Close")
		})
	}
}
