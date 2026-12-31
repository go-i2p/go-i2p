package transport

import (
	"errors"
	"testing"
	"time"

	"github.com/go-i2p/common/router_info"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setLastReceived pretends that sessions last received data that long ago.
func setLastReceived(t *testing.T, ago time.Duration) {
	t.Helper()
	before := lastReceived.Load()
	t.Cleanup(func() { lastReceived.Store(before) })
	lastReceived.Store(time.Now().Add(-ago).UnixNano())
}

func TestGetSession_RetriesSoonAfterOwnOutage(t *testing.T) {
	transport := &mockTransportDial{dialErr: errors.New("connection timed out")}
	muxer := Mux(transport)
	defer muxer.Close()

	setLastReceived(t, ownOutageSilence+time.Second)
	for i := range 4 {
		_, err := muxer.GetSession(router_info.RouterInfo{})
		require.ErrorIs(t, err, ErrNoTransportAvailable)
		require.Equal(t, i+1, transport.dials)

		_, err = muxer.GetSession(router_info.RouterInfo{})
		require.ErrorIs(t, err, ErrNoTransportAvailable)
		require.Equal(t, i+1, transport.dials, "dialed again at once")
		agePeerFailures(muxer, ownOutageRetry)
	}

	setLastReceived(t, 0)
	assert.Equal(t, peerCooldown, muxer.recordPeerFailure([32]byte{}, true),
		"the outage must not count as failures of the peer")
}

type countingNotifier struct {
	PeerConnNotifier
	attempts, failures, successes int
}

func (n *countingNotifier) RecordTransportAttempt([32]byte, string)         { n.attempts++ }
func (n *countingNotifier) RecordTransportFailure([32]byte, string, string) { n.failures++ }
func (n *countingNotifier) RecordTransportSuccess([32]byte, string, int64)  { n.successes++ }

func TestIgnoreOwnOutages(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ago   time.Duration
		blame int
	}{
		{"network up", time.Second, 1},
		{"own network down", ownOutageSilence + time.Second, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setLastReceived(t, tc.ago)
			counter := &countingNotifier{}
			notifier := IgnoreOwnOutages(counter)

			notifier.RecordTransportAttempt([32]byte{1}, "ntcp2")
			notifier.RecordTransportFailure([32]byte{1}, "ntcp2", "i/o timeout")
			notifier.RecordTransportSuccess([32]byte{1}, "ntcp2", 5)

			assert.Equal(t, tc.blame, counter.attempts)
			assert.Equal(t, tc.blame, counter.failures)
			assert.Equal(t, 1, counter.successes)
		})
	}
}

func TestSessionCore_ReceivingEndsOwnOutage(t *testing.T) {
	setLastReceived(t, ownOutageSilence+time.Second)
	require.True(t, ownNetworkDown())
	(&SessionCore{}).AddToBytesReceived(1)
	assert.False(t, ownNetworkDown())
}
