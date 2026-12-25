package transport

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/stretchr/testify/assert"
)

// mockTransportSlowDial takes a while to reach a peer and then keeps the session.
type mockTransportSlowDial struct {
	mockTransport
	dialErr   error
	connected atomic.Bool
	dials     atomic.Int32
}

func (m *mockTransportSlowDial) GetSession(router_info.RouterInfo) (TransportSession, error) {
	if m.connected.Load() {
		return &mockSession{}, nil
	}
	m.dials.Add(1)
	time.Sleep(50 * time.Millisecond)
	if m.dialErr != nil {
		return nil, m.dialErr
	}
	m.connected.Store(true)
	return &mockSession{}, nil
}

func (m *mockTransportSlowDial) HasSession(common.Hash) bool { return m.connected.Load() }

func getSessionsAtOnce(muxer *TransportMuxer, count int) (failed int32) {
	var wg sync.WaitGroup
	var failures atomic.Int32
	for range count {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := muxer.GetSession(router_info.RouterInfo{}); err != nil {
				failures.Add(1)
			}
		}()
	}
	wg.Wait()
	return failures.Load()
}

func TestGetSession_ConcurrentCallsShareOneDial(t *testing.T) {
	transport := &mockTransportSlowDial{}
	muxer := Mux(transport)
	defer muxer.Close()

	assert.Zero(t, getSessionsAtOnce(muxer, 10))
	assert.EqualValues(t, 1, transport.dials.Load())
	assert.Empty(t, muxer.dialing)
}

func TestGetSession_ConcurrentCallsShareOneFailure(t *testing.T) {
	transport := &mockTransportSlowDial{dialErr: errors.New("connection timed out")}
	muxer := Mux(transport)
	defer muxer.Close()

	assert.EqualValues(t, 10, getSessionsAtOnce(muxer, 10))
	assert.EqualValues(t, 1, transport.dials.Load())
	assert.Empty(t, muxer.dialing)
}
