package transport

// spec_compliance_test.go — I2P specification compliance tests for the transport layer.
//
// These tests verify that the lib/transport package correctly implements the
// transport abstraction layer as defined in transport.rst. Each test group maps
// to a specific audit checklist item in Section 7 of AUDIT.md.
//
// Spec reference: https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/ntcp2.rst

import (
	"errors"
	"net"
	"sync"
	"testing"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTransportMuxer_TriesTransportsInOrder verifies that GetSession attempts
// transports in the order they were registered (NTCP2 first by convention).
func TestTransportMuxer_TriesTransportsInOrder(t *testing.T) {
	var callOrder []string
	mu := &sync.Mutex{}

	// Register transports in priority order: NTCP2 (first), then a hypothetical second
	ntcp2Mock := &mockTransportWithOrder{
		name:       "NTCP2",
		compatible: true,
		callOrder:  &callOrder,
		mu:         mu,
	}
	otherMock := &mockTransportWithOrder{
		name:       "SSU2",
		compatible: true,
		callOrder:  &callOrder,
		mu:         mu,
	}

	muxer := Mux(ntcp2Mock, otherMock)
	muxer.MaxConnections = 100
	defer muxer.Close()

	_, err := muxer.GetSession(router_info.RouterInfo{})
	require.NoError(t, err)

	// NTCP2 should be checked first, and since it's compatible, it should be used
	mu.Lock()
	defer mu.Unlock()
	require.GreaterOrEqual(t, len(callOrder), 1, "At least one transport should be checked")
	assert.Equal(t, "NTCP2", callOrder[0],
		"NTCP2 transport must be checked first (first registered = highest priority)")
}

// TestTransportMuxer_FallsBackOnFailure verifies that when the first transport
// fails GetSession, the muxer falls back to the next compatible transport.
func TestTransportMuxer_FallsBackOnFailure(t *testing.T) {
	var callOrder []string
	mu := &sync.Mutex{}

	// First transport is compatible but fails session creation
	failingTransport := &mockTransportFallback{
		name:         "NTCP2",
		compatible:   true,
		sessionError: errors.New("connection refused"),
		callOrder:    &callOrder,
		mu:           mu,
	}
	// Second transport succeeds
	workingTransport := &mockTransportFallback{
		name:         "SSU2",
		compatible:   true,
		sessionError: nil,
		callOrder:    &callOrder,
		mu:           mu,
	}

	muxer := Mux(failingTransport, workingTransport)
	muxer.MaxConnections = 100
	defer muxer.Close()

	session, err := muxer.GetSession(router_info.RouterInfo{})
	require.NoError(t, err, "Should fall back to working transport")
	require.NotNil(t, session, "Session should not be nil on fallback")

	mu.Lock()
	defer mu.Unlock()
	// Both transports should have been tried
	assert.Contains(t, callOrder, "NTCP2-Compatible",
		"NTCP2 should be checked first")
	assert.Contains(t, callOrder, "SSU2-Compatible",
		"SSU2 should be tried after NTCP2 fails")
}

// TestTransportMuxer_NTCP2FirstByConvention verifies that the Mux() constructor
// preserves transport ordering, ensuring NTCP2 can be registered first.
func TestTransportMuxer_NTCP2FirstByConvention(t *testing.T) {
	ntcp2 := &mockTransportNamed{name: "NTCP2"}
	ssu2 := &mockTransportNamed{name: "SSU2"}
	other := &mockTransportNamed{name: "Other"}

	muxer := Mux(ntcp2, ssu2, other)
	defer muxer.Close()

	transports := muxer.GetTransports()
	require.Len(t, transports, 3, "Muxer should contain all 3 transports")

	// Verify order is preserved
	assert.Equal(t, "NTCP2", transports[0].Name(), "First transport must be NTCP2")
	assert.Equal(t, "SSU2", transports[1].Name(), "Second transport must be SSU2")
	assert.Equal(t, "Other", transports[2].Name(), "Third transport must be Other")
}

// TestTransportMuxer_CompatibleDelegates verifies that the muxer's Compatible
// method delegates to individual transports in order and returns true as soon
// as any transport reports compatibility.
func TestTransportMuxer_CompatibleDelegates(t *testing.T) {
	incompatible := &mockTransportCompat{compatible: false, name: "NTCP2"}
	compatible := &mockTransportCompat{compatible: true, name: "SSU2"}

	muxer := Mux(incompatible, compatible)
	defer muxer.Close()

	result := muxer.Compatible(router_info.RouterInfo{})
	assert.True(t, result, "Muxer should be compatible if any transport is compatible")
}

// TestTransportMuxer_IncompatibleAllFails verifies that Compatible returns false
// when no transport can handle the peer.
func TestTransportMuxer_IncompatibleAllFails(t *testing.T) {
	t1 := &mockTransportCompat{compatible: false, name: "NTCP2"}
	t2 := &mockTransportCompat{compatible: false, name: "SSU2"}

	muxer := Mux(t1, t2)
	defer muxer.Close()

	result := muxer.Compatible(router_info.RouterInfo{})
	assert.False(t, result, "Muxer should be incompatible if all transports are incompatible")
}

// TestTransportMuxer_GetSessionReturnsErrNoTransport verifies that GetSession
// returns ErrNoTransportAvailable when no transport is compatible with the peer.
func TestTransportMuxer_GetSessionReturnsErrNoTransport(t *testing.T) {
	incompatible := &mockTransportCompat{compatible: false, name: "NTCP2"}

	muxer := Mux(incompatible)
	muxer.MaxConnections = 100
	defer muxer.Close()

	_, err := muxer.GetSession(router_info.RouterInfo{})
	assert.ErrorIs(t, err, ErrNoTransportAvailable,
		"GetSession must return ErrNoTransportAvailable when no transport is compatible")
}

// =============================================================================
// Audit Item: RouterAddress matching
// Transport selection must match on `transport_style` field of RouterAddress
// =============================================================================

func TestTransportMuxer_SkipsIncompatibleTransports(t *testing.T) {
	var callOrder []string
	mu := &sync.Mutex{}

	// NTCP2 is NOT compatible with this peer (e.g., peer only has SSU2 addresses)
	ntcp2Mock := &mockTransportFallback{
		name:       "NTCP2",
		compatible: false,
		callOrder:  &callOrder,
		mu:         mu,
	}
	// SSU2 IS compatible
	ssu2Mock := &mockTransportFallback{
		name:       "SSU2",
		compatible: true,
		callOrder:  &callOrder,
		mu:         mu,
	}

	muxer := Mux(ntcp2Mock, ssu2Mock)
	muxer.MaxConnections = 100
	defer muxer.Close()

	session, err := muxer.GetSession(router_info.RouterInfo{})
	require.NoError(t, err)
	require.NotNil(t, session)

	mu.Lock()
	defer mu.Unlock()

	// NTCP2 should be checked but skipped, SSU2 should be used
	assert.Contains(t, callOrder, "NTCP2-Compatible",
		"NTCP2 should be checked for compatibility")
	assert.Contains(t, callOrder, "SSU2-Compatible",
		"SSU2 should be checked after NTCP2 is incompatible")
	assert.Contains(t, callOrder, "SSU2-GetSession",
		"SSU2 should be used for session when NTCP2 is incompatible")
	assert.NotContains(t, callOrder, "NTCP2-GetSession",
		"NTCP2 should NOT attempt GetSession when incompatible")
}

// TestTransportMuxer_EmptyName checks the label before transports are registered.
func TestTransportMuxer_EmptyName(t *testing.T) {
	assert.Equal(t, "Muxed Transport: (none)", (&TransportMuxer{}).Name())
}

// mockTransportFallback implements Transport with configurable compatibility
// and session creation behavior, plus call order tracking.
type mockTransportFallback struct {
	name         string
	compatible   bool
	sessionError error
	callOrder    *[]string
	mu           *sync.Mutex
}

func (m *mockTransportFallback) Accept() (net.Conn, error) {
	return nil, errors.New("not implemented")
}

func (m *mockTransportFallback) Addr() net.Addr { return nil }

func (m *mockTransportFallback) SetIdentity(ident router_info.RouterInfo) error { return nil }

func (m *mockTransportFallback) GetSession(routerInfo router_info.RouterInfo) (TransportSession, error) {
	m.mu.Lock()
	*m.callOrder = append(*m.callOrder, m.name+"-GetSession")
	m.mu.Unlock()
	if m.sessionError != nil {
		return nil, m.sessionError
	}
	return &mockSession{}, nil
}

func (m *mockTransportFallback) Compatible(routerInfo router_info.RouterInfo) bool {
	m.mu.Lock()
	*m.callOrder = append(*m.callOrder, m.name+"-Compatible")
	m.mu.Unlock()
	return m.compatible
}

func (m *mockTransportFallback) HasSession(peerHash common.Hash) bool { return false }

func (m *mockTransportFallback) Close() error { return nil }

func (m *mockTransportFallback) Name() string { return m.name }

// mockTransportNamed is a minimal Transport mock that only provides a name.
type mockTransportNamed struct {
	name string
}

func (m *mockTransportNamed) Accept() (net.Conn, error)                      { return nil, nil }
func (m *mockTransportNamed) Addr() net.Addr                                 { return nil }
func (m *mockTransportNamed) SetIdentity(ident router_info.RouterInfo) error { return nil }
func (m *mockTransportNamed) GetSession(ri router_info.RouterInfo) (TransportSession, error) {
	return nil, nil
}
func (m *mockTransportNamed) Compatible(ri router_info.RouterInfo) bool { return false }
func (m *mockTransportNamed) HasSession(peerHash common.Hash) bool      { return false }
func (m *mockTransportNamed) Close() error                              { return nil }
func (m *mockTransportNamed) Name() string                              { return m.name }

// mockTransportCompat is a Transport mock with configurable compatibility.
type mockTransportCompat struct {
	name       string
	compatible bool
}

func (m *mockTransportCompat) Accept() (net.Conn, error)                      { return nil, nil }
func (m *mockTransportCompat) Addr() net.Addr                                 { return nil }
func (m *mockTransportCompat) SetIdentity(ident router_info.RouterInfo) error { return nil }
func (m *mockTransportCompat) GetSession(ri router_info.RouterInfo) (TransportSession, error) {
	return nil, nil
}
func (m *mockTransportCompat) Compatible(ri router_info.RouterInfo) bool { return m.compatible }
func (m *mockTransportCompat) HasSession(peerHash common.Hash) bool      { return false }
func (m *mockTransportCompat) Close() error                              { return nil }
func (m *mockTransportCompat) Name() string                              { return m.name }
