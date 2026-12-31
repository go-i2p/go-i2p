package ssu2

import (
	"crypto/rand"
	"net"
	"strconv"
	"testing"
	"time"

	i2pbase64 "github.com/go-i2p/common/base64"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newSilentPeer returns a socket that never answers and a RouterInfo for it.
func newSilentPeer(t *testing.T) (*net.UDPConn, router_info.RouterInfo) {
	t.Helper()
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = socket.Close() })

	_, static := genKey(t)
	intro := make([]byte, introKeySize)
	_, err = rand.Read(intro)
	require.NoError(t, err)
	ri := testutil.CreateSignedTestRouterInfo(t, nil, &testutil.RouterAddressConfig{
		Cost:       3,
		Expiration: time.Now().Add(24 * time.Hour),
		Transport:  "SSU2",
		Options: map[string]string{
			"host": "127.0.0.1",
			"port": strconv.Itoa(socket.LocalAddr().(*net.UDPAddr).Port),
			"v":    "2",
			"s":    i2pbase64.EncodeToString(static),
			"i":    i2pbase64.EncodeToString(intro),
		},
	})
	return socket, *ri
}

// waitForDial returns once the first packet of a dial has reached the peer.
func waitForDial(t *testing.T, peer *net.UDPConn) {
	t.Helper()
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(10*time.Second)))
	_, _, err := peer.ReadFromUDP(make([]byte, 2048))
	require.NoError(t, err)
}

// TestClose_EndsDial verifies that Close ends a dial to a silent peer and that
// the peer is not blamed for it.
func TestClose_EndsDial(t *testing.T) {
	tr, _ := newBoundSSU2Transport(t)
	n := &testPeerConnNotifier{}
	tr.SetPeerConnNotifier(n)
	peer, ri := newSilentPeer(t)

	result := make(chan error, 1)
	go func() {
		_, err := tr.GetSession(ri)
		result <- err
	}()
	waitForDial(t, peer)
	require.NoError(t, tr.Close())

	require.ErrorIs(t, <-result, errTransportClosed)
	assert.Equal(t, 1, n.attempts)
	assert.Zero(t, n.failures)
	assert.Zero(t, tr.GetSessionCount())
}

// TestClose_DuringNATDetection verifies that Close ends the dial that NAT
// detection waits for, and does not count it as a failure.
func TestClose_DuringNATDetection(t *testing.T) {
	tr, _ := newBoundSSU2Transport(t)
	n := &testPeerConnNotifier{}
	tr.SetPeerConnNotifier(n)
	bob, bobRI := newSilentPeer(t)
	_, charlieRI := newSilentPeer(t)

	tr.StartNATDetection([]router_info.RouterInfo{bobRI, charlieRI}, nil)
	waitForDial(t, bob)
	require.NoError(t, tr.Close())

	assert.Equal(t, 1, n.attempts)
	assert.Zero(t, n.failures)
	assert.Zero(t, tr.GetSessionCount())
}

// TestRegisterOrReuseSession_AfterClose verifies that a dial that finishes while
// the transport closes leaves no session behind.
func TestRegisterOrReuseSession_AfterClose(t *testing.T) {
	tr, _ := newBoundSSU2Transport(t)
	require.NoError(t, tr.Close())
	require.NoError(t, tr.checkSessionLimit())
	hash := genRouterHash(t)

	session, slotUsed, err := tr.registerOrReuseSession(newUnestablishedSSU2Conn(t, "127.0.0.1:9001"), hash)

	require.ErrorIs(t, err, errTransportClosed)
	assert.Nil(t, session)
	assert.True(t, slotUsed, "the session has already released the slot")
	assert.False(t, tr.HasSession(hash))
	assert.Zero(t, tr.GetSessionCount())
}
