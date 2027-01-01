package ssu2

import (
	"net"
	"strconv"
	"testing"
	"time"

	i2pbase64 "github.com/go-i2p/common/base64"
	"github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_address"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/go-i2p/go-i2p/lib/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type reportedSession struct {
	peer    data.Hash
	session transport.TransportSession
}

// newReportingTransport returns a listening transport and the sessions it reports.
func newReportingTransport(t *testing.T) (*SSU2Transport, chan reportedSession) {
	t.Helper()
	tr, _ := newBoundSSU2Transport(t)
	t.Cleanup(func() { _ = tr.Close() })
	reported := make(chan reportedSession, 16)
	tr.SetSessionHandler(func(peer data.Hash, session transport.TransportSession) {
		reported <- reportedSession{peer, session}
	})
	return tr, reported
}

// newPeerWithRouterInfo returns a transport that accepts connections and a RouterInfo for it.
func newPeerWithRouterInfo(t *testing.T) (*SSU2Transport, router_info.RouterInfo) {
	t.Helper()
	peer, _ := newBoundSSU2TransportWith(t, func(c *Config) { c.RequireRetry = false })
	t.Cleanup(func() { _ = peer.Close() })
	go peer.startInboundAcceptRunner()

	addr, err := net.ResolveUDPAddr("udp", transportUDPAddr(t, peer))
	require.NoError(t, err)
	ri := testutil.CreateSignedTestRouterInfo(t, nil, &testutil.RouterAddressConfig{
		Cost:       3,
		Expiration: time.Now().Add(24 * time.Hour),
		Transport:  "SSU2",
		Options: map[string]string{
			"host": addr.IP.String(),
			"port": strconv.Itoa(addr.Port),
			"v":    "2",
			"s":    i2pbase64.EncodeToString(deriveSSU2PublicKey(peer.config.Load().SSU2Config.StaticKey)),
			"i":    i2pbase64.EncodeToString(peer.GetIntroKey()),
		},
	})
	return peer, *ri
}

func requireReported(t *testing.T, tr *SSU2Transport, reported chan reportedSession, ri router_info.RouterInfo) {
	t.Helper()
	peer, err := ri.IdentHash()
	require.NoError(t, err)
	select {
	case got := <-reported:
		assert.Equal(t, peer, got.peer)
		assert.Same(t, tr.findSessionByHash(peer), got.session)
	case <-time.After(10 * time.Second):
		t.Fatal("session was not reported")
	}
	assert.Empty(t, reported, "a session should be reported once")
}

// TestSessionHandler_NATDetection verifies that the session NAT detection opens
// to Bob is reported.
func TestSessionHandler_NATDetection(t *testing.T) {
	tr, reported := newReportingTransport(t)
	_, bob := newPeerWithRouterInfo(t)
	_, charlie := newPeerWithRouterInfo(t)

	tr.StartNATDetection([]router_info.RouterInfo{bob, charlie}, nil)
	requireReported(t, tr, reported, bob)
}

// TestSessionHandler_Introducer verifies that the session to an introducer is
// reported, also if the peer behind it can't be reached.
func TestSessionHandler_Introducer(t *testing.T) {
	tr, reported := newReportingTransport(t)
	_, bob := newPeerWithRouterInfo(t)
	bobHash, err := bob.IdentHash()
	require.NoError(t, err)
	charlie := testutil.CreateSignedTestRouterInfo(t, nil, &testutil.RouterAddressConfig{
		Cost:       3,
		Expiration: time.Now().Add(24 * time.Hour),
		Transport:  "SSU2",
		Options: map[string]string{
			router_address.INTRODUCER_HASH_PREFIX + "0": i2pbase64.EncodeToString(bobHash[:]),
			router_address.INTRODUCER_TAG_PREFIX + "0":  "1111",
		},
	})
	cfg := *tr.config.Load()
	cfg.RouterLookupFunc = func(data.Hash) (router_info.RouterInfo, error) { return bob, nil }
	tr.config.Store(&cfg)

	go func() { _, _ = tr.GetSession(*charlie) }()
	requireReported(t, tr, reported, bob)
}

// TestSessionHandler_PromotedInbound verifies that an inbound connection that
// is used before Accept delivers it is reported.
func TestSessionHandler_PromotedInbound(t *testing.T) {
	tr, reported := newReportingTransport(t)
	peer := genRouterHash(t)
	require.NoError(t, tr.checkSessionLimit())
	require.True(t, tr.sessionRegistry.TrackInboundConnection(net.Conn(newUnestablishedSSU2Conn(t, "127.0.0.1:9001")), peer))

	session := tr.findSessionByHash(peer)
	require.NotNil(t, session)
	require.Len(t, reported, 1)
	assert.Equal(t, reportedSession{peer, session}, <-reported)
}
