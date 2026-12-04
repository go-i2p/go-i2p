// Tests for UpdateLocalRouterInfo on a bound SSU2 transport.
//
// Regression coverage for the "Wrong static key in SessionConfirmed" failure on
// the go-i2p <-> i2pd testnet. The transport is constructed with a RouterInfo
// snapshot that predates the SSU2 address being added to the router's published
// RouterInfo, so without an explicit refresh it embeds a stale NTCP2-only RI in
// every outbound SessionConfirmed. i2pd reads the expected static key from the
// SSU2 address of the RouterInfo *in that message*; with no SSU2 address present
// it logs "Wrong static key in SessionConfirmed" and drops the session even
// though the Noise-authenticated key is correct.
//
// These tests pin that UpdateLocalRouterInfo swaps in the current dual-address
// RouterInfo, that attachLocalRouterInfo then serializes that RI (not the
// 1-address one), and that a RouterInfo whose SSU2 `s=` does not match the live
// static key is rejected.

package ssu2

import (
	"testing"
	"time"

	i2pbase64 "github.com/go-i2p/common/base64"
	"github.com/go-i2p/common/router_address"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/common/signature"
	"github.com/go-i2p/crypto/ed25519"
	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/curve25519"
)

// newBoundTransportWithSigningKey builds a bound SSU2 transport from a freshly
// signed NTCP2-only RouterInfo and returns both the transport and the Ed25519
// signing key that signed it, so the test can re-sign a published copy the way
// reSignAndVerifyRouterInfo does in production.
func newBoundTransportWithSigningKey(t *testing.T) (*SSU2Transport, router_info.RouterInfo, *ed25519.Ed25519PrivateKey) {
	t.Helper()

	identity, signingKey := testutil.CreateSignedTestRouterInfoAndKey(t, map[string]string{}, nil)
	require.NotNil(t, identity)

	cfg, err := NewConfig("127.0.0.1:0")
	require.NoError(t, err)
	cfg.WorkingDir = t.TempDir()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 0xA0)
	}

	transport, err := NewSSU2Transport(*identity, cfg, &testKeystore{keyData: key})
	require.NoError(t, err)
	require.NotNil(t, transport.listener)

	return transport, *identity, signingKey
}

// ssu2AddressWithStaticKey builds an SSU2 RouterAddress whose "s=" is the public
// key derived from staticPriv, mirroring addStaticKeyOption.
func ssu2AddressWithStaticKey(t *testing.T, staticPriv []byte) *router_address.RouterAddress {
	t.Helper()
	pub, err := curve25519.X25519(staticPriv, curve25519.Basepoint)
	require.NoError(t, err)
	addr, err := router_address.NewRouterAddress(3, time.Now().Add(24*time.Hour), "SSU2", map[string]string{
		"host": "203.0.111.7",
		"port": "7654",
		"v":    "2",
		"s":    i2pbase64.EncodeToString(pub),
		"i":    i2pbase64.EncodeToString(make([]byte, 32)),
	})
	require.NoError(t, err)
	return addr
}

// hasTransportStyle reports whether ri carries at least one address of the given style.
func hasTransportStyle(t *testing.T, ri router_info.RouterInfo, style string) bool {
	t.Helper()
	for _, addr := range ri.RouterAddresses() {
		s, err := addr.TransportStyle().Data()
		require.NoError(t, err)
		if s == style {
			return true
		}
	}
	return false
}

// TestUpdateLocalRouterInfo_SwapsInDualAddressRI is the core regression test:
// after the router adds the SSU2 address and re-signs, the transport must hold a
// RouterInfo with both the NTCP2 and SSU2 addresses, and attachLocalRouterInfo
// must serialize that dual-address RI rather than the stale 1-address one.
func TestUpdateLocalRouterInfo_SwapsInDualAddressRI(t *testing.T) {
	transport, staleRI, signingKey := newBoundTransportWithSigningKey(t) // NTCP2-only, like buildSSU2Transport sees
	defer transport.Close()

	// Precondition: the transport started with the stale 1-address RI.
	initial := transport.LocalRouterInfo()
	require.Equal(t, 1, initial.RouterAddressCount())
	require.False(t, hasTransportStyle(t, initial, "SSU2"))

	// The published/flooded RI: the stale RI plus the SSU2 address, re-signed
	// (mirrors publishSSU2Address -> reSignAndVerifyRouterInfo).
	published := staleRI
	require.NoError(t, published.AddAddress(ssu2AddressWithStaticKey(t, transport.config.Load().SSU2Config.StaticKey)))
	require.NoError(t, published.ReSign(time.Now().Round(time.Second), signingKey, signature.SIGNATURE_TYPE_EDDSA_SHA512_ED25519))
	require.Equal(t, 2, published.RouterAddressCount())

	transport.UpdateLocalRouterInfo(published)

	got := transport.LocalRouterInfo()
	assert.Equal(t, 2, got.RouterAddressCount(), "transport must now hold the dual-address RI")
	assert.True(t, hasTransportStyle(t, got, "NTCP2"), "NTCP2 address must still be present")
	assert.True(t, hasTransportStyle(t, got, "SSU2"), "SSU2 address must now be present")

	// attachLocalRouterInfo must serialize the dual-address RI: its length must
	// match the published RI's bytes, not the stale 1-address RI's bytes.
	dialConfig, err := transport.createBaseDialConfig()
	require.NoError(t, err)
	require.NotEmpty(t, dialConfig.LocalRouterInfo, "SessionConfirmed must carry a RouterInfo")

	publishedBytes, err := published.Bytes()
	require.NoError(t, err)
	staleBytes, err := staleRI.Bytes()
	require.NoError(t, err)

	assert.Equal(t, publishedBytes, dialConfig.LocalRouterInfo,
		"SessionConfirmed must carry the published dual-address RI bytes")
	assert.Equal(t, len(publishedBytes), len(dialConfig.LocalRouterInfo),
		"SessionConfirmed RouterInfo length must match the published dual-address RI")
	assert.NotEqual(t, len(staleBytes), len(dialConfig.LocalRouterInfo),
		"SessionConfirmed RouterInfo must not be the stale 1-address RI")
}

// TestUpdateLocalRouterInfo_RejectsStaticKeyMismatch pins the guard: a RouterInfo
// whose SSU2 `s=` does not match the live static key must be rejected, leaving
// the previous RouterInfo in place, because every subsequent handshake would
// otherwise be closed by the peer.
func TestUpdateLocalRouterInfo_RejectsStaticKeyMismatch(t *testing.T) {
	transport, staleRI := newBoundSSU2Transport(t)
	defer transport.Close()

	before := transport.LocalRouterInfo()

	// An SSU2 address advertising a different (all-zero) static key.
	addr, err := router_address.NewRouterAddress(3, time.Now().Add(24*time.Hour), "SSU2", map[string]string{
		"host": "203.0.111.8",
		"port": "7655",
		"v":    "2",
		"s":    i2pbase64.EncodeToString(make([]byte, 32)),
		"i":    i2pbase64.EncodeToString(make([]byte, 32)),
	})
	require.NoError(t, err)

	mismatched := staleRI
	require.NoError(t, mismatched.AddAddress(addr))

	transport.UpdateLocalRouterInfo(mismatched)

	after := transport.LocalRouterInfo()
	assert.Equal(t, before.RouterAddressCount(), after.RouterAddressCount(),
		"a mismatched RouterInfo must not replace the live identity")
}
