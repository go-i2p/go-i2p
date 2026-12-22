//go:build i2pd_repro

// ssu2_i2pd_repro_test.go drives a real-i2pd SSU2 handshake from go-noise's
// production dial path (DialSSU2ViaListener) and asserts the initiator receives
// the responder's packet-0 ACK (PeerDataReceived). This is the empirical oracle
// for the data-phase deadlock: against a live i2pd the handshake reaches
// SessionConfirmed but the initiator never sees a data-phase packet, so the
// dataPhaseDeadline watchdog fires.
//
// Run against a live i2pd (netid 5, SSU2 published on 127.0.0.1:4567) with:
//
//	I2PD_RI_FILE=/tmp/i2pd-repro/router.info \
//	go test -tags i2pd_repro ./lib/transport/ssu2/ -run TestSSU2I2pdRepro -v
package ssu2

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	i2pbase64 "github.com/go-i2p/common/base64"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/testutil"
	ssu2noise "github.com/go-i2p/go-noise/ssu2"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/curve25519"
)

func randRead(b []byte) (int, error) { return rand.Read(b) }

// buildSSU2RouterInfoForTestNetID is buildSSU2RouterInfoForTest with an explicit
// netId option, so the initiator's embedded RouterInfo matches the testnet's
// netId. The default fixture uses netId=2, which a netid-5 i2pd rejects.
func buildSSU2RouterInfoForTestNetID(t *testing.T, staticPrivKey []byte, addr string, port int, introKey []byte, netID string) []byte {
	t.Helper()
	pub, err := curve25519.X25519(staticPrivKey, curve25519.Basepoint)
	require.NoError(t, err, "failed to derive public key")
	ssu2Options := map[string]string{
		"host": addr,
		"port": fmt.Sprintf("%d", port),
		"v":    "2",
		"s":    i2pbase64.EncodeToString(pub),
		"i":    i2pbase64.EncodeToString(introKey),
	}
	addrCfg := &testutil.RouterAddressConfig{
		Cost:       3,
		Expiration: time.Now().Add(24 * time.Hour),
		Transport:  "SSU2",
		Options:    ssu2Options,
	}
	ri := testutil.CreateSignedTestRouterInfo(t, map[string]string{"netId": netID}, addrCfg)
	riBytes, err := ri.Bytes()
	require.NoError(t, err, "failed to serialize RouterInfo")
	return riBytes
}

func TestSSU2I2pdRepro(t *testing.T) {
	riFile := os.Getenv("I2PD_RI_FILE")
	if riFile == "" {
		t.Skip("set I2PD_RI_FILE to i2pd's router.info to run")
	}
	raw, err := os.ReadFile(riFile)
	require.NoError(t, err)
	peerRI, _, err := router_info.ReadRouterInfo(raw)
	require.NoError(t, err)

	peerHash, err := peerRI.IdentHash()
	require.NoError(t, err)
	remoteAddr, err := ExtractSSU2Addr(peerRI)
	require.NoError(t, err)
	remoteIntroKey, err := ExtractSSU2IntroKey(peerRI)
	require.NoError(t, err)

	var remoteStatic []byte
	for _, addr := range peerRI.RouterAddresses() {
		if !isSSU2Transport(addr) {
			continue
		}
		sk, err := addr.StaticKey()
		if err == nil {
			remoteStatic = sk[:]
			break
		}
	}
	require.NotEmpty(t, remoteStatic, "i2pd SSU2 address must carry a static key")
	t.Logf("dialing i2pd %s hash=%x static=%x intro=%x", remoteAddr, peerHash[:4], remoteStatic[:4], remoteIntroKey[:4])

	// Alice's identity + keys.
	alicePriv := make([]byte, 32)
	_, err = randRead(alicePriv)
	require.NoError(t, err)
	aliceIntroKey := make([]byte, 32)
	_, err = randRead(aliceIntroKey)
	require.NoError(t, err)

	// Alice's RouterInfo must carry netId=5 to match the testnet: i2pd rejects a
	// SessionConfirmed whose embedded RouterInfo has a foreign netId
	// ("RouterInfo: Unexpected netId=2"), which would distort the diagnosis.
	aliceRIBytes := buildSSU2RouterInfoForTestNetID(t, alicePriv, "127.0.0.1", 0, aliceIntroKey, "5")
	aliceRI, _, err := router_info.ReadRouterInfo(aliceRIBytes)
	require.NoError(t, err)
	aliceHash, err := aliceRI.IdentHash()
	require.NoError(t, err)

	// Alice's own listener provides the reused socket (production dial path).
	lcfg, err := ssu2noise.NewSSU2Config(aliceHash, false)
	require.NoError(t, err)
	lcfg.WithStaticKey(alicePriv)
	lcfg.IntroKey = aliceIntroKey
	lcfg.NetworkID = 5
	lcfg.WithHandshakeTimeout(5 * time.Second)
	listener, err := ssu2noise.ListenSSU2(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, lcfg)
	require.NoError(t, err)
	defer listener.Close()

	dialConfig, err := ssu2noise.NewSSU2Config(aliceHash, true)
	require.NoError(t, err)
	dialConfig.WithStaticKey(alicePriv)
	dialConfig.WithRemoteRouterHash(peerHash)
	dialConfig.WithRemoteStaticKey(remoteStatic)
	dialConfig.IntroKey = aliceIntroKey
	dialConfig.RemoteIntroKey = remoteIntroKey
	dialConfig.NetworkID = 5
	var idBuf [8]byte
	_, err = randRead(idBuf[:])
	require.NoError(t, err)
	dialConfig.ConnectionID = binary.BigEndian.Uint64(idBuf[:]) | 1
	dialConfig.WithHandshakeTimeout(5 * time.Second)
	dialConfig.WithLocalRouterInfo(aliceRIBytes)

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	start := time.Now()
	conn, err := listener.DialSSU2ViaListener(ctx, remoteAddr, dialConfig)
	if err != nil {
		t.Fatalf("dial to i2pd failed after %s: %v", time.Since(start), err)
	}
	defer conn.Close()
	t.Logf("i2pd handshake completed in %s", time.Since(start))

	// The decisive assertion: i2pd's packet-0 ACK must reach the initiator.
	got := waitFor(func() bool { return conn.PeerDataReceived() }, 6*time.Second)
	t.Logf("PeerDataReceived after handshake: %v (waited %s)", got, time.Since(start))
	require.True(t, got, "initiator must receive i2pd's packet-0 ACK (PeerDataReceived)")
}

func waitFor(cond func() bool, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return cond()
}
