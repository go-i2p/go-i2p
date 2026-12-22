package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// referenceHop is what Java I2P (HopProcessor) and i2pd (TransitTunnel) hops do
// to a record. It is independent of our cipher code so that both ends of a test
// cannot share the same mistake.
func referenceHop(t *testing.T, layer TunnelLayer, record []byte) []byte {
	t.Helper()
	ivCipher, err := aes.NewCipher(layer.IVKey[:])
	require.NoError(t, err)
	layerCipher, err := aes.NewCipher(layer.LayerKey[:])
	require.NoError(t, err)

	out := append([]byte(nil), record...)
	iv, data := out[TunnelIVOffset:TunnelChecksumOffset], out[TunnelChecksumOffset:]
	ivCipher.Encrypt(iv, iv)
	cipher.NewCBCEncrypter(layerCipher, iv).CryptBlocks(data, data)
	ivCipher.Encrypt(iv, iv)
	return out
}

func randomLayers(t *testing.T, n int) []TunnelLayer {
	t.Helper()
	layers := make([]TunnelLayer, n)
	for i := range layers {
		_, err := rand.Read(layers[i].LayerKey[:])
		require.NoError(t, err)
		_, err = rand.Read(layers[i].IVKey[:])
		require.NoError(t, err)
		layers[i].ReceiveTunnel = TunnelID(100 + i)
	}
	return layers
}

func TestLayerDirection_ParticipantMatchesReferenceHop(t *testing.T) {
	layers := randomLayers(t, 1)
	hop, err := NewLayeredEncryptor(layers)
	require.NoError(t, err)
	p, err := NewParticipant(1, hop)
	require.NoError(t, err)

	record := make([]byte, TunnelMessageSize)
	_, err = rand.Read(record)
	require.NoError(t, err)
	_, got, err := p.Process(record)
	require.NoError(t, err)
	assert.Equal(t, referenceHop(t, layers[0], record), got)
}

func TestLayerDirection_OutboundThroughReferenceHops(t *testing.T) {
	state, _, _, _ := stateWithRetainedLayers(t, 3)
	gw, err := state.CreatorGateway()
	require.NoError(t, err)
	msg := []byte("outbound through reference hops")
	record, err := gw.Send(msg)
	require.NoError(t, err)

	for _, layer := range state.GetLayers() {
		record = referenceHop(t, layer, record)
	}
	assertValidChecksum(t, record)
	payload, _ := extractPayloadFromRecord(t, record)
	assert.Equal(t, msg, payload)
}

func TestLayerDirection_InboundThroughReferenceHops(t *testing.T) {
	layers := randomLayers(t, 3)
	none, err := NewLayeredEncryptor(nil)
	require.NoError(t, err)
	gw, err := NewGateway(1, none, 1)
	require.NoError(t, err)
	msg := []byte("inbound through reference hops")
	record, err := gw.Send(msg)
	require.NoError(t, err)
	for _, layer := range layers {
		record = referenceHop(t, layer, record)
	}

	decryption, err := NewLayeredEncryptor(layers)
	require.NoError(t, err)
	var got []byte
	endpoint, err := NewEndpoint(1, decryption, func(b []byte) error { got = b; return nil })
	require.NoError(t, err)
	defer endpoint.Stop()
	require.NoError(t, endpoint.Receive(record))
	assert.Equal(t, msg, got)
}
