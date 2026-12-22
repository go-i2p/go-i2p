package tunnel

import (
	"github.com/go-i2p/crypto/tunnel"
	"github.com/samber/oops"
)

// LayeredEncryptor applies or removes the layers of all hops of a tunnel.
// Without layers it leaves data unchanged, as a zero-hop tunnel needs.
type LayeredEncryptor struct {
	layers []tunnel.TunnelEncryptor
}

// NewLayeredEncryptor creates a LayeredEncryptor from hop keys in path order.
func NewLayeredEncryptor(layers []TunnelLayer) (*LayeredEncryptor, error) {
	l := &LayeredEncryptor{layers: make([]tunnel.TunnelEncryptor, len(layers))}
	for i := range layers {
		enc, err := tunnel.NewAESEncryptor(layers[i].LayerKey, layers[i].IVKey)
		if err != nil {
			return nil, oops.With("layer", i).Wrapf(err, "failed to create layer encryptor for hop %d", i)
		}
		l.layers[i] = enc
	}
	return l, nil
}

// Encrypt adds every hop's layer, as the hops do in path order.
func (l *LayeredEncryptor) Encrypt(data []byte) ([]byte, error) {
	var err error
	for _, layer := range l.layers {
		if data, err = layer.Encrypt(data); err != nil {
			return nil, err
		}
	}
	return data, nil
}

// Decrypt removes every hop's layer, last hop first.
func (l *LayeredEncryptor) Decrypt(data []byte) ([]byte, error) {
	var err error
	for i := len(l.layers) - 1; i >= 0; i-- {
		if data, err = l.layers[i].Decrypt(data); err != nil {
			return nil, err
		}
	}
	return data, nil
}

// Type returns the encryption scheme of the layers.
func (l *LayeredEncryptor) Type() tunnel.TunnelEncryptionType {
	return tunnel.TunnelEncryptionAES
}
