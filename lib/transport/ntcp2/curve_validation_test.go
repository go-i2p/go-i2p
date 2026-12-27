package ntcp2

import (
	"crypto/ecdh"
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsCurve25519SmallOrder(t *testing.T) {
	// The u-coordinates of all points of order 1, 2, 4 and 8 on the curve.
	for _, s := range []string{
		"0",
		"1",
		"325606250916557431795983626356110631294008115727848805560023387167927233504",
		"39382357235489614581723060781553021112529911719440698176882885853963445705823",
	} {
		u, ok := new(big.Int).SetString(s, 10)
		require.True(t, ok)
		assert.True(t, isCurve25519SmallOrder(u), "u = %s", s)
	}

	assert.False(t, isCurve25519SmallOrder(big.NewInt(9)), "base point")
	for range 100 {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		require.NoError(t, err)
		assert.False(t, isCurve25519SmallOrder(leToBig(key.PublicKey().Bytes())))
	}
}

func BenchmarkValidateNTCP2StaticKey(b *testing.B) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(b, err)
	pub := key.PublicKey().Bytes()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = ValidateNTCP2StaticKey(pub)
	}
}
