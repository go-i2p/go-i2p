package i2np

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// countingRegistrar is a minimal GarlicKeyRegistrar that records how many
// one-time garlic keys were registered.
type countingRegistrar struct {
	count int
}

func (c *countingRegistrar) RegisterOneTimeGarlicKey(tag [8]byte, key [32]byte) {
	c.count++
}

// TestRegisterGarlicReplyKeys_GatedOnOBEPFlag is the I2P-B-2 guard for the
// outbound case: an outbound build's last hop is an OBEP that wraps its
// OutboundTunnelBuildReply in garlic addressed to the creator, so the creator
// must register the key. A build that is neither OBEP-terminated nor inbound has
// no garlic reply to receive, so nothing is registered (no dead entry).
func TestRegisterGarlicReplyKeys_GatedOnOBEPFlag(t *testing.T) {
	tm := &TunnelManager{}

	// A non-empty preReplyCKs slice is required to reach the registration path.
	preReplyCKs := make([][x25519KeySize]byte, 3)

	// Outbound build: last hop is OBEP -> exactly one key registered.
	reg := &countingRegistrar{}
	tm.SetGarlicKeyRegistrar(reg)
	err := tm.registerGarlicReplyKeys(preReplyCKs, true, false, 42, 1)
	assert.NoError(t, err, "registerGarlicReplyKeys(outbound) error")
	assert.Equal(t, 1, reg.count, "outbound build must register one garlic reply key")

	// Neither OBEP nor inbound: no garlic reply expected -> no key registered.
	reg2 := &countingRegistrar{}
	tm.SetGarlicKeyRegistrar(reg2)
	err = tm.registerGarlicReplyKeys(preReplyCKs, false, false, 43, 2)
	assert.NoError(t, err, "registerGarlicReplyKeys(neither) error")
	assert.Equal(t, 0, reg2.count, "no garlic reply expected; must not register a key")

	// Nil registrar is a no-op regardless of the flags.
	tm.SetGarlicKeyRegistrar(nil)
	err = tm.registerGarlicReplyKeys(preReplyCKs, true, true, 44, 3)
	assert.NoError(t, err, "registerGarlicReplyKeys(nil registrar) error")
}

// TestRegisterGarlicReplyKeys_InboundShortBuild is the L-01 guard: an inbound
// build's reply arrives as garlic keyed by a one-time tag (the reference creator
// registers exactly this key), so the creator must register it even though the
// last hop is not an OBEP.
func TestRegisterGarlicReplyKeys_InboundShortBuild(t *testing.T) {
	preReplyCKs := make([][x25519KeySize]byte, 3)

	reg := &countingRegistrar{}
	tm := &TunnelManager{}
	tm.SetGarlicKeyRegistrar(reg)
	err := tm.registerGarlicReplyKeys(preReplyCKs, false, true, 45, 4)
	assert.NoError(t, err, "registerGarlicReplyKeys(inbound) error")
	assert.Equal(t, 1, reg.count, "inbound build must register a garlic reply key")
}
