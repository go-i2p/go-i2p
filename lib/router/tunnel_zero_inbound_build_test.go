// Router-level regression test for the L-01 inbound-build reply deadlock.
//
// The live symptom: go-i2p never established an inbound tunnel. Peers answer an
// inbound short-tunnel build (STBM, type 25) as a TunnelData (type 18) frame
// addressed to tunnelID 0 whose payload is ECIES-X25519 garlic keyed by a
// one-time tag the creator registered. Before the fix, HandleTunnelData had no
// tunnel-0 branch, so an unregistered tunnel 0 was a hard error and every such
// reply died before any decrypt was attempted (run1: 2,158 drops, 0 decrypts).
//
// The existing mock-based tests inject the INNER reply set or call
// ProcessTunnelReply directly, so they cover the matcher but never the router's
// I2NP dispatch of a tunnel-0 TunnelData frame - the exact layer where the
// packet died. This test drives that layer end to end:
//
//	pending inbound build (one-time garlic tag registered)
//	  -> synthetic TunnelData-0 garlic frame (tag + LOCAL clove carrying type 25)
//	  -> InboundMessageHandler.HandleTunnelData
//	  -> processor garlic decrypt -> LOCAL clove -> tryCompleteInboundBuild
//	  -> reply processor invoked with the correlated message ID.
package router

import (
	"encoding/binary"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/session_key"
	cryptochacha "github.com/go-i2p/crypto/chacha20poly1305"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/go-i2p/lib/tunnel/build"
	"github.com/go-i2p/go-i2p/lib/tunnel/buildrecord"
	noiseratchet "github.com/go-i2p/go-noise/ratchet"
	"github.com/stretchr/testify/require"
)

// stubParticipantManager satisfies i2np.ParticipantManager. tryCompleteInboundBuild
// runs after validateParticipantManager, so a non-nil manager is required for the
// reply path to be reached at all.
type stubParticipantManager struct{}

func (stubParticipantManager) ProcessBuildRequest(common.Hash) (bool, byte, string) {
	return true, 0, ""
}

func (stubParticipantManager) RegisterParticipant(buildrecord.TunnelID, common.Hash, time.Time, session_key.SessionKey, session_key.SessionKey, common.Hash, buildrecord.TunnelID, int) error {
	return nil
}

func (stubParticipantManager) EvaluateBuildBandwidth(uint32, uint32) (byte, uint32) {
	return 0, 0
}

// inboundBuildReplyProcessor is a TunnelBuildReplyProcessor that also implements
// the pendingInboundBuildMatcher seam, so the processor recognises the inner
// type-25 body as the reply set of a build we started.
type inboundBuildReplyProcessor struct {
	calls         int
	lastMessageID int
	pendingIDs    map[int]bool
}

func newInboundBuildReplyProcessor(pendingIDs ...int) *inboundBuildReplyProcessor {
	set := make(map[int]bool, len(pendingIDs))
	for _, id := range pendingIDs {
		set[id] = true
	}
	return &inboundBuildReplyProcessor{pendingIDs: set}
}

func (p *inboundBuildReplyProcessor) HasPendingInboundBuild(messageID int) bool {
	return p.pendingIDs[messageID]
}

func (p *inboundBuildReplyProcessor) ProcessTunnelBuildReply(build.TunnelReplyHandler, int) error {
	p.calls++
	return nil
}

// buildTunnelZeroGarlicPayload constructs a 1024-byte tunnel-0 TunnelData
// payload carrying a one-time-keyed garlic frame whose LOCAL clove wraps a
// ShortTunnelBuild (type 25) message with the given messageID and a minimal
// parseable reply set as its body. The frame is the exact wire shape the
// reference implementation sends: [4-byte length][8-byte tag][ciphertext||16-byte
// poly1305 tag], padded with zeros to the tunnel block size.
func buildTunnelZeroGarlicPayload(t *testing.T, key [32]byte, tag [8]byte, messageID int) [i2np.TunnelDataPayloadSize]byte {
	t.Helper()

	// Inner type-25 message: body is [count=1][1 x 218-byte response record].
	replyBody := make([]byte, 1+i2np.ShortBuildRecordSize)
	replyBody[0] = 1
	inner := i2np.NewBaseI2NPMessage(i2np.I2NPMessageTypeShortTunnelBuild)
	inner.SetMessageID(messageID)
	inner.SetExpiration(time.Now().Add(5 * time.Minute))
	inner.SetData(replyBody)

	// LOCAL-delivery clove carrying the inner message (the shape i2pd's
	// CreateGarlicPayload emits for a tagged reply).
	builder, err := i2np.NewGarlicBuilderWithDefaults()
	require.NoError(t, err)
	require.NoError(t, builder.AddLocalDeliveryClove(inner, 1))
	cloves, err := builder.BuildClovePayloads()
	require.NoError(t, err)
	require.Len(t, cloves, 1)

	// Ratchet payload: one GarlicClove block (extractGarlicFromPayload reads
	// every clove block; a DateTime block is not required on this path).
	payload, err := noiseratchet.NewPayloadBuilder().
		AddBlock(noiseratchet.NewGarlicCloveBlock(cloves[0])).
		Build()
	require.NoError(t, err)

	// One-time symmetric garlic: [8-byte tag][ciphertext][16-byte poly1305 tag],
	// AD = tag, nonce = 0 (matches ratchet tryDecryptOneTimeKey).
	aead, err := cryptochacha.NewAEAD(key)
	require.NoError(t, err)
	nonce := make([]byte, cryptochacha.NonceSize)
	ciphertext, authTag, err := aead.Encrypt(payload, tag[:], nonce)
	require.NoError(t, err)

	msg := make([]byte, 0, 8+len(ciphertext)+16)
	msg = append(msg, tag[:]...)
	msg = append(msg, ciphertext...)
	msg = append(msg, authTag[:]...)

	var block [i2np.TunnelDataPayloadSize]byte
	binary.BigEndian.PutUint32(block[0:4], uint32(len(msg)))
	copy(block[4:], msg)
	return block
}

// TestHandleTunnelData_ZeroTunnelGarlicEstablishesInboundBuild is the L-01
// regression guard: a tunnel-0 garlic frame whose clove carries a type-25 reply
// set for a pending inbound build must be decrypted and dispatched so the reply
// processor establishes the tunnel.
func TestHandleTunnelData_ZeroTunnelGarlicEstablishesInboundBuild(t *testing.T) {
	const pendingMsgID = 0x00AB_CDEF

	garlicMgr, err := i2np.GenerateGarlicSessionManager()
	require.NoError(t, err)

	// D2's effect: the creator registered a one-time garlic reply key/tag for the
	// inbound build. Register it here so the decrypt path can find it.
	var key [32]byte
	var tag [8]byte
	for i := range key {
		key[i] = byte(0x30 + i)
	}
	for i := range tag {
		tag[i] = byte(0xA0 + i)
	}
	garlicMgr.RegisterOneTimeGarlicKey(tag, key)

	replyProc := newInboundBuildReplyProcessor(pendingMsgID)

	processor := i2np.NewMessageProcessor()
	processor.SetBuildReplyProcessor(replyProc)
	processor.SetParticipantManager(stubParticipantManager{})
	processor.SetGarlicSessionManager(garlicMgr)

	handler := NewInboundMessageHandler(nil)
	handler.SetProcessor(processor)
	handler.SetRouterGarlicSessionManager(garlicMgr)

	block := buildTunnelZeroGarlicPayload(t, key, tag, pendingMsgID)
	msg := i2np.NewTunnelDataMessage(tunnel.TunnelID(0), block)
	msg.BaseI2NPMessage.SetExpiration(time.Now().Add(5 * time.Minute))

	require.NoError(t, handler.HandleTunnelData(msg),
		"a decryptable tunnel-0 garlic frame must be consumed, not dropped as unregistered")
	require.Equal(t, 1, replyProc.calls,
		"the tunnel-0 reply must reach the build reply processor (tunnel established)")
}

// TestHandleTunnelData_ZeroTunnelGarlicTagMissIsNotEstablished confirms a
// tunnel-0 frame that does not decrypt to a registered one-time tag is dropped
// without a false establish and without panicking.
func TestHandleTunnelData_ZeroTunnelGarlicTagMissIsNotEstablished(t *testing.T) {
	const pendingMsgID = 0x00AB_CDEF

	garlicMgr, err := i2np.GenerateGarlicSessionManager()
	require.NoError(t, err)

	// Register a key under a DIFFERENT tag than the frame carries, so the frame's
	// tag is a miss.
	var key [32]byte
	var registeredTag [8]byte
	var frameTag [8]byte
	for i := range key {
		key[i] = byte(0x11 + i)
	}
	registeredTag[0] = 0x01
	frameTag[0] = 0x99
	garlicMgr.RegisterOneTimeGarlicKey(registeredTag, key)

	replyProc := newInboundBuildReplyProcessor(pendingMsgID)

	processor := i2np.NewMessageProcessor()
	processor.SetBuildReplyProcessor(replyProc)
	processor.SetParticipantManager(stubParticipantManager{})
	processor.SetGarlicSessionManager(garlicMgr)

	handler := NewInboundMessageHandler(nil)
	handler.SetProcessor(processor)
	handler.SetRouterGarlicSessionManager(garlicMgr)

	block := buildTunnelZeroGarlicPayload(t, key, frameTag, pendingMsgID)
	msg := i2np.NewTunnelDataMessage(tunnel.TunnelID(0), block)
	msg.BaseI2NPMessage.SetExpiration(time.Now().Add(5 * time.Minute))

	require.NotPanics(t, func() { _ = handler.HandleTunnelData(msg) })
	require.Zero(t, replyProc.calls,
		"a tag-miss tunnel-0 frame must not establish a tunnel")
}

// TestHandleTunnelData_ZeroTunnelWithoutGarlicManagerFallsBack verifies that when
// no router garlic manager is wired, a tunnel-0 frame still produces the
// unregistered-tunnel error rather than being silently consumed - preserving the
// drop signal.
func TestHandleTunnelData_ZeroTunnelWithoutGarlicManagerFallsBack(t *testing.T) {
	handler := NewInboundMessageHandler(nil)

	var block [i2np.TunnelDataPayloadSize]byte
	msg := i2np.NewTunnelDataMessage(tunnel.TunnelID(0), block)
	msg.BaseI2NPMessage.SetExpiration(time.Now().Add(5 * time.Minute))

	err := handler.HandleTunnelData(msg)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not registered",
		"without a garlic manager, tunnel-0 must fall back to the unregistered error")
}
