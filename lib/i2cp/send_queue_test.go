package i2cp

import (
	"bytes"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/destination"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slowFirstResolver holds up the first lookup until release is closed, and may
// panic then.
type slowFirstResolver struct {
	release chan struct{}
	panics  atomic.Bool
	lookups atomic.Int32
}

func (r *slowFirstResolver) ResolveDestination(common.Hash) ([32]byte, error) {
	if r.lookups.Add(1) == 1 {
		<-r.release
		if r.panics.Load() {
			panic("bad message")
		}
	}
	return [32]byte{1}, nil
}

// oneLease knows a lease of every destination.
type oneLease struct{}

func (oneLease) ResolveLeases(common.Hash) ([]LeaseTarget, error) {
	return []LeaseTarget{{GatewayHash: common.Hash{7}, TunnelID: 7}}, nil
}

// payloadRecorder passes on the payloads it encrypts, in that order.
type payloadRecorder chan string

func (r payloadRecorder) EncryptGarlicMessage(_ common.Hash, _ [32]byte, cloves [][]byte) ([]byte, error) {
	clove := cloves[len(cloves)-1]
	r <- string(clove[bytes.Index(clove, []byte("message ")):])
	return clove, nil
}

// sendQueueTest is a session whose first message waits for a lookup.
type sendQueueTest struct {
	t       *testing.T
	server  *Server
	session *Session
	conn    *syncBufConn
	keys    *slowFirstResolver
	release func()
	sent    payloadRecorder

	protocol byte // of the messages
}

func newSendQueueTest(t *testing.T) *sendQueueTest {
	t.Helper()
	server, err := NewServer(&ServerConfig{})
	require.NoError(t, err)
	session := newBaseTestSession()
	session.stopCh = make(chan struct{})
	t.Cleanup(session.Stop)
	conn := &syncBufConn{Buffer: &bytes.Buffer{}}
	server.sessionConns[session.ID()], server.connWriteMu[session.ID()] = conn, &sync.Mutex{}
	release := make(chan struct{})
	q := &sendQueueTest{
		t: t, server: server, session: session, conn: conn, protocol: protocolStreaming,
		keys:    &slowFirstResolver{release: release},
		release: sync.OnceFunc(func() { close(release) }), sent: make(payloadRecorder, 2*maxQueuedMessages),
	}
	t.Cleanup(q.release)
	session.SetOutboundPool(tunnel.NewTunnelPool(&mockPeerSelector{}))
	addTestTunnelsToPool(t, session.OutboundPool(), 1, "gateway", 1)

	router := NewMessageRouter(q.sent, func(common.Hash, i2np.Message) error { return nil })
	router.SetLeaseResolver(oneLease{})
	server.SetMessageRouter(router)
	server.SetDestinationResolver(q.keys)
	return q
}

func (q *sendQueueTest) destination() *destination.Destination {
	q.t.Helper()
	dest, err := createTestDestination()
	require.NoError(q.t, err)
	return dest
}

// send passes message n to the server, as a SendMessageExpires if expires is set,
// and returns the status of the answer.
func (q *sendQueueTest) send(dest *destination.Destination, n int, expires time.Duration) uint8 {
	q.t.Helper()
	header := []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, q.protocol}
	payload, nonce := fmt.Appendf(header, "message %d", n), uint32(n+1)
	var response *Message
	var err error
	if expires == 0 {
		msg := buildSendMessageMessage(q.t, q.session, &SendMessagePayload{Destination: *dest, Payload: payload, Nonce: nonce})
		response, err = q.server.handleSendMessage(msg, &q.session)
	} else {
		wire, marshalErr := (&SendMessageExpiresPayload{
			Destination: *dest, Payload: payload, Nonce: nonce,
			Expiration: uint64(time.Now().Add(expires).UnixMilli()),
		}).MarshalBinary()
		require.NoError(q.t, marshalErr)
		response, err = q.server.handleSendMessageExpires(&Message{
			Type: MessageTypeSendMessageExpires, SessionID: q.session.ID(),
			Payload: prependSessionID(q.session.ID(), wire),
		}, &q.session)
	}
	require.NoError(q.t, err)
	require.NotNil(q.t, response)
	return response.Payload[6]
}

// taken returns the messages sent so far.
func (q *sendQueueTest) taken() []string {
	synctest.Wait()
	var sent []string
	for len(q.sent) > 0 {
		sent = append(sent, <-q.sent)
	}
	return sent
}

func (q *sendQueueTest) assertNoQueues() {
	q.t.Helper()
	synctest.Wait()
	q.session.sendQueues.mu.Lock()
	defer q.session.sendQueues.mu.Unlock()
	assert.Empty(q.t, q.session.sendQueues.queues)
}

// TestMessagesLeaveInOrder verifies that a message does not overtake an earlier one
// to the same destination, whatever holds that up, and that others don't wait.
func TestMessagesLeaveInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newSendQueueTest(t)
		dest, other := q.destination(), q.destination()

		var want []string
		for n := range 100 {
			require.Equal(t, MessageStatusAccepted, q.send(dest, n, time.Duration(n%2)*time.Minute))
			want = append(want, fmt.Sprintf("message %d", n))
			synctest.Wait()
		}
		require.Empty(t, q.taken(), "messages overtook the first one")
		q.send(other, 1000, 0)
		require.Equal(t, []string{"message 1000"}, q.taken(), "another destination must not wait")

		q.release()
		assert.Equal(t, want, q.taken())
		q.assertNoQueues()
	})
}

// TestSendQueue_Full verifies that the client learns which messages were dropped,
// and that only the destination with too many waiting messages is affected.
func TestSendQueue_Full(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newSendQueueTest(t)
		dest := q.destination()
		q.send(dest, 0, 0)
		synctest.Wait() // the first message is no longer in the queue
		for n := range maxQueuedMessages {
			require.Equal(t, MessageStatusAccepted, q.send(dest, n+1, 0))
		}
		assert.Equal(t, MessageStatusOverflow, q.send(dest, maxQueuedMessages+1, 0))
		assert.Equal(t, MessageStatusAccepted, q.send(q.destination(), 1000, 0))

		q.release()
		assert.Len(t, q.taken(), maxQueuedMessages+2)
		assert.Equal(t, MessageStatusAccepted, q.send(dest, 0, 0))
		q.assertNoQueues()
	})
}

func TestSendQueue_LimitsBytes(t *testing.T) {
	var queues sendQueues
	dest := common.Hash{1}
	start, ok := queues.add(dest, queuedMessage{size: maxQueuedBytes})
	assert.True(t, start && ok)
	start, ok = queues.add(dest, queuedMessage{size: 1})
	assert.False(t, start || ok)

	_, ok = queues.next(dest, 0)
	require.True(t, ok)
	start, ok = queues.add(dest, queuedMessage{size: maxQueuedBytes})
	assert.False(t, start, "it is already being sent")
	assert.True(t, ok)
}

// TestSendQueue_DroppedWithSession verifies that nothing is sent or left behind
// after the session stopped.
func TestSendQueue_DroppedWithSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newSendQueueTest(t)
		dest := q.destination()
		for n := range 10 {
			q.send(dest, n, 0)
		}
		synctest.Wait()
		q.session.Stop()
		q.assertNoQueues()
		_, ok := q.session.sendQueues.add(common.Hash{1}, queuedMessage{})
		assert.False(t, ok)

		q.release()
		q.server.wg.Wait()
		assert.LessOrEqual(t, len(q.taken()), 1, "only the message that was being sent may leave")
	})
}

// TestSendQueue_DropsOldMessages verifies that messages that waited too long are not
// sent, and that the client is told.
func TestSendQueue_DropsOldMessages(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newSendQueueTest(t)
		dest := q.destination()
		q.send(dest, 0, time.Hour)
		q.send(dest, 1, 5*time.Second)
		q.send(dest, 2, 0)
		time.Sleep(10 * time.Second)
		q.send(dest, 3, 0)
		time.Sleep(maxQueueTime - 5*time.Second)
		q.release()

		assert.Equal(t, []string{"message 0", "message 3"}, q.taken())
		status := make(map[uint32]uint8)
		for _, frame := range decodeStatusFrames(q.conn.snapshot()) {
			status[frame.Nonce-1] = frame.Status
		}
		assert.Equal(t, map[uint32]uint8{
			0: MessageStatusSuccess, 1: MessageStatusFailure, 2: MessageStatusFailure, 3: MessageStatusSuccess,
		}, status)
	})
}

// TestSendQueue_WaitsForTunnelsOnce verifies that the messages in a queue don't
// wait for tunnels one after the other.
func TestSendQueue_WaitsForTunnelsOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newSendQueueTest(t)
		q.release()
		q.session.SetOutboundPool(tunnel.NewTunnelPool(&mockPeerSelector{}))
		dest := q.destination()
		for n := range 10 {
			q.send(dest, n, 0)
		}
		time.Sleep(tunnelWait + time.Second)
		synctest.Wait()

		frames := decodeStatusFrames(q.conn.snapshot())
		require.Len(t, frames, 10)
		for _, frame := range frames {
			assert.Equal(t, MessageStatusNoTunnels, frame.Status)
		}
		q.assertNoQueues()
	})
}

// TestSendQueue_LimitsSessionBytes verifies that a session can't fill the memory
// with messages to many destinations, and that sent messages make room again.
func TestSendQueue_LimitsSessionBytes(t *testing.T) {
	var queues sendQueues
	full := maxQueuedSessionBytes / maxQueuedBytes
	for n := range full {
		_, ok := queues.add(common.Hash{byte(n)}, queuedMessage{size: maxQueuedBytes, send: func() {}})
		require.True(t, ok)
	}
	last := common.Hash{byte(full)}
	_, ok := queues.add(last, queuedMessage{size: 1})
	assert.False(t, ok)

	queues.run(common.Hash{0})
	_, ok = queues.add(last, queuedMessage{size: maxQueuedBytes})
	assert.True(t, ok)
}

// TestSendQueue_GoesOnAfterPanic verifies that a message that can't be handled does
// not hold up those behind it.
func TestSendQueue_GoesOnAfterPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newSendQueueTest(t)
		q.keys.panics.Store(true)
		dest := q.destination()
		for n := range 3 {
			q.send(dest, n, 0)
		}
		q.release()
		assert.Equal(t, []string{"message 1", "message 2"}, q.taken())
		q.assertNoQueues()
	})
}

// TestDatagramsDontWait verifies that only the packets of streams wait for earlier
// messages to their destination.
func TestDatagramsDontWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newSendQueueTest(t)
		dest := q.destination()
		q.send(dest, 0, 0)
		q.send(dest, 1, 0)
		require.Empty(t, q.taken())
		for n, protocol := range []byte{0, 17, 18, 19} {
			q.protocol = protocol
			q.send(dest, n+2, 0)
			assert.Equal(t, []string{fmt.Sprintf("message %d", n+2)}, q.taken(), "protocol %d", protocol)
		}
		q.release()
		assert.Equal(t, []string{"message 0", "message 1"}, q.taken())
	})
}

// TestMessageIDs_DifferFromNonces verifies that a client that looks for its nonce in
// the message ID finds no other message.
func TestMessageIDs_DifferFromNonces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newSendQueueTest(t)
		q.release()
		dest := q.destination()
		for n := range 100 {
			q.send(dest, n, 0)
		}
		require.Len(t, q.taken(), 100)
		for _, frame := range decodeStatusFrames(q.conn.snapshot()) {
			assert.Greater(t, frame.MessageID, uint32(100))
		}
	})
}
