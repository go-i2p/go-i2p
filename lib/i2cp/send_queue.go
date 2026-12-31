package i2cp

import (
	"sync"
	"time"

	common "github.com/go-i2p/common/data"
)

const (
	// maxQueuedMessages is how many messages to one destination may wait.
	maxQueuedMessages = 512
	// maxQueuedBytes is how much payload to one destination may wait.
	maxQueuedBytes = 2 << 20
	// maxQueuedSessionBytes is how much payload of a session may wait or be on its way.
	maxQueuedSessionBytes = 16 << 20
	// maxQueueTime is how long a message without an expiration may wait.
	maxQueueTime = time.Minute

	// protocolStreaming marks the packets of streams in the header of a payload.
	protocolStreaming = 6
)

// needsOrder returns whether a payload belongs to a stream. Streams take reordered
// packets for lost ones and slow down.
func needsOrder(payload []byte) bool {
	return len(payload) >= 10 && payload[9] == protocolStreaming
}

// sendQueues sends the messages to a destination one after the other, in the
// order of the client. Messages to other destinations don't wait.
type sendQueues struct {
	mu     sync.Mutex
	queues map[common.Hash]*sendQueue
	bytes  int
	closed bool
}

type sendQueue struct {
	waiting []queuedMessage
	bytes   int
}

type queuedMessage struct {
	size int
	send func()
}

// add queues a message, unless there is no room. The caller must call run if
// start is set.
func (q *sendQueues) add(destination common.Hash, msg queuedMessage) (start, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.closed || q.bytes+msg.size > maxQueuedSessionBytes {
		return false, false
	}
	queue, running := q.queues[destination]
	if !running {
		if q.queues == nil {
			q.queues = make(map[common.Hash]*sendQueue)
		}
		queue = &sendQueue{}
		q.queues[destination] = queue
	}
	if len(queue.waiting) >= maxQueuedMessages || queue.bytes+msg.size > maxQueuedBytes {
		return false, false
	}
	queue.waiting = append(queue.waiting, msg)
	queue.bytes += msg.size
	q.bytes += msg.size
	return !running, true
}

// run sends the messages to destination until none is left.
func (q *sendQueues) run(destination common.Hash) {
	msg, ok := q.next(destination, 0)
	for ok {
		msg.send()
		msg, ok = q.next(destination, msg.size)
	}
}

// next takes the next message to destination, or removes its queue if it is empty.
// sent is the size of the message before it.
func (q *sendQueues) next(destination common.Hash, sent int) (queuedMessage, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	q.bytes -= sent
	queue := q.queues[destination]
	if queue == nil || len(queue.waiting) == 0 {
		delete(q.queues, destination)
		return queuedMessage{}, false
	}
	msg := queue.waiting[0]
	queue.waiting[0] = queuedMessage{}
	queue.waiting = queue.waiting[1:]
	queue.bytes -= msg.size
	return msg, true
}

// close drops all messages that wait, and takes no more.
func (q *sendQueues) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.queues, q.closed = nil, true
}
