package transport

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/samber/oops"
)

const (
	// maxRelayBacklog limits the relayed messages that wait for one session.
	maxRelayBacklog = 4096
	// maxRelayBacklogs limits them for all sessions together, to about 20 MB of
	// tunnel data.
	maxRelayBacklogs = 8192
	// maxRelayWait is how long a relayed message may wait. Its sender has given
	// up on it by then, and sending it would only delay newer ones.
	maxRelayWait = 10 * time.Second
)

// ErrRelayBacklogFull marks a relayed message that was dropped because too many
// others wait for the same peer already.
var ErrRelayBacklogFull = errors.New("too many relayed messages wait for the peer")

// relayBacklogs counts the messages in the backlogs of all sessions.
var relayBacklogs atomic.Int32

// relayBacklog holds the relayed messages that found the send queue full.
type relayBacklog struct {
	mu       sync.Mutex
	waiting  []relayedMessage
	draining bool // drainRelayBacklog is running
	dropping bool // the first dropped message was logged
}

type relayedMessage struct {
	msg   i2np.Message
	since time.Time
}

// remove takes the n oldest messages out.
func (b *relayBacklog) remove(n int) {
	clear(b.waiting[:n])
	b.waiting = b.waiting[n:]
	relayBacklogs.Add(int32(-n))
}

// stale returns how many messages waited too long.
func (b *relayBacklog) stale() (n int) {
	for n < len(b.waiting) && time.Since(b.waiting[n].since) > maxRelayWait {
		n++
	}
	return n
}

func (b *relayBacklog) full() bool {
	return len(b.waiting) >= maxRelayBacklog || relayBacklogs.Load() >= maxRelayBacklogs
}

// QueueRelayI2NP queues a message that is passed on for other routers. Unlike
// [SessionCore.QueueSendI2NP] it never waits: the caller also reads everything
// else the previous hop sends, so one slow peer would hold up all the others.
// Messages that find the send queue full wait in the backlog instead.
func (sc *SessionCore) QueueRelayI2NP(msg i2np.Message) error {
	b := &sc.relayBacklog
	b.mu.Lock()
	defer b.mu.Unlock()
	if sc.ctx.Err() != nil {
		return oops.Errorf("session closed, message dropped (type=%d)", msg.Type())
	}
	if !b.draining && sc.tryQueueSend(msg) {
		return nil
	}
	sc.discardRelayed(b.stale())
	if b.full() {
		if !b.dropping {
			b.dropping = true
			sc.logger.WithField("waiting", len(b.waiting)).Warn("Peer takes data too slowly, dropping relayed messages")
		}
		return oops.Wrapf(ErrRelayBacklogFull, "message dropped (type=%d)", msg.Type())
	}
	b.waiting = append(b.waiting, relayedMessage{msg, time.Now()})
	relayBacklogs.Add(1)
	sc.AddToSendQueueSize(1)
	if !b.draining {
		b.draining = true
		go sc.drainRelayBacklog()
	}
	return nil
}

// tryQueueSend queues msg if the send queue has room.
func (sc *SessionCore) tryQueueSend(msg i2np.Message) bool {
	sc.AddToSendQueueSize(1)
	select {
	case sc.sendQueue <- msg:
		return true
	default:
		sc.AddToSendQueueSize(-1)
		return false
	}
}

// discardRelayed drops the n oldest messages of the backlog.
func (sc *SessionCore) discardRelayed(n int) {
	sc.relayBacklog.remove(n)
	sc.AddToSendQueueSize(int32(-n))
}

// drainRelayBacklog moves the backlog to the send queue until it is empty or the
// session closes.
func (sc *SessionCore) drainRelayBacklog() {
	for {
		msg := sc.nextRelayed()
		if msg == nil {
			return
		}
		select {
		case sc.sendQueue <- msg:
		case <-sc.ctx.Done():
			sc.AddToSendQueueSize(-1)
		}
	}
}

// nextRelayed takes the oldest message worth sending out of the backlog. It
// returns nil if there is none, and then the caller has to stop draining.
func (sc *SessionCore) nextRelayed() i2np.Message {
	b := &sc.relayBacklog
	b.mu.Lock()
	defer b.mu.Unlock()
	if sc.ctx.Err() != nil {
		sc.discardRelayed(len(b.waiting))
	}
	sc.discardRelayed(b.stale())
	if len(b.waiting) == 0 {
		b.waiting, b.draining, b.dropping = nil, false, false
		return nil
	}
	msg := b.waiting[0].msg
	b.remove(1)
	return msg
}
