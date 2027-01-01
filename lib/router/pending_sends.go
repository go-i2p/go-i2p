package router

import (
	"errors"
	"fmt"
	"sync"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/samber/oops"
)

const (
	// maxPendingPerPeer limits the messages that wait for a connection to one peer.
	maxPendingPerPeer = 256
	// maxPendingSends limits the messages that wait for a connection to any peer.
	maxPendingSends = 2048

	// maxRepliesPerSource and maxPendingReplies limit the replies that wait in the
	// background, those one peer asked for and all together. Each connection
	// attempt holds a slot of the connection pool, so replies must leave most of
	// them to tunnels.
	maxRepliesPerSource = 16
	maxPendingReplies   = 64
)

// errNoSession marks a message that was not sent because the peer could not be
// reached.
var errNoSession = errors.New("no session")

// pendingSends holds the messages for peers the router is still connecting to.
type pendingSends struct {
	mu      sync.Mutex
	waiting map[common.Hash][]pendingSend
	total   int
}

// pendingSend is a message that waits. done is called with the result.
type pendingSend struct {
	msg  i2np.Message
	done func(error)
}

// pendingReplies counts the replies that wait for a connection by the peer that
// asked for them.
type pendingReplies struct {
	mu       sync.Mutex
	bySource map[common.Hash]int
	total    int
}

// add counts a reply and reports whether it may wait in the background.
func (p *pendingReplies) add(source common.Hash) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bySource == nil {
		p.bySource = make(map[common.Hash]int)
	}
	p.bySource[source]++
	p.total++
	return p.bySource[source] <= maxRepliesPerSource && p.total <= maxPendingReplies
}

// remove undoes add.
func (p *pendingReplies) remove(source common.Hash) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.total--
	if p.bySource[source]--; p.bySource[source] == 0 {
		delete(p.bySource, source)
	}
}

// add queues a message. first is true if nothing else waits for the peer.
func (p *pendingSends) add(peer common.Hash, s pendingSend) (first bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := len(p.waiting[peer])
	if n >= maxPendingPerPeer || p.total >= maxPendingSends {
		return false, oops.Errorf("too many messages wait for a connection (%d for peer %x, %d in total)", n, peer[:8], p.total)
	}
	if p.waiting == nil {
		p.waiting = make(map[common.Hash][]pendingSend)
	}
	p.waiting[peer] = append(p.waiting[peer], s)
	p.total++
	return n == 0, nil
}

// take removes and returns all messages for a peer.
func (p *pendingSends) take(peer common.Hash) []pendingSend {
	p.mu.Lock()
	defer p.mu.Unlock()
	sends := p.waiting[peer]
	delete(p.waiting, peer)
	p.total -= len(sends)
	return sends
}

// sendWhenConnected sends msg to a peer without waiting for a connection. If
// there is none yet, the message is queued and failed is called later if it
// can't be sent.
func (r *Router) sendWhenConnected(peer common.Hash, msg i2np.Message, failed func(error)) error {
	if session, err := r.getSessionByHash(peer); err == nil {
		return session.QueueSendI2NP(msg)
	}
	done := func(err error) {
		if err != nil {
			failed(err)
		}
	}
	return connectAndSend(&r.pendingSends, peer, pendingSend{msg, done}, func() (i2np.I2NPTransportSession, error) {
		return r.GetSessionByHash(peer)
	})
}

// sendReply sends an answer, an ack or a flooded entry to a peer without waiting
// for a connection. source is the peer that asked for it, or zero if unknown. If
// too many replies wait already, sendReply waits until this one is sent, so that
// none is lost. Replies have their own queue, so that they can't take the place
// of tunnel messages, and their connections keep no slot of the pool.
func (r *Router) sendReply(source, peer common.Hash, routerInfo router_info.RouterInfo, msg i2np.Message) error {
	if session, err := r.getSessionByHash(peer); err == nil {
		return session.QueueSendI2NP(msg)
	}
	background := r.pendingReplies.add(source)
	result := make(chan error, 1)
	done := func(err error) {
		r.pendingReplies.remove(source)
		if err != nil {
			logForwardFailure("sendReply", peer)(err)
		}
		result <- err
	}
	err := connectAndSend(&r.queuedReplies, peer, pendingSend{msg, done}, func() (i2np.I2NPTransportSession, error) {
		muxer := r.transports.Load()
		if muxer == nil || !r.IsRunning() {
			return nil, oops.Errorf("router is not running")
		}
		session, err := muxer.GetSession(routerInfo)
		if err != nil {
			return nil, err
		}
		muxer.ReleaseSession()
		return session, nil
	})
	if err != nil {
		r.pendingReplies.remove(source)
		return err
	}
	if background {
		return nil
	}
	return <-result
}

// connectAndSend queues s and connects to the peer in the background, unless
// that is already going on.
func connectAndSend(queue *pendingSends, peer common.Hash, s pendingSend, connect func() (i2np.I2NPTransportSession, error)) error {
	first, err := queue.add(peer, s)
	if err != nil || !first {
		return err
	}
	safeGo("connectAndSend", func() {
		// Also empty the queue if connecting panics.
		err := errors.New("connecting was interrupted")
		var session i2np.I2NPTransportSession
		defer func() {
			for _, s := range queue.take(peer) {
				s.done(sendOn(session, err, s.msg))
			}
		}()
		session, err = connect()
	})
	return nil
}

// sendToPeer sends msg to a peer. With a router as the session provider it does
// not wait for a connection, see [Router.sendWhenConnected].
func sendToPeer(sessions i2np.SessionProvider, peer common.Hash, msg i2np.Message, failed func(error)) error {
	if r, ok := sessions.(interface {
		sendWhenConnected(common.Hash, i2np.Message, func(error)) error
	}); ok {
		return r.sendWhenConnected(peer, msg, failed)
	}
	session, err := sessions.GetSessionByHash(peer)
	return sendOn(session, err, msg)
}

// sendOn takes the result of GetSessionByHash and queues msg on the session.
func sendOn(session i2np.I2NPTransportSession, err error, msg i2np.Message) error {
	if err != nil {
		return fmt.Errorf("%w: %w", errNoSession, err)
	}
	return session.QueueSendI2NP(msg)
}
