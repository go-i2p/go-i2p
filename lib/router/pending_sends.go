package router

import (
	"cmp"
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

	// maxRepliesPerPeer and maxPendingReplies are the same limits for replies.
	// Each connection attempt holds a slot of the connection pool, so replies
	// must leave most of them to tunnels.
	maxRepliesPerPeer = 16
	maxPendingReplies = 64
)

// errNoSession marks a message that was not sent because the peer could not be
// reached.
var errNoSession = errors.New("no session")

// pendingSends holds the messages for peers the router is still connecting to.
type pendingSends struct {
	mu      sync.Mutex
	waiting map[common.Hash][]pendingSend
	total   int

	// maxPerPeer and maxTotal replace maxPendingPerPeer and maxPendingSends if set.
	maxPerPeer, maxTotal int
}

type pendingSend struct {
	msg    i2np.Message
	failed func(error)
}

// add queues a message. first is true if nothing else waits for the peer.
func (p *pendingSends) add(peer common.Hash, s pendingSend) (first bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := len(p.waiting[peer])
	if n >= cmp.Or(p.maxPerPeer, maxPendingPerPeer) || p.total >= cmp.Or(p.maxTotal, maxPendingSends) {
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
	return r.sendOrQueue(&r.pendingSends, peer, pendingSend{msg, failed}, func() (i2np.I2NPTransportSession, error) {
		return r.GetSessionByHash(peer)
	})
}

// sendReply sends an answer, an ack or a flooded entry to a peer without waiting
// for a connection. These have their own queue, so that they can't take the
// place of tunnel messages, and their connections keep no slot of the pool.
func (r *Router) sendReply(peer common.Hash, routerInfo router_info.RouterInfo, msg i2np.Message) error {
	send := pendingSend{msg, logForwardFailure("sendReply", peer)}
	return r.sendOrQueue(&r.pendingReplies, peer, send, func() (i2np.I2NPTransportSession, error) {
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
}

// sendOrQueue sends s if there is a session with the peer. Otherwise it queues s
// and connects in the background.
func (r *Router) sendOrQueue(queue *pendingSends, peer common.Hash, s pendingSend, connect func() (i2np.I2NPTransportSession, error)) error {
	if session, err := r.getSessionByHash(peer); err == nil {
		return session.QueueSendI2NP(s.msg)
	}
	first, err := queue.add(peer, s)
	if err != nil || !first {
		return err
	}
	safeGo("Router.sendOrQueue", func() {
		// Also empty the queue if connecting panics.
		err := errors.New("connecting was interrupted")
		var session i2np.I2NPTransportSession
		defer func() {
			for _, s := range queue.take(peer) {
				if err := sendOn(session, err, s.msg); err != nil {
					s.failed(err)
				}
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
