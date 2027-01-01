package router

import (
	"errors"
	"fmt"
	"sync"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/samber/oops"
)

const (
	// maxPendingPerPeer limits the messages that wait for a connection to one peer.
	maxPendingPerPeer = 256
	// maxPendingSends limits the messages that wait for a connection to any peer.
	maxPendingSends = 2048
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

type pendingSend struct {
	msg    i2np.Message
	failed func(error)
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

// sendWhenConnected sends msg to a peer without waiting for a connection or for
// a slow peer. If there is no connection yet, the message is queued and failed is
// called later if it can't be sent.
func (r *Router) sendWhenConnected(peer common.Hash, msg i2np.Message, failed func(error)) error {
	if session, err := r.getSessionByHash(peer); err == nil {
		return session.QueueRelayI2NP(msg)
	}
	first, err := r.pendingSends.add(peer, pendingSend{msg, failed})
	if err != nil || !first {
		return err
	}
	safeGo("Router.sendWhenConnected", func() {
		// Also empty the queue if connecting panics.
		err := errors.New("connecting was interrupted")
		var session i2np.I2NPTransportSession
		defer func() {
			for _, s := range r.pendingSends.take(peer) {
				if err := sendOn(session, err, s.msg); err != nil {
					s.failed(err)
				}
			}
		}()
		session, err = r.GetSessionByHash(peer)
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
