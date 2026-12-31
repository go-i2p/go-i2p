package i2cp

import (
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2np"
	noiseratchet "github.com/go-i2p/go-noise/ratchet"
	"github.com/samber/oops"
)

const overdueReplyInterval = 500 * time.Millisecond

// overdueReplyLoop replies to peers that wait for one while the client has
// nothing to send. Without a reply they give up on the garlic session.
func (s *Server) overdueReplyLoop() {
	defer s.wg.Done()

	ticker := time.NewTicker(overdueReplyInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.mu.RLock()
			router := s.messageRouter
			s.mu.RUnlock()
			if router == nil {
				continue
			}
			for _, session := range s.manager.GetAllSessions() {
				router.sendOverdueReplies(session)
			}
		case <-s.ctx.Done():
			return
		}
	}
}

func (mr *MessageRouter) sendOverdueReplies(session *Session) {
	pool := session.OutboundPool()
	if _, ok := session.ECIESDecryptionKey(); !ok || pool == nil || len(pool.UsableTunnels()) == 0 {
		return
	}
	var owed []noiseratchet.ResponseOwed
	err := session.WithGarlicSessions(func(g *i2np.GarlicSessionManager) error {
		owed = g.OverdueReplies()
		return nil
	})
	if err != nil {
		return
	}
	for _, reply := range owed {
		if err := mr.sendEmptyReply(session, reply); err != nil {
			log.WithError(err).WithField("sessionID", session.ID()).Debug("could not send overdue reply")
		}
	}
}

func (mr *MessageRouter) sendEmptyReply(session *Session, to noiseratchet.ResponseOwed) error {
	var dest common.Hash
	var known bool
	err := session.WithGarlicSessions(func(g *i2np.GarlicSessionManager) error {
		dest, known = g.OpenedTo(to.PeerHash)
		return nil
	})
	if err != nil {
		return err
	}
	if !known {
		// Sessions the peer opened are stored under the hash of its key.
		if dest, known = session.received.destinationOf(to.PeerHash); !known {
			return oops.Errorf("the peer did not say who it is")
		}
	}
	leases, err := mr.resolveDestinationLeases(session, dest)
	if err != nil {
		return err
	}
	outbound, target, _, err := mr.validateAndSelectTunnel(session, dest, leases)
	if err != nil {
		return err
	}
	var encrypted []byte
	err = session.WithGarlicSessions(func(g *i2np.GarlicSessionManager) error {
		var err error
		encrypted, err = g.EncryptEmptyReply(to)
		return err
	})
	if err != nil {
		return err
	}
	msg, err := mr.wrapInGarlicMessage(session, dest, encrypted)
	if err != nil {
		return err
	}
	return mr.sendThroughGateway(session, outbound, target, dest, msg)
}
