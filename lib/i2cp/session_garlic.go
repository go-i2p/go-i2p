package i2cp

import (
	"context"

	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/samber/oops"
)

// WithGarlicSessions calls fn with the garlic manager for the session's current
// key. Everything the session sends and receives uses it: a peer may continue a
// garlic session over any of our tunnels, and replies to the key we sent with.
// fn must not keep it.
func (s *Session) WithGarlicSessions(fn func(*i2np.GarlicSessionManager) error) error {
	key, ok := s.ECIESDecryptionKey()
	if !ok {
		return oops.Errorf("no ECIES private key available for session %d", s.ID())
	}

	s.garlicMu.RLock()
	if s.garlic == nil || s.garlicKey != key {
		s.garlicMu.RUnlock()
		if err := s.refreshGarlicSessions(); err != nil {
			return err
		}
		s.garlicMu.RLock()
	}
	defer s.garlicMu.RUnlock()

	if s.garlic == nil {
		return oops.Errorf("session %d is stopped", s.ID())
	}
	return fn(s.garlic)
}

func (s *Session) refreshGarlicSessions() error {
	s.garlicMu.Lock()
	defer s.garlicMu.Unlock()

	if s.garlicClosed {
		return oops.Errorf("session %d is stopped", s.ID())
	}
	key, ok := s.ECIESDecryptionKey()
	if !ok {
		return oops.Errorf("no ECIES private key available for session %d", s.ID())
	}
	if s.garlic != nil && s.garlicKey == key {
		return nil
	}

	garlic, err := i2np.NewGarlicSessionManager(key)
	if err != nil {
		return oops.Wrapf(err, "failed to create garlic sessions for session %d", s.ID())
	}
	garlic.StartCleanupLoop(context.Background()) // ends on Close
	if s.garlic != nil {
		_ = s.garlic.Close()
	}
	s.garlic, s.garlicKey = garlic, key
	return nil
}

func (s *Session) closeGarlicSessions() {
	s.garlicMu.Lock()
	defer s.garlicMu.Unlock()

	s.garlicClosed = true
	if s.garlic != nil {
		_ = s.garlic.Close()
		s.garlic = nil
	}
	s.garlicKey = [32]byte{}
}
