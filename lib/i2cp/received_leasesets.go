package i2cp

import (
	"maps"
	"math"
	"sync"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/key_certificate"
	"github.com/go-i2p/common/lease_set2"
	"github.com/go-i2p/crypto/types"
	"github.com/samber/oops"
)

// maxReceivedLeaseSets limits how many peers' LeaseSets a session keeps. The
// oldest makes room for a new one.
const maxReceivedLeaseSets = 2048

// receivedLeaseSets holds LeaseSets that peers sent along with their messages.
// They stay out of the NetDB: another router that got one from us could tell
// that the peer talks to a client of this router. Clients usually don't publish
// theirs, so this can be the only way to answer them.
type receivedLeaseSets struct {
	mu   sync.Mutex
	sets map[common.Hash]lease_set2.LeaseSet2
	// senders maps the hash of a peer's key to its destination.
	senders map[[32]byte]common.Hash
}

// StoreReceivedLeaseSet keeps a LeaseSet2 that arrived in a message for this
// session, unless it is invalid or older than the one we have for that peer.
// sender is the hash of the key that the message was sent with, if known.
func (s *Session) StoreReceivedLeaseSet(key common.Hash, data []byte, sender *[32]byte) error {
	ls, _, err := lease_set2.ReadLeaseSet2(data)
	if err != nil {
		return oops.Wrapf(err, "invalid LeaseSet2")
	}
	dest := ls.Destination()
	hash, err := destinationHash(&dest, "LeaseSet2")
	if err != nil {
		return err
	}
	if hash != key {
		return oops.Errorf("LeaseSet2 is for a different destination than its key")
	}
	if ls.IsExpired() {
		return oops.Errorf("LeaseSet2 has expired")
	}
	if err := ls.Verify(); err != nil {
		return oops.Wrapf(err, "bad LeaseSet2 signature")
	}

	// A peer may only name itself as the destination behind its key.
	if k, ok := x25519Key(ls); sender != nil && (!ok || types.SHA256(k[:]) != *sender) {
		sender = nil
	}
	s.received.add(key, ls, sender)
	return nil
}

func (r *receivedLeaseSets) add(key common.Hash, ls lease_set2.LeaseSet2, sender *[32]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old, known := r.sets[key]
	if known && old.Published() > ls.Published() {
		return
	}
	if !known && len(r.sets) >= maxReceivedLeaseSets {
		r.dropOldest()
	}
	if r.sets == nil {
		r.sets = make(map[common.Hash]lease_set2.LeaseSet2)
		r.senders = make(map[[32]byte]common.Hash)
	}
	r.sets[key] = ls
	if sender != nil {
		r.senders[*sender] = key
	}
}

func (r *receivedLeaseSets) dropOldest() {
	var oldest common.Hash
	published := uint32(math.MaxUint32)
	for hash, ls := range r.sets {
		if ls.Published() <= published {
			oldest, published = hash, ls.Published()
		}
	}
	delete(r.sets, oldest)
	maps.DeleteFunc(r.senders, func(_ [32]byte, dest common.Hash) bool { return dest == oldest })
}

// destinationOf returns the destination of the peer with the given key hash.
func (r *receivedLeaseSets) destinationOf(sender [32]byte) (common.Hash, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	dest, ok := r.senders[sender]
	return dest, ok
}

// get returns the LeaseSet that dest sent us, if it is still valid.
func (r *receivedLeaseSets) get(dest common.Hash) (ls lease_set2.LeaseSet2, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ls, ok = r.sets[dest]
	return ls, ok && !ls.IsExpired()
}

// receivedLeases returns the live leases of the LeaseSet that dest sent us, at
// least one if ok.
func (s *Session) receivedLeases(dest common.Hash) (targets []LeaseTarget, ok bool) {
	ls, ok := s.received.get(dest)
	if !ok {
		return nil, false
	}
	targets, err := NewLeaseResolver(nil).selectFromLeases2(ls.Leases(), dest)
	return targets, err == nil
}

// receivedKey returns the X25519 encryption key from the LeaseSet that dest sent
// us, while that has a live lease.
func (s *Session) receivedKey(dest common.Hash) (key [32]byte, ok bool) {
	if _, live := s.receivedLeases(dest); !live {
		return key, false
	}
	ls, _ := s.received.get(dest)
	return x25519Key(ls)
}

func x25519Key(ls lease_set2.LeaseSet2) (key [32]byte, ok bool) {
	for _, k := range ls.EncryptionKeys() {
		if k.KeyType == key_certificate.KEYCERT_CRYPTO_X25519 && len(k.KeyData) == len(key) {
			copy(key[:], k.KeyData)
			return key, true
		}
	}
	return key, false
}
