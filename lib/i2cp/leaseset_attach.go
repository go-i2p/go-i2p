package i2cp

import (
	"bytes"
	"sync"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/samber/oops"
)

const (
	// leaseSetAttachInterval is how often the same LeaseSet is sent to a
	// destination again, in case the message that carried it was lost.
	leaseSetAttachInterval = time.Minute

	// maxPayloadWithLeaseSet leaves room for a LeaseSet in the largest message.
	maxPayloadWithLeaseSet = 32 * 1024

	// sendFlagNoLeaseSet is the SendMessageExpires flag that asks us not to send
	// the LeaseSet along (i2cp.rst, bit 8).
	sendFlagNoLeaseSet uint16 = 1 << 8
)

type attachedLeaseSet struct {
	leaseSet []byte
	at       time.Time
}

// leaseSetAttachments records which LeaseSet each destination was last sent.
type leaseSetAttachments struct {
	mu   sync.Mutex
	sent map[common.Hash]attachedLeaseSet
}

// due reports whether leaseSet should go to dest now, and records it if so.
func (a *leaseSetAttachments) due(dest common.Hash, leaseSet []byte, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	last, ok := a.sent[dest]
	if ok && now.Sub(last.at) < leaseSetAttachInterval && bytes.Equal(last.leaseSet, leaseSet) {
		return false
	}
	for hash, s := range a.sent {
		if now.Sub(s.at) > leaseSetAttachInterval {
			delete(a.sent, hash)
		}
	}
	if a.sent == nil {
		a.sent = make(map[common.Hash]attachedLeaseSet)
	}
	a.sent[dest] = attachedLeaseSet{leaseSet, now}
	return true
}

// resend makes the LeaseSet go to dest again with the next message.
func (a *leaseSetAttachments) resend(dest common.Hash) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sent, dest)
}

// leaseSetClove returns a garlic clove with the session's LeaseSet for dest, or
// nil if dest does not need it. Without it, a destination that talks to us keeps
// using the tunnels it looked up first, for up to 10 minutes after they are gone.
func (s *Session) leaseSetClove(dest common.Hash) ([]byte, error) {
	leaseSet := s.CurrentLeaseSet()
	if len(leaseSet) == 0 || s.LeaseSetStoreType() != LeaseSetStoreTypeLeaseSet2 {
		return nil, nil
	}
	if !s.attachments.due(dest, leaseSet, time.Now()) {
		return nil, nil
	}
	key, err := leaseSetPublicationKey(LeaseSetStoreTypeLeaseSet2, leaseSet)
	if err != nil {
		return nil, err
	}
	builder, err := i2np.NewGarlicBuilderWithDefaults()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to create garlic builder")
	}
	store := i2np.NewDatabaseStore(key, leaseSet, i2np.DatabaseStoreTypeLeaseSet2)
	body, err := store.MarshalPayload()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to serialize LeaseSet")
	}
	store.SetData(body)
	if err := builder.AddLocalDeliveryClove(store, 1); err != nil {
		return nil, oops.Wrapf(err, "failed to add LeaseSet clove")
	}
	cloves, err := builder.BuildClovePayloads()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to build LeaseSet clove")
	}
	return cloves[0], nil
}
