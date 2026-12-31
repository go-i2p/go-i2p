// Destination lease resolution for outbound I2CP messages.
//
// To address a tunnel message to a remote destination the sender needs the
// destination's inbound tunnel: the gateway router's identity hash and the
// tunnel ID at that gateway, both taken from a current lease in the
// destination's LeaseSet. This is the piece that was missing from the outbound
// path — without it a message cannot be addressed to anybody, and the previous
// behaviour was to skip addressing entirely and hand the bare garlic message to
// the transport.
//
// Resolution is deliberately fail-closed: an absent, unparseable, or fully
// expired LeaseSet is an error, and the caller must drop the message rather
// than fall back to sending it unprotected.

package i2cp

import (
	"errors"
	"slices"
	"sync"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/lease"
	"github.com/go-i2p/common/lease_set"
	"github.com/go-i2p/common/lease_set2"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// LeaseTarget is the inbound-tunnel addressing a sender extracts from a
// destination's lease.
type LeaseTarget struct {
	// GatewayHash is the identity hash of the destination's inbound tunnel
	// gateway (IBGW). It is a ROUTER hash, so it is the peer the first hop of
	// our outbound tunnel must ultimately reach.
	GatewayHash common.Hash

	// TunnelID is the gateway receive tunnel ID for the destination's inbound
	// tunnel. It goes in the DTTunnel delivery instructions of the tunnel
	// message we originate.
	TunnelID uint32

	// ExpiresAt is when the selected lease expires.
	ExpiresAt time.Time
}

// IsZero reports whether the target carries no addressing.
func (lt LeaseTarget) IsZero() bool {
	return lt.GatewayHash == (common.Hash{}) && lt.TunnelID == 0
}

// LeaseSetFetcher is the NetDB surface needed to resolve leases. Both
// lease-set generations are fetched separately because the two are stored in
// distinct buckets and a destination publishes only one of them.
type LeaseSetFetcher interface {
	GetLeaseSetBytes(hash common.Hash) ([]byte, error)
	GetLeaseSet2Bytes(hash common.Hash) ([]byte, error)
}

// LeaseSetRefresher is implemented by a LeaseSetFetcher that can ask the network
// for a newer LeaseSet than the one it holds. It reports whether one is stored.
type LeaseSetRefresher interface {
	RefreshLeaseSet(hash common.Hash) bool
}

// leaseSetRefreshInterval is how often the LeaseSet of a destination in use is
// looked up again. Destinations replace their tunnels all the time, and a tunnel
// that stopped working is only noticed through the next LeaseSet.
const leaseSetRefreshInterval = 2 * time.Minute

// LeaseResolver resolves a destination hash to its current inbound tunnel
// lease. It satisfies DestinationLeaseResolver.
type LeaseResolver struct {
	fetcher LeaseSetFetcher
	// now is injectable so lease-expiry selection can be tested without
	// sleeping.
	now func() time.Time

	refreshMu   sync.Mutex
	refreshedAt map[common.Hash]time.Time
}

// NewLeaseResolver creates a resolver backed by the given NetDB accessor.
// A nil fetcher yields a resolver that always reports unresolvable, which keeps
// the send path fail-closed rather than silently unaddressed.
func NewLeaseResolver(fetcher LeaseSetFetcher) *LeaseResolver {
	return &LeaseResolver{fetcher: fetcher, now: time.Now}
}

// ResolveLease looks up destHash's LeaseSet and selects a live lease.
//
// LeaseSet2 is tried first since it is the modern default (I2P 0.9.38+), then
// the classic v1 LeaseSet. Within a set the lease with the latest expiration is
// chosen, matching the heuristic used by the garlic router.
func (r *LeaseResolver) ResolveLease(destHash common.Hash) (LeaseTarget, error) {
	targets, err := r.ResolveLeases(destHash)
	if err != nil {
		return LeaseTarget{}, err
	}
	return targets[0], nil
}

// ResolveLeases returns all live leases of destHash, at least one, with those
// that expire last first.
func (r *LeaseResolver) ResolveLeases(destHash common.Hash) ([]LeaseTarget, error) {
	if r == nil || r.fetcher == nil {
		return nil, oops.With("destination", logutil.HashPrefixPlain(destHash)).
			Errorf("no NetDB accessor configured to resolve destination lease")
	}

	refresher, canRefresh := r.fetcher.(LeaseSetRefresher)
	targets, err := r.resolveStored(destHash)
	if err == nil {
		if canRefresh && r.refreshDue(destHash) {
			go refresher.RefreshLeaseSet(destHash)
		}
		return targets, nil
	}
	if canRefresh && errors.Is(err, errNoLiveLease) && refresher.RefreshLeaseSet(destHash) {
		if targets, err := r.resolveStored(destHash); err == nil {
			return targets, nil
		}
	}

	return nil, oops.With("destination", logutil.HashPrefixPlain(destHash)).
		Wrapf(ErrNoLease, "destination has no usable lease in LeaseSet2 or LeaseSet")
}

// RefreshInUse looks up the LeaseSet of a destination again if that is due, and
// passes the LeaseSet2 that is stored then to store. It does nothing for
// destinations that ResolveLeases did not find before, as clients don't publish
// theirs.
func (r *LeaseResolver) RefreshInUse(destHash common.Hash, store func(leaseSet2 []byte)) {
	refresher, ok := r.fetcher.(LeaseSetRefresher)
	if !ok || !r.resolvedBefore(destHash) || !r.refreshDue(destHash) {
		return
	}
	go func() {
		if !refresher.RefreshLeaseSet(destHash) {
			return
		}
		if data, err := r.fetcher.GetLeaseSet2Bytes(destHash); err == nil {
			store(data)
		}
	}()
}

func (r *LeaseResolver) resolvedBefore(destHash common.Hash) bool {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()
	_, known := r.refreshedAt[destHash]
	return known
}

// RefreshNow makes the next use of destHash look up its LeaseSet again, no matter
// when that was last done.
func (r *LeaseResolver) RefreshNow(destHash common.Hash) {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()
	if _, known := r.refreshedAt[destHash]; known {
		r.refreshedAt[destHash] = r.currentTime().Add(-leaseSetRefreshInterval)
	}
}

// resolveStored returns the live leases of the LeaseSet the fetcher holds. It
// returns errNoLiveLease if there is one but all its leases have expired.
func (r *LeaseResolver) resolveStored(destHash common.Hash) ([]LeaseTarget, error) {
	targets, err2 := r.resolveLeaseSet2(destHash)
	if err2 == nil {
		return targets, nil
	}
	targets, err1 := r.resolveLeaseSet1(destHash)
	if errors.Is(err2, errNoLiveLease) && err1 != nil {
		return nil, err2
	}
	return targets, err1
}

// refreshDue reports whether destHash's LeaseSet should be looked up again, and
// starts the next interval if so.
func (r *LeaseResolver) refreshDue(destHash common.Hash) bool {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	now := r.currentTime()
	last, known := r.refreshedAt[destHash]
	if known && now.Sub(last) < leaseSetRefreshInterval {
		return false
	}
	for hash, at := range r.refreshedAt {
		if now.Sub(at) > 5*leaseSetRefreshInterval {
			delete(r.refreshedAt, hash)
		}
	}
	if r.refreshedAt == nil {
		r.refreshedAt = make(map[common.Hash]time.Time)
	}
	r.refreshedAt[destHash] = now
	return known
}

// resolveLeaseSet2 reads a LeaseSet2 and returns its live leases.
func (r *LeaseResolver) resolveLeaseSet2(destHash common.Hash) ([]LeaseTarget, error) {
	data, err := r.fetcher.GetLeaseSet2Bytes(destHash)
	if err != nil || len(data) == 0 {
		return nil, errNoLeaseSet2
	}

	ls2, _, err := lease_set2.ReadLeaseSet2(data)
	if err != nil {
		log.WithFields(logger.Fields{
			"at":          "i2cp.LeaseResolver.resolveLeaseSet2",
			"destination": logutil.HashPrefixPlain(destHash),
			"error":       err.Error(),
		}).Debug("failed to parse LeaseSet2")
		return nil, errNoLeaseSet2
	}
	if !ls2.IsValid() {
		return nil, errNoLeaseSet2
	}

	return r.selectFromLeases2(ls2.Leases(), destHash)
}

// resolveLeaseSet1 reads a classic LeaseSet and returns its live leases.
func (r *LeaseResolver) resolveLeaseSet1(destHash common.Hash) ([]LeaseTarget, error) {
	data, err := r.fetcher.GetLeaseSetBytes(destHash)
	if err != nil || len(data) == 0 {
		return nil, errNoLeaseSet1
	}

	ls, err := lease_set.ReadLeaseSet(data)
	if err != nil {
		log.WithFields(logger.Fields{
			"at":          "i2cp.LeaseResolver.resolveLeaseSet1",
			"destination": logutil.HashPrefixPlain(destHash),
			"error":       err.Error(),
		}).Debug("failed to parse LeaseSet")
		return nil, errNoLeaseSet1
	}
	if !ls.IsValid() {
		return nil, errNoLeaseSet1
	}

	return r.selectFromLeases1(ls.Leases(), destHash)
}

// selectFromLeases2 returns the non-expired Lease2s, the latest expiration first.
func (r *LeaseResolver) selectFromLeases2(leases []lease.Lease2, destHash common.Hash) ([]LeaseTarget, error) {
	var targets []LeaseTarget
	for i := range leases {
		if leases[i].IsExpired() {
			continue
		}
		targets = append(targets, LeaseTarget{
			GatewayHash: common.Hash(leases[i].TunnelGateway()),
			TunnelID:    leases[i].TunnelID(),
			ExpiresAt:   time.Unix(int64(leases[i].EndDate()), 0),
		})
	}
	return r.liveTargets("LeaseSet2", targets, destHash)
}

// selectFromLeases1 returns the non-expired v1 Leases, the latest expiration first.
func (r *LeaseResolver) selectFromLeases1(leases []lease.Lease, destHash common.Hash) ([]LeaseTarget, error) {
	var targets []LeaseTarget
	for i := range leases {
		if leases[i].IsExpired() {
			continue
		}
		targets = append(targets, LeaseTarget{
			GatewayHash: common.Hash(leases[i].TunnelGateway()),
			TunnelID:    leases[i].TunnelID(),
			ExpiresAt:   leases[i].Time(),
		})
	}
	return r.liveTargets("LeaseSet", targets, destHash)
}

func (r *LeaseResolver) liveTargets(kind string, targets []LeaseTarget, destHash common.Hash) ([]LeaseTarget, error) {
	now := r.currentTime()
	targets = slices.DeleteFunc(targets, func(t LeaseTarget) bool { return t.ExpiresAt.Before(now) })
	if len(targets) == 0 {
		return nil, errNoLiveLease
	}
	slices.SortStableFunc(targets, func(a, b LeaseTarget) int { return b.ExpiresAt.Compare(a.ExpiresAt) })
	logLeaseSelected(kind, destHash, targets[0])
	return targets, nil
}

func (r *LeaseResolver) currentTime() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func logLeaseSelected(kind string, destHash common.Hash, target LeaseTarget) {
	log.WithFields(logger.Fields{
		"at":          "i2cp.LeaseResolver.ResolveLease",
		"leaseset":    kind,
		"destination": logutil.HashPrefixPlain(destHash),
		"gateway":     logutil.HashPrefixPlain(target.GatewayHash),
		"tunnel_id":   target.TunnelID,
	}).Debug("selected destination lease for outbound tunnel addressing")
}
