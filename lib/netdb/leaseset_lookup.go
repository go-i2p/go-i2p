package netdb

import (
	"context"
	"errors"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

const (
	// leaseSetLookupSeeds is how many known floodfills a LeaseSet lookup starts from.
	leaseSetLookupSeeds = 8

	// maxLeaseSetLookupQueries bounds the floodfills asked by one LeaseSet lookup.
	maxLeaseSetLookupQueries = 20

	// leaseSetPeerQueryTimeout bounds one floodfill's answer, connecting included.
	leaseSetPeerQueryTimeout = 5 * time.Second

	// leaseSetNextPeerDelay is how long a floodfill may take before another one
	// is asked as well. A later answer still counts.
	leaseSetNextPeerDelay = 1500 * time.Millisecond
)

// leaseSetQueryResult is one floodfill's answer to a LeaseSet lookup.
type leaseSetQueryResult struct {
	peer        common.Hash
	found       bool
	suggestions []common.Hash
}

// LookupLeaseSet asks the floodfills closest to target for its LeaseSet,
// following the closer ones they suggest, and reports whether it was found.
// It keeps MaxConcurrentQueries queries in flight, not counting floodfills that
// are slow to answer, so that these do not hold up the others. The message
// processor stores a received LeaseSet before the answer reaches this lookup.
func (kr *KademliaResolver) LookupLeaseSet(ctx context.Context, target common.Hash) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	rk := RoutingKey(target, time.Now())
	state := newLookupState()
	for _, peer := range kr.selectClosestFloodfillSeeds(rk, leaseSetLookupSeeds) {
		state.addUnqueried(peer)
	}

	kr.mu.RLock()
	state.markQueried(kr.ourHash)
	kr.mu.RUnlock()

	suggestedBy := make(map[common.Hash]common.Hash)
	results := make(chan leaseSetQueryResult, maxLeaseSetLookupQueries)
	slow := make(chan common.Hash, maxLeaseSetLookupQueries)
	waiting := make(map[common.Hash]bool) // queries in flight that are not slow yet
	sent, inFlight := 0, 0

	for {
		for len(waiting) < MaxConcurrentQueries && sent < maxLeaseSetLookupQueries {
			next := kr.selectClosestUnqueried(rk, state.unqueried, 1)
			if len(next) == 0 {
				break
			}
			peer, suggester := next[0], suggestedBy[next[0]]
			state.markQueried(peer)
			waiting[peer] = true
			sent++
			inFlight++
			time.AfterFunc(leaseSetNextPeerDelay, func() { slow <- peer })
			safeGo("LookupLeaseSet", func() {
				result := leaseSetQueryResult{peer: peer}
				defer func() { results <- result }()
				result.found, result.suggestions = kr.queryPeerForLeaseSet(ctx, peer, suggester, target)
			})
		}
		if inFlight == 0 {
			return false
		}

		select {
		case result := <-results:
			inFlight--
			delete(waiting, result.peer)
			if result.found {
				return true
			}
			for _, peer := range result.suggestions {
				if !state.hasBeenQueried(peer) && !state.unqueried[peer] {
					state.addUnqueried(peer)
					suggestedBy[peer] = result.peer
				}
			}
		case peer := <-slow:
			delete(waiting, peer)
		case <-ctx.Done():
			return false
		}
	}
}

// queryPeerForLeaseSet asks one floodfill for target. If its RouterInfo is not
// known, it is first requested from suggester, the floodfill that named it.
func (kr *KademliaResolver) queryPeerForLeaseSet(ctx context.Context, peer, suggester, target common.Hash) (bool, []common.Hash) {
	peerRI := kr.getPeerRouterInfo(peer)
	if peerRI == nil && suggester != (common.Hash{}) {
		resolveCtx, cancel := withClampedTimeout(ctx, leaseSetPeerQueryTimeout)
		peerRI, _ = kr.queryPeer(resolveCtx, suggester, peer, false, false)
		cancel()
	}
	if peerRI == nil {
		return false, nil
	}

	kr.mu.RLock()
	transport, ourHash := kr.transport, kr.ourHash
	kr.mu.RUnlock()
	if transport == nil {
		return false, nil
	}

	lookup := i2np.NewDatabaseLookup(target, ourHash, i2np.DatabaseLookupFlagTypeLS, nil)
	if tunnelID, gateway, ok := kr.selectReplyRoute(); ok {
		lookup = i2np.NewDatabaseLookupWithTunnel(target, gateway, tunnelID, i2np.DatabaseLookupFlagTypeLS, nil)
	}

	queryCtx, cancel := withClampedTimeout(ctx, leaseSetPeerQueryTimeout)
	defer cancel()
	data, msgType, err := transport.SendDatabaseLookup(queryCtx, *peerRI, lookup)
	if err == nil && msgType == i2np.I2NPMessageTypeDatabaseStore {
		return true, nil
	}
	if err == nil && msgType == i2np.I2NPMessageTypeDatabaseSearchReply {
		_, err = kr.processDatabaseSearchReplyResponse(data, target)
	}

	var searchReply *SearchReplyError
	if errors.As(err, &searchReply) {
		return false, searchReply.Suggestions
	}
	log.WithError(oops.Wrapf(err, "LeaseSet query failed")).WithFields(logger.Fields{
		"at":     "queryPeerForLeaseSet",
		"peer":   logutil.HashPrefixPlain(peer),
		"target": logutil.HashPrefixPlain(target),
	}).Debug("floodfill did not answer LeaseSet lookup")
	return false, nil
}
