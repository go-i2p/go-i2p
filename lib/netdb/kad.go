package netdb

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// LookupTransport defines the interface for sending DatabaseLookup messages
// and receiving responses. This enables the KademliaResolver to perform
// network-based DHT lookups.
// See [I2P Spec: I2NP](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/i2np.rst) for the DatabaseLookup message format.
// See also [KademliaResolver].
type LookupTransport interface {
	// SendDatabaseLookup sends a DatabaseLookup message to a peer and waits for a response.
	// Returns the response (either DatabaseStore or DatabaseSearchReply data) or an error.
	// The timeout parameter specifies how long to wait for a response.
	SendDatabaseLookup(ctx context.Context, peerRI router_info.RouterInfo, lookup *i2np.DatabaseLookup) ([]byte, int, error)
}

// LookupResponseHandler handles incoming DatabaseStore and DatabaseSearchReply messages
// for pending lookups. It correlates responses with outstanding requests using message IDs,
// so a lookup can block until the peer's reply arrives.
// See also [NewLookupResponseHandler].
type LookupResponseHandler struct {
	pending map[int]chan lookupResponse // maps message ID to response channel
	mu      sync.Mutex
}

// lookupResponse holds the response data from a DatabaseLookup request
type lookupResponse struct {
	msgType int    // I2NP message type (DatabaseStore or DatabaseSearchReply)
	data    []byte // Raw message data
}

// NewLookupResponseHandler creates a new handler for lookup responses.
// It tracks outstanding DatabaseLookup requests so that the DatabaseStore or
// DatabaseSearchReply messages that arrive later can be matched back to the
// lookup that sent the request.
// See also [LookupResponseHandler].
func NewLookupResponseHandler() *LookupResponseHandler {
	return &LookupResponseHandler{
		pending: make(map[int]chan lookupResponse),
	}
}

// RegisterPending registers a pending lookup with the given message ID.
// It returns a channel that the lookup blocks on until the peer's response
// arrives, keyed by the I2NP message ID of the outgoing DatabaseLookup.
// See also [LookupResponseHandler].
func (h *LookupResponseHandler) RegisterPending(messageID int) chan lookupResponse {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := make(chan lookupResponse, 1)
	h.pending[messageID] = ch
	return ch
}

// UnregisterPending removes a pending lookup registration.
// It closes the response channel and drops the entry so that a lookup that
// timed out or was cancelled no longer waits on a reply that will never come.
// See also [LookupResponseHandler].
func (h *LookupResponseHandler) UnregisterPending(messageID int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ch, ok := h.pending[messageID]; ok {
		close(ch)
		delete(h.pending, messageID)
	}
}

// HandleResponse delivers a response to the waiting lookup if one exists.
// It is called when a DatabaseStore or DatabaseSearchReply message arrives;
// it matches the message ID to a pending lookup and unblocks it. It returns
// false if no lookup is waiting for that message ID.
// See also [LookupResponseHandler].
func (h *LookupResponseHandler) HandleResponse(messageID, msgType int, data []byte) bool {
	h.mu.Lock()
	ch, ok := h.pending[messageID]
	if ok {
		delete(h.pending, messageID)
	}
	h.mu.Unlock()

	if !ok {
		return false
	}

	select {
	case ch <- lookupResponse{msgType: msgType, data: data}:
		return true
	default:
		return false
	}
}

// KademliaResolver resolves RouterInfos with recursive kademlia lookup.
// It finds a RouterInfo by querying the Kademlia DHT: it starts from the
// local NetDB and, if not found, sends DatabaseLookup messages to peers that
// are progressively closer to the target hash until a peer returns the data.
// See [I2P Spec: I2NP Database](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/i2np.rst) for the lookup protocol.
// See also [LookupTransport], [LookupResponseHandler].
type KademliaResolver struct {
	// netdb to store result into
	NetworkDatabase
	// what tunnel pool to use when doing lookup
	// if nil the lookup will be done directly
	pool *tunnel.Pool
	// inboundPool provides inbound tunnels for reply routing in discovery lookups.
	// When available, enables firewalled routers to receive replies via tunnel-reply lookups.
	inboundPool *tunnel.Pool
	// mu protects transport, ourHash, and inboundPool which may be set after construction
	// via SetTransport / SetOurHash / SetInboundPool while queryPeer reads them concurrently.
	mu sync.RWMutex
	// transport for sending lookup messages (optional)
	transport LookupTransport
	// our router hash for constructing lookup messages
	ourHash common.Hash
	// response handler for correlating responses
	responseHandler *LookupResponseHandler
	// exploration marks this resolver as performing NetDB exploration. When set,
	// queryPeer sends DatabaseLookup messages with the exploration lookup type so
	// floodfills return previously-unknown routers (matching i2pd's exploratory
	// lookups) instead of treating the request as a direct RouterInfo lookup.
	// Guarded by mu like transport/ourHash.
	exploration bool
	// baseCtx is the parent context every Lookup derives its timeout context
	// from. It defaults to context.Background() so a standalone resolver is
	// unaffected, but an owner (e.g. the Explorer) can install its own lifecycle
	// context via SetContext so shutdown cancels in-flight lookups instead of
	// letting them linger until their own per-lookup timeout expires. Guarded by
	// mu like the other post-construction fields.
	baseCtx context.Context
}

// peerDistance represents a peer with its calculated XOR distance
type peerDistance struct {
	hash     common.Hash
	distance []byte
}

// Lookup performs a Kademlia-based iterative lookup for the RouterInfo identified by the given hash,
// trying the local NetDB first and querying progressively closer peers until the timeout expires.
func (kr *KademliaResolver) Lookup(h common.Hash, timeout time.Duration) (*router_info.RouterInfo, error) {
	log.WithFields(logger.Fields{
		"at":      "(KademliaResolver) Lookup",
		"reason":  "starting kademlia lookup",
		"hash":    logutil.HashPrefix(h),
		"timeout": timeout,
	}).Debug("starting Kademlia lookup")

	// Create a context with timeout, parented on the resolver's base context so
	// an owner that installs a lifecycle context via SetContext can cancel an
	// in-flight lookup on shutdown instead of waiting for its own timeout.
	ctx, cancel := context.WithTimeout(kr.lookupContext(), timeout)
	defer cancel()

	// Try local lookup first
	if ri := kr.attemptLocalLookup(h); ri != nil {
		return ri, nil
	}

	// Validate remote lookup capability
	if err := kr.validateRemoteLookupCapability(); err != nil {
		return nil, err
	}

	// Set up channels for the result and errors
	resultChan := make(chan *router_info.RouterInfo, 1)
	errChan := make(chan error, 1)

	// Start the remote lookup process
	kr.performRemoteLookup(ctx, h, timeout, resultChan, errChan)

	// Wait for result, error, or timeout
	return kr.collectLookupResult(resultChan, errChan, ctx, timeout)
}

// attemptLocalLookup tries to find the RouterInfo locally first.
func (kr *KademliaResolver) attemptLocalLookup(h common.Hash) *router_info.RouterInfo {
	ri, ok := kr.receiveRouterInfo(h)
	if !ok {
		return nil
	}

	if !kr.isRouterInfoUsable(ri, h) {
		return nil
	}

	log.WithFields(logger.Fields{
		"at":     "(KademliaResolver) attemptLocalLookup",
		"reason": "local cache hit",
		"hash":   logutil.HashPrefix(h),
	}).Debug("routerInfo found locally")
	return &ri
}

// receiveRouterInfo fetches a RouterInfo from the network database channel.
// Returns the RouterInfo and true on success, or a zero-value and false if
// the channel is nil (entry absent) or closed without delivering a result.
func (kr *KademliaResolver) receiveRouterInfo(h common.Hash) (router_info.RouterInfo, bool) {
	riChan := kr.NetworkDatabase.GetRouterInfo(h)
	if riChan == nil {
		// Definitive not-found: the entry is absent from the local database.
		// A nil channel must not be received on (it would block forever).
		return router_info.RouterInfo{}, false
	}
	ri, ok := <-riChan
	if !ok {
		log.WithFields(logger.Fields{
			"at":     "(KademliaResolver) attemptLocalLookup",
			"reason": "channel closed without result",
			"hash":   logutil.HashPrefix(h),
		}).Debug("channel closed, no RouterInfo available")
	}
	return ri, ok
}

// isRouterInfoUsable checks that a locally cached RouterInfo has a valid
// identity hash and is not stale (older than RouterInfoMaxAge).
func (kr *KademliaResolver) isRouterInfoUsable(ri router_info.RouterInfo, h common.Hash) bool {
	var emptyHash common.Hash
	identHash, err := ri.IdentHash()
	if err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at":     "(KademliaResolver) attemptLocalLookup",
			"reason": "failed to extract router hash",
			"hash":   logutil.HashPrefix(h),
		}).Debug("failed to get router hash from local lookup")
		return false
	}
	if identHash == emptyHash {
		return false
	}

	return !kr.isRouterInfoStale(ri, h)
}

// isRouterInfoStale returns true if the RouterInfo was published longer ago
// than RouterInfoMaxAge, indicating the entry may reference rotated keys or
// changed addresses.
func (kr *KademliaResolver) isRouterInfoStale(ri router_info.RouterInfo, h common.Hash) bool {
	if published := ri.Published(); published != nil && !published.Time().IsZero() {
		age := time.Since(published.Time())
		if age > RouterInfoMaxAge {
			log.WithFields(logger.Fields{
				"at":     "(KademliaResolver) attemptLocalLookup",
				"reason": "stale RouterInfo",
				"hash":   logutil.HashPrefix(h),
				"age":    age.Round(time.Second),
			}).Debug("local RouterInfo is stale, will attempt remote lookup")
			return true
		}
	}
	return false
}

// validateRemoteLookupCapability checks if remote lookups are possible.
func (kr *KademliaResolver) validateRemoteLookupCapability() error {
	kr.mu.RLock()
	hasTransport := kr.transport != nil
	hasPool := kr.pool != nil
	kr.mu.RUnlock()

	if !hasTransport {
		log.WithFields(logger.Fields{
			"at":      "validateRemoteLookupCapability",
			"reason":  "lookup transport not configured",
			"hasPool": hasPool,
		}).Error("Cannot perform remote lookup")
		return oops.Errorf("lookup transport required for remote lookups")
	}

	// The lookup transport is the actual network dependency for iterative
	// lookups; a tunnel pool is optional and may be nil for direct lookups.
	return nil
}

const (
	// MaxIterativeLookupHops is the maximum number of iterative lookup rounds.
	// Each round queries the closest unqueried peers and follows suggestions.
	MaxIterativeLookupHops = 5

	// MaxConcurrentQueries is the number of peers queried in parallel per round.
	MaxConcurrentQueries = 3

	// peerResolutionTimeout bounds the on-demand lookup used to resolve a
	// suggested peer's RouterInfo before querying it for the original target.
	peerResolutionTimeout = 5 * time.Second

	// perPeerQueryTimeout clamps each peer query within a batch so one slow
	// peer does not consume most of the caller's global lookup budget.
	perPeerQueryTimeout = 8 * time.Second

	// slowPeerGrace is how long a round waits for the remaining peers once one
	// of them has suggested others to ask.
	slowPeerGrace = time.Second
)

// performRemoteLookup executes an iterative Kademlia lookup in a goroutine.
// It queries the closest known peers, follows peer suggestions from
// DatabaseSearchReply messages, and repeats up to MaxIterativeLookupHops rounds.
func (kr *KademliaResolver) performRemoteLookup(ctx context.Context, h common.Hash, timeout time.Duration, resultChan chan *router_info.RouterInfo, errChan chan error) {
	log.WithFields(logger.Fields{
		"at":       "performRemoteLookup",
		"hash":     logutil.HashPrefixPlain(h),
		"timeout":  timeout,
		"max_hops": MaxIterativeLookupHops,
	}).Debug("Starting iterative Kademlia lookup")
	safeGo("performRemoteLookup", func() {
		ri, err := kr.iterativeLookup(ctx, h)
		if ri != nil {
			resultChan <- ri
		} else if err != nil {
			errChan <- err
		} else {
			errChan <- oops.Errorf("router info not found in kademlia lookup")
		}
	})
}

// iterativeQueryResult holds the result from querying a single peer.
type iterativeQueryResult struct {
	ri          *router_info.RouterInfo
	suggestions []common.Hash
	err         error
}

// LookupState tracks the queried and unqueried peers for an iterative lookup.
// It lets the Kademlia lookup avoid re-querying a peer and always pick the
// closest unqueried peer each round, so the search converges on the target
// hash without redundant DatabaseLookup messages.
// See also [KademliaResolver].
type LookupState struct {
	queried   map[common.Hash]bool
	unqueried map[common.Hash]bool
}

func newLookupState() *LookupState {
	return &LookupState{
		queried:   make(map[common.Hash]bool),
		unqueried: make(map[common.Hash]bool),
	}
}

func (s *LookupState) addUnqueried(peer common.Hash) {
	s.unqueried[peer] = true
}

func (s *LookupState) markQueried(peer common.Hash) {
	s.queried[peer] = true
	delete(s.unqueried, peer)
}

func (s *LookupState) hasBeenQueried(peer common.Hash) bool {
	return s.queried[peer]
}

// iterativeLookup performs an iterative Kademlia lookup following peer suggestions.
// It maintains sets of queried and unqueried peers, querying the closest unqueried
// peers each round and adding suggestions from DatabaseSearchReply responses.
func (kr *KademliaResolver) iterativeLookup(ctx context.Context, target common.Hash) (*router_info.RouterInfo, error) {
	return kr.iterativeLookupWithOptions(ctx, target, true, kr.exploration)
}

func (kr *KademliaResolver) iterativeLookupWithOptions(ctx context.Context, target common.Hash, resolveSuggestedPeers, exploration bool) (*router_info.RouterInfo, error) {
	state, err := kr.initializeLookupState(target)
	if err != nil {
		return nil, err
	}

	return kr.executeLookupRounds(ctx, target, state, resolveSuggestedPeers, exploration)
}

// initializeLookupState prepares the initial state for an iterative lookup by finding
// the closest known peers to the target hash.
func (kr *KademliaResolver) initializeLookupState(target common.Hash) (*LookupState, error) {
	state := newLookupState()

	closestPeers := kr.findClosestPeers(target)
	if len(closestPeers) == 0 {
		return nil, oops.Errorf("insufficient peers available for lookup")
	}

	for _, p := range closestPeers {
		state.addUnqueried(p)
	}

	return state, nil
}

// executeLookupRounds performs iterative Kademlia lookup rounds until a RouterInfo is found,
// the search is exhausted, or the maximum hop count is reached.
func (kr *KademliaResolver) executeLookupRounds(ctx context.Context, target common.Hash, state *LookupState, resolveSuggestedPeers, exploration bool) (*router_info.RouterInfo, error) {
	for hop := 0; hop < MaxIterativeLookupHops; hop++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		ri, exhausted := kr.processLookupRound(ctx, target, state, hop, resolveSuggestedPeers, exploration)
		if ri != nil {
			return ri, nil
		}
		if exhausted {
			break
		}
	}

	return nil, oops.Errorf("router info not found after %d iterative hops", MaxIterativeLookupHops)
}

// processLookupRound executes a single round of the iterative Kademlia lookup.
// It selects the closest unqueried peers, queries them in parallel, and merges
// suggestions into the unqueried set. Returns a non-nil RouterInfo if found,
// or true for exhausted if no unqueried peers remain.
func (kr *KademliaResolver) processLookupRound(ctx context.Context, target common.Hash, state *LookupState, hop int, resolveSuggestedPeers, exploration bool) (ri *router_info.RouterInfo, exhausted bool) {
	batch := kr.selectClosestUnqueried(RoutingKey(target, time.Now()), state.unqueried, MaxConcurrentQueries)
	if len(batch) == 0 {
		log.WithFields(logger.Fields{
			"at":   "iterativeLookup",
			"hop":  hop,
			"hash": logutil.HashPrefixPlain(target),
		}).Debug("No more unqueried peers, lookup exhausted")
		return nil, true
	}

	log.WithFields(logger.Fields{
		"at":         "iterativeLookup",
		"hop":        hop,
		"batch_size": len(batch),
		"unqueried":  len(state.unqueried),
		"queried":    len(state.queried),
	}).Debug("Starting iterative lookup round")

	results := kr.queryBatchParallel(ctx, batch, target, resolveSuggestedPeers, exploration)
	kr.markBatchQueried(batch, state)

	return kr.mergeQueryResults(results, state)
}

// markBatchQueried moves all peers in the batch from the unqueried set to the queried set.
func (kr *KademliaResolver) markBatchQueried(batch []common.Hash, state *LookupState) {
	for _, p := range batch {
		state.markQueried(p)
	}
}

// mergeQueryResults processes query results, returning a RouterInfo if found or merging
// new peer suggestions into the unqueried set for subsequent rounds.
func (kr *KademliaResolver) mergeQueryResults(results []iterativeQueryResult, state *LookupState) (*router_info.RouterInfo, bool) {
	for _, result := range results {
		if result.ri != nil {
			return result.ri, false
		}
		for _, suggestion := range result.suggestions {
			if !state.hasBeenQueried(suggestion) && !state.unqueried[suggestion] {
				state.addUnqueried(suggestion)
			}
		}
	}
	return nil, false
}

// selectClosestUnqueried picks the closest unqueried peers by XOR distance to the routing key.
func (kr *KademliaResolver) selectClosestUnqueried(routingKey common.Hash, unqueried map[common.Hash]bool, count int) []common.Hash {
	// Convert map keys to slice for the generic helper.
	var peers []common.Hash
	for h := range unqueried {
		peers = append(peers, h)
	}

	// Use the generic helper; Hash items have identity getHash function.
	return selectClosestByDistance(peers, func(h common.Hash) common.Hash { return h }, routingKey, count)
}

// queryBatchParallel queries multiple peers concurrently and collects their results.
// It returns as soon as one peer has the RouterInfo, and stops waiting for slow
// peers slowPeerGrace after the first one that returns suggestions.
func (kr *KademliaResolver) queryBatchParallel(ctx context.Context, peers []common.Hash, target common.Hash, resolveSuggestedPeers, exploration bool) []iterativeQueryResult {
	batchCtx, cancelBatch := context.WithCancel(ctx)
	defer cancelBatch()

	resultsCh := make(chan iterativeQueryResult, len(peers))
	for _, peer := range peers {
		safeGo("queryBatchParallel", func() {
			var result iterativeQueryResult
			defer func() { resultsCh <- result }()

			queryCtx, cancel := withClampedTimeout(batchCtx, perPeerQueryTimeout)
			defer cancel()

			ri, err := kr.queryPeer(queryCtx, peer, target, resolveSuggestedPeers, exploration)
			result = iterativeQueryResult{ri: ri, err: err}

			// Extract suggestions from SearchReplyError
			var searchReplyErr *SearchReplyError
			if errors.As(err, &searchReplyErr) {
				result.suggestions = searchReplyErr.Suggestions
				log.WithFields(logger.Fields{
					"at":          "queryBatchParallel",
					"peer":        logutil.HashPrefixPlain(peer),
					"suggestions": len(searchReplyErr.Suggestions),
				}).Debug("Peer returned suggestions for iterative follow-up")
			}
		})
	}

	return collectBatchResults(ctx, resultsCh, len(peers))
}

func collectBatchResults(ctx context.Context, resultsCh <-chan iterativeQueryResult, count int) []iterativeQueryResult {
	results := make([]iterativeQueryResult, 0, count)
	var grace <-chan time.Time
	for len(results) < count {
		select {
		case r := <-resultsCh:
			results = append(results, r)
			if r.ri != nil {
				return results
			}
			if grace == nil && len(r.suggestions) > 0 {
				timer := time.NewTimer(slowPeerGrace)
				defer timer.Stop()
				grace = timer.C
			}
		case <-grace:
			return results
		case <-ctx.Done():
			return results
		}
	}
	return results
}

// collectLookupResult waits for and processes the lookup result.
func (kr *KademliaResolver) collectLookupResult(resultChan chan *router_info.RouterInfo, errChan chan error, ctx context.Context, timeout time.Duration) (*router_info.RouterInfo, error) {
	select {
	case result := <-resultChan:
		// Store the result in our local database
		kr.NetworkDatabase.StoreRouterInfo(*result)
		hashStr := "unknown"
		if ih, err := result.IdentHash(); err == nil {
			hashStr = logutil.HashPrefixPlain(ih)
		}
		log.WithFields(logger.Fields{
			"at":   "collectLookupResult",
			"hash": hashStr,
		}).Debug("Kademlia lookup successful, stored RouterInfo")
		return result, nil
	case err := <-errChan:
		log.WithFields(logger.Fields{
			"at": "collectLookupResult",
		}).WithError(err).Info("Kademlia lookup failed")
		return nil, err
	case <-ctx.Done():
		log.WithFields(logger.Fields{
			"at":      "collectLookupResult",
			"timeout": timeout,
		}).Info("Kademlia lookup timed out")
		return nil, oops.Errorf("lookup timed out after %s", timeout)
	}
}

// findClosestPeers returns peers closest to the target hash using XOR distance.
// Per the I2P spec, peer selection for a DHT lookup uses the routing key, not
// the raw target hash: routing_key = SHA256(target || yyyyMMdd_UTC).
func (kr *KademliaResolver) findClosestPeers(target common.Hash) []common.Hash {
	const K = 8 // Standard Kademlia parameter for number of closest peers to return
	rk := RoutingKey(target, time.Now())
	seeds := kr.selectClosestFloodfillSeeds(rk, K)
	if len(seeds) >= K {
		return seeds // there is no room for other peers
	}

	// Get all known RouterInfos from the network database
	allRouterInfos := kr.NetworkDatabase.GetAllRouterInfos()
	if len(allRouterInfos) == 0 {
		log.WithFields(logger.Fields{"at": "findClosestPeers"}).Debug("No peers available in network database")
		return []common.Hash{}
	}

	// Calculate XOR distances for all peers using the routing key
	peers := kr.calculatePeerDistances(allRouterInfos, rk)
	if len(peers) == 0 {
		log.WithFields(logger.Fields{"at": "findClosestPeers"}).Debug("No suitable peers found after filtering")
		return seeds
	}

	// Sort and select closest peers, then merge with floodfill seeds so we
	// keep floodfill bias while still hedging against stale/unreachable seeds.
	closest := kr.selectClosestPeers(peers, rk, K)
	return mergePeerCandidates(seeds, closest, K)
}

func mergePeerCandidates(seeds, closest []common.Hash, max int) []common.Hash {
	if max <= 0 {
		return nil
	}

	merged := make([]common.Hash, 0, max)
	seen := make(map[common.Hash]struct{}, max)

	appendUnique := func(peers []common.Hash) {
		for _, p := range peers {
			if len(merged) >= max {
				return
			}
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			merged = append(merged, p)
		}
	}

	appendUnique(seeds)
	appendUnique(closest)
	return merged
}

func (kr *KademliaResolver) selectClosestFloodfillSeeds(routingKey common.Hash, count int) []common.Hash {
	floodfills, err := kr.NetworkDatabase.SelectFloodfillRouters(routingKey, count)
	if err != nil || len(floodfills) == 0 {
		return nil
	}

	seeds := make([]common.Hash, 0, len(floodfills))
	for _, ri := range floodfills {
		hash, err := ri.IdentHash()
		if err != nil {
			continue
		}
		seeds = append(seeds, hash)
	}

	if len(seeds) > 0 {
		log.WithFields(logger.Fields{
			"at":    "findClosestPeers",
			"seeds": len(seeds),
		}).Debug("Seeded iterative lookup from floodfill routers")
	}

	return seeds
}

// calculatePeerDistances calculates XOR distances for all RouterInfos.
func (kr *KademliaResolver) calculatePeerDistances(allRouterInfos []router_info.RouterInfo, target common.Hash) []peerDistance {
	peers := make([]peerDistance, 0, len(allRouterInfos))

	for _, ri := range allRouterInfos {
		peerHash, err := ri.IdentHash()
		if err != nil {
			log.WithError(err).Warn("Failed to get peer hash for distance calculation, skipping")
			continue
		}

		// Skip self or target if it's in our database
		if peerHash == target {
			continue
		}

		// Calculate XOR distance between target and peer
		distance := CalculateXORDistance(target, peerHash)

		peers = append(peers, peerDistance{
			hash:     peerHash,
			distance: distance,
		})
	}

	return peers
}

// selectClosestPeers sorts peers by distance and returns the K closest ones.
func (kr *KademliaResolver) selectClosestPeers(peers []peerDistance, target common.Hash, K int) []common.Hash {
	// Sort peers by XOR distance (closest first)
	sort.Slice(peers, func(i, j int) bool {
		return CompareXORDistances(peers[i].distance, peers[j].distance)
	})

	// Take up to K closest peers
	count := K
	if len(peers) < count {
		count = len(peers)
	}

	result := make([]common.Hash, count)
	for i := 0; i < count; i++ {
		result[i] = peers[i].hash
	}

	log.WithFields(logger.Fields{
		"target":        target,
		"total_peers":   len(peers),
		"closest_peers": len(result),
	}).Debug("Found closest peers by XOR distance")

	return result
}

// getKnownPeersSample returns a sample of hashes of routers known in the local database.
// This is used for the exclude-set in exploratory lookups to prevent floodfills from
// repeatedly suggesting routers we already have.
// maxSample limits the returned set to avoid oversized DatabaseLookup messages.
func (kr *KademliaResolver) getKnownPeersSample(maxSample int) []common.Hash {
	if maxSample <= 0 {
		return nil
	}

	allRouters := kr.NetworkDatabase.GetAllRouterInfos()
	if len(allRouters) == 0 {
		return nil
	}

	// Extract hashes from RouterInfos
	allHashes := make([]common.Hash, 0, len(allRouters))
	for _, ri := range allRouters {
		hash, err := ri.IdentHash()
		if err != nil {
			// Skip routers with invalid hashes
			continue
		}
		allHashes = append(allHashes, hash)
	}

	if len(allHashes) == 0 {
		return nil
	}

	// If the number of known routers fits in maxSample, return all their hashes.
	// Otherwise, sample uniformly across the slice to avoid systematic bias.
	if len(allHashes) <= maxSample {
		return allHashes
	}

	// Sample uniformly: return every Nth element where N = len(allHashes) / maxSample
	result := make([]common.Hash, 0, maxSample)
	step := len(allHashes) / maxSample
	for i := 0; i < len(allHashes); i += step {
		result = append(result, allHashes[i])
		if len(result) >= maxSample {
			break
		}
	}

	return result
}

// selectReplyRoute returns a reply tunnel ID and gateway hash for DatabaseLookup queries.
// This enables firewalled routers to receive replies via tunnel-reply lookups.
// Returns empty values and ok=false when no valid inbound reply route is available.
//
// ReplyGateway must identify the inbound tunnel gateway router (IBGW), not our local router
// hash, because the sender targets the gateway that owns the ReplyTunnelID path.
func (kr *KademliaResolver) selectReplyRoute() ([4]byte, common.Hash, bool) {
	kr.mu.RLock()
	inboundPool := kr.inboundPool
	kr.mu.RUnlock()

	if inboundPool == nil {
		return [4]byte{}, common.Hash{}, false
	}

	inbound := inboundPool.SelectReplyTunnel()
	if inbound == nil {
		return [4]byte{}, common.Hash{}, false
	}

	replyID := inbound.GatewayTunnelID
	if replyID == 0 {
		replyID = inbound.ID
	}

	var replyTunnelID [4]byte
	binary.BigEndian.PutUint32(replyTunnelID[:], uint32(replyID))

	// ReplyGateway is the IBGW router's hash (not our own hash). For single-hop
	// inbound tunnels where Hops is empty, the gateway is the direct peer we sent
	// the tunnel build to. For multi-hop tunnels, it's the first hop's router hash.
	var replyGateway common.Hash
	if len(inbound.Hops) > 0 {
		replyGateway = inbound.Hops[0]
	} else {
		// Single-hop: we would need to know the peer we sent the build to.
		// For now, we don't support single-hop reply routing. Future optimization.
		return [4]byte{}, common.Hash{}, false
	}

	return replyTunnelID, replyGateway, true
}

// queryPeer sends a DatabaseLookup request to a specific peer and waits for a response.
// Returns the RouterInfo if found, or an error if the lookup failed or the peer doesn't have it.
// The exploration parameter controls whether to use exploration-type lookups (returning
// search suggestions) or normal lookups (returning the target RouterInfo or search suggestions).
func (kr *KademliaResolver) queryPeer(ctx context.Context, peer, target common.Hash, resolveSuggestedPeers, exploration bool) (*router_info.RouterInfo, error) {
	log.WithFields(logger.Fields{
		"at":     "queryPeer",
		"peer":   logutil.HashPrefixPlain(peer),
		"target": logutil.HashPrefixPlain(target),
	}).Debug("Querying peer for RouterInfo")

	// Snapshot transport and ourHash under read lock to avoid races
	// with SetTransport / SetOurHash called from another goroutine.
	// Note: exploration is now passed as a parameter, not read from kr.exploration.
	kr.mu.RLock()
	transport := kr.transport
	ourHash := kr.ourHash
	kr.mu.RUnlock()

	// Check if transport is configured
	if transport == nil {
		log.WithFields(logger.Fields{
			"at":     "queryPeer",
			"peer":   logutil.HashPrefixPlain(peer),
			"target": logutil.HashPrefixPlain(target),
			"reason": "no_transport",
		}).Debug("Transport not configured, using local-only lookup")
		return nil, oops.Errorf("transport not configured for remote lookups")
	}

	// Get the peer's RouterInfo from our database
	peerRI, err := kr.resolvePeerRouterInfo(ctx, peer, resolveSuggestedPeers)
	if err != nil {
		return nil, err
	}

	// Determine which hash to use as "from" in the lookup
	fromHash := ourHash
	var emptyHash common.Hash
	if fromHash == emptyHash {
		return nil, oops.Errorf("cannot query peer: our router hash is not set")
	}

	// Choose the lookup type: exploration lookups ask floodfills for routers we
	// don't yet know about, while normal lookups use RouterInfo semantics so peers
	// may return the requested RI directly when they have it (with search-reply
	// fallback otherwise).
	lookupType := i2np.DatabaseLookupFlagTypeRI
	var excludedPeers []common.Hash
	if exploration {
		lookupType = i2np.DatabaseLookupFlagTypeExploration
		// For exploratory lookups, include known peers in the exclude-set so
		// floodfills bias toward returning previously-unknown routers.
		// This reduces re-suggestion of already-known peers and improves growth.
		excludedPeers = kr.getKnownPeersSample(explorationExcludedPeerSampleSize)
	}

	// Attempt to use tunnel-reply for firewalled routers to enable them to receive
	// responses without direct reachability. This mirrors publisher.go behavior and
	// allows non-floodfill routers without public IP to grow their NetDB.
	replyTunnelID, replyGateway, hasReplyRoute := kr.selectReplyRoute()
	var lookup *i2np.DatabaseLookup
	if hasReplyRoute {
		lookup = i2np.NewDatabaseLookupWithTunnel(target, replyGateway, replyTunnelID, lookupType, excludedPeers)
		log.WithFields(logger.Fields{
			"at":           "queryPeer",
			"peer":         logutil.HashPrefixPlain(peer),
			"target":       logutil.HashPrefixPlain(target),
			"reply_type":   "tunnel",
			"reply_tunnel": binary.BigEndian.Uint32(replyTunnelID[:]),
		}).Debug("DatabaseLookup with tunnel-reply")
	} else {
		lookup = i2np.NewDatabaseLookup(target, fromHash, lookupType, excludedPeers)
		log.WithFields(logger.Fields{
			"at":         "queryPeer",
			"peer":       logutil.HashPrefixPlain(peer),
			"target":     logutil.HashPrefixPlain(target),
			"reply_type": "direct",
		}).Debug("DatabaseLookup with direct-reply")
	}

	// Send the lookup and wait for response
	responseData, msgType, err := transport.SendDatabaseLookup(ctx, *peerRI, lookup)
	if err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at":     "queryPeer",
			"peer":   logutil.HashPrefixPlain(peer),
			"target": logutil.HashPrefixPlain(target),
		}).Debug("DatabaseLookup failed")
		return nil, oops.Errorf("lookup failed: %w", err)
	}

	// Process the response based on message type
	return kr.processLookupResponse(responseData, msgType, target)
}

func (kr *KademliaResolver) resolvePeerRouterInfo(ctx context.Context, peerHash common.Hash, allowNetworkResolution bool) (*router_info.RouterInfo, error) {
	if peerRI := kr.getPeerRouterInfo(peerHash); peerRI != nil {
		return peerRI, nil
	}
	if !allowNetworkResolution {
		return nil, oops.Errorf("peer %x not found in local database", peerHash[:hashLogPrefixBytes])
	}

	resolveCtx, cancel := withClampedTimeout(ctx, peerResolutionTimeout)
	defer cancel()

	// Pass exploration=false to ensure nested peer resolution issues normal lookups
	// (not exploration-type), so we receive DatabaseStore responses for the target peer
	// instead of just DatabaseSearchReply suggestions. This allows the explorer to store
	// the resolved peer directly rather than delegating all growth to the prefetcher.
	peerRI, err := kr.iterativeLookupWithOptions(resolveCtx, peerHash, false, false)
	if err != nil {
		return nil, oops.Errorf("peer %x not found in local database and resolution failed: %w", peerHash[:hashLogPrefixBytes], err)
	}
	return peerRI, nil
}

func withClampedTimeout(ctx context.Context, max time.Duration) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return context.WithCancel(ctx)
		}
		if remaining < max {
			return context.WithTimeout(ctx, remaining)
		}
	}
	return context.WithTimeout(ctx, max)
}

// getPeerRouterInfo retrieves a peer's RouterInfo from the local database.
func (kr *KademliaResolver) getPeerRouterInfo(peerHash common.Hash) *router_info.RouterInfo {
	riChan := kr.NetworkDatabase.GetRouterInfo(peerHash)
	if riChan == nil {
		return nil
	}

	ri, ok := <-riChan
	if !ok {
		return nil
	}

	// Verify the RouterInfo is valid
	identHash, err := ri.IdentHash()
	if err != nil {
		return nil
	}

	var emptyHash common.Hash
	if identHash == emptyHash {
		return nil
	}

	return &ri
}

// processLookupResponse handles the response from a DatabaseLookup request.
// It parses either a DatabaseStore (success) or DatabaseSearchReply (not found, try these peers).
func (kr *KademliaResolver) processLookupResponse(data []byte, msgType int, targetHash common.Hash) (*router_info.RouterInfo, error) {
	switch msgType {
	case i2np.I2NPMessageTypeDatabaseStore:
		return kr.processDatabaseStoreResponse(data, targetHash)

	case i2np.I2NPMessageTypeDatabaseSearchReply:
		return kr.processDatabaseSearchReplyResponse(data, targetHash)

	default:
		return nil, oops.Errorf("unexpected response type: %d", msgType)
	}
}

// processDatabaseStoreResponse extracts a RouterInfo from a DatabaseStore message.
//
// A peer may answer a DatabaseLookup with a RouterInfo whose key is NOT the
// requested target — a "foreign" record it happens to hold (this is common when
// a peer answers opportunistically). Such a record is still a valid RouterInfo
// worth keeping, so we store it unconditionally to grow the NetDB, but we must
// not mistake it for the target: when the key does not match we return a nil
// RouterInfo (and no error) so the iterative lookup keeps walking toward the
// real target instead of terminating on the wrong record (I2P-D-2).
func (kr *KademliaResolver) processDatabaseStoreResponse(data []byte, targetHash common.Hash) (*router_info.RouterInfo, error) {
	dbStore, err := parseDatabaseStore(data)
	if err != nil {
		return nil, err
	}

	decompressed, err := decompressRouterInfoPayload(dbStore.GetStoreData())
	if err != nil {
		return nil, err
	}

	ri, _, err := router_info.ReadRouterInfo(decompressed)
	if err != nil {
		return nil, oops.Errorf("failed to parse RouterInfo: %w", err)
	}

	// Store the record regardless of whether it is the target: a foreign RI is
	// still useful for NetDB growth and DHT replication.
	kr.NetworkDatabase.StoreRouterInfo(ri)

	if dbStore.Key != targetHash {
		log.WithFields(logger.Fields{
			"at":       "processDatabaseStoreResponse",
			"expected": logutil.HashPrefixPlain(targetHash),
			"got":      logutil.HashPrefix(dbStore.Key),
		}).Debug("DatabaseStore key mismatch; stored foreign RouterInfo, not treating as target")
		return nil, nil
	}

	log.WithFields(logger.Fields{
		"at":     "processDatabaseStoreResponse",
		"target": logutil.HashPrefixPlain(targetHash),
	}).Debug("Successfully received RouterInfo from peer")

	return &ri, nil
}

// parseDatabaseStore unmarshals a DatabaseStore message and ensures it contains
// a RouterInfo. It does NOT compare the record key against the lookup target:
// that decision belongs to the caller, which stores foreign records but only
// returns a matching record as the resolved target (I2P-D-2).
func parseDatabaseStore(data []byte) (*i2np.DatabaseStore, error) {
	var dbStore i2np.DatabaseStore
	if err := dbStore.UnmarshalBinary(data); err != nil {
		return nil, oops.Errorf("failed to parse DatabaseStore: %w", err)
	}

	if !dbStore.IsRouterInfo() {
		return nil, oops.Errorf("response is not a RouterInfo (type=%d)", dbStore.StoreType)
	}

	return &dbStore, nil
}

// decompressRouterInfoPayload extracts and decompresses the gzip-compressed
// RouterInfo from a DatabaseStore payload. The payload format is a 2-byte
// big-endian compressed length followed by the compressed data.
func decompressRouterInfoPayload(storeData []byte) ([]byte, error) {
	if len(storeData) < databaseStoreLengthFieldSize {
		return nil, oops.Errorf("RouterInfo data too short")
	}

	compressedLen := int(binary.BigEndian.Uint16(storeData[:databaseStoreLengthFieldSize]))
	if len(storeData) < databaseStoreLengthFieldSize+compressedLen {
		return nil, oops.Errorf("RouterInfo data truncated: need %d bytes, have %d", databaseStoreLengthFieldSize+compressedLen, len(storeData))
	}

	compressedData := storeData[databaseStoreLengthFieldSize : databaseStoreLengthFieldSize+compressedLen]

	decompressed, err := gzipDecompress(compressedData)
	if err != nil {
		return nil, oops.Errorf("failed to decompress RouterInfo: %w", err)
	}

	log.WithFields(logger.Fields{
		"at":               "processDatabaseStoreResponse",
		"compressed_len":   compressedLen,
		"decompressed_len": len(decompressed),
	}).Debug("Decompressed RouterInfo from DatabaseStore")

	return decompressed, nil
}

// SearchReplyError is returned when a peer responds with a DatabaseSearchReply
// instead of a DatabaseStore. It contains the suggested peer hashes for iterative lookup,
// which the Kademlia resolver uses to steer the search toward peers closer to the target.
// See [I2P Spec: I2NP](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/i2np.rst) for the DatabaseSearchReply message format.
// See also [KademliaResolver].
type SearchReplyError struct {
	Suggestions []common.Hash
}

// Error returns a human-readable description of the SearchReplyError, including the number of suggested alternative peers.
func (e *SearchReplyError) Error() string {
	return fmt.Sprintf("peer did not have target, suggested %d alternatives", len(e.Suggestions))
}

// processDatabaseSearchReplyResponse handles a DatabaseSearchReply, which indicates
// the peer doesn't have the target but suggests other peers to try.
// Returns a SearchReplyError containing the suggested peer hashes for iterative lookup.
func (kr *KademliaResolver) processDatabaseSearchReplyResponse(data []byte, targetHash common.Hash) (*router_info.RouterInfo, error) {
	searchReply, err := i2np.ReadDatabaseSearchReply(data)
	if err != nil {
		return nil, oops.Errorf("failed to parse DatabaseSearchReply: %w", err)
	}

	if len(searchReply.PeerHashes) > 0 {
		log.WithFields(logger.Fields{
			"at":          "processDatabaseSearchReplyResponse",
			"target":      logutil.HashPrefixPlain(targetHash),
			"from":        logutil.HashPrefix(searchReply.From),
			"suggestions": len(searchReply.PeerHashes),
		}).Debug("Peer returned suggestions for iterative lookup")
	}

	return nil, &SearchReplyError{Suggestions: searchReply.PeerHashes}
}
