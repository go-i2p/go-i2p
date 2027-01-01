package netdb

import (
	"sync"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/logger"
)

const (
	defaultSuggestionLookupTimeout = 5 * time.Second
	defaultSuggestionCooldown      = 2 * time.Minute
	defaultSuggestionConcurrency   = 4
	maxUnknownLookups              = 32
)

// SearchReplyPrefetcher resolves DatabaseSearchReply peer suggestions into
// RouterInfos so future iterative lookups have a richer local frontier.
// It is intentionally best-effort: failures are logged at debug and do not
// affect the caller's message-processing path.
type SearchReplyPrefetcher struct {
	db       NetworkDatabase
	resolver *KademliaResolver

	lookupTimeout time.Duration
	cooldown      time.Duration
	sem           chan struct{}
	unknownSem    chan struct{} // Limits LookupUnknown

	mu          sync.Mutex
	lastAttempt map[common.Hash]time.Time
}

// NewSearchReplyPrefetcher constructs a SearchReplyPrefetcher backed by a
// transport-capable Kademlia resolver.
func NewSearchReplyPrefetcher(db NetworkDatabase, pool *tunnel.Pool, transport LookupTransport, ourHash common.Hash, lookupTimeout time.Duration, maxConcurrent int) *SearchReplyPrefetcher {
	if lookupTimeout <= 0 {
		lookupTimeout = defaultSuggestionLookupTimeout
	}
	if maxConcurrent <= 0 {
		maxConcurrent = defaultSuggestionConcurrency
	}

	resolver := NewKademliaResolverWithTransport(db, pool, transport, ourHash)
	if resolver != nil {
		resolver.SetExploration(false)
	}

	return &SearchReplyPrefetcher{
		db:            db,
		resolver:      resolver,
		lookupTimeout: lookupTimeout,
		cooldown:      defaultSuggestionCooldown,
		sem:           make(chan struct{}, maxConcurrent),
		unknownSem:    make(chan struct{}, maxUnknownLookups),
		lastAttempt:   make(map[common.Hash]time.Time),
	}
}

// HandleSearchReply implements i2np.SearchReplyHandler.
// It is invoked when a DatabaseSearchReply message arrives carrying suggested
// peer hashes, and it prefetches their RouterInfos so future lookups have a
// richer local frontier.
// See [I2P Spec: I2NP](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/i2np.rst) for the DatabaseSearchReply message.
// See also [SearchReplyPrefetcher], [NewSearchReplyPrefetcher].
func (p *SearchReplyPrefetcher) HandleSearchReply(key common.Hash, peerHashes []common.Hash) {
	if p == nil || p.resolver == nil || len(peerHashes) == 0 {
		return
	}
	// Each lookup brings new suggestions, and a full NetDB drops a router for
	// each one it learns, so this would never end.
	if enough, _ := enoughRouters(p.db); enough {
		return
	}

	for _, peerHash := range peerHashes {
		// Skip suggestions while busy: their lookups bring more suggestions, so
		// a queue would keep growing.
		select {
		case p.sem <- struct{}{}:
		default:
			return
		}
		if p.shouldSkipPeer(peerHash) {
			<-p.sem
			continue
		}

		safeGo("SearchReplyPrefetcher.prefetchPeer", func() {
			defer func() { <-p.sem }()
			p.prefetchPeer(key, peerHash)
		})
	}
}

func (p *SearchReplyPrefetcher) prefetchPeer(targetKey, peerHash common.Hash) {
	if p.hasLocalRouterInfo(peerHash) {
		return
	}

	if _, err := p.resolver.Lookup(peerHash, p.lookupTimeout); err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at":         "SearchReplyPrefetcher.prefetchPeer",
			"target_key": logutil.HashPrefix(targetKey),
			"peer":       logutil.HashPrefix(peerHash),
		}).Debug("Failed to resolve suggested peer RouterInfo")
		return
	}

	log.WithFields(logger.Fields{
		"at":         "SearchReplyPrefetcher.prefetchPeer",
		"target_key": logutil.HashPrefix(targetKey),
		"peer":       logutil.HashPrefix(peerHash),
	}).Debug("Resolved suggested peer RouterInfo")
}

// LookupUnknown looks up a router we have no RouterInfo for and calls found once
// it is stored. It returns false, without calling found, if the router is already
// known or too many lookups are running.
func (p *SearchReplyPrefetcher) LookupUnknown(router common.Hash, found func()) bool {
	if p == nil || p.resolver == nil || p.hasLocalRouterInfo(router) {
		return false
	}
	select {
	case p.unknownSem <- struct{}{}:
	default:
		return false
	}
	safeGo("SearchReplyPrefetcher.LookupUnknown", func() {
		defer func() { <-p.unknownSem }()
		if _, err := p.resolver.Lookup(router, p.lookupTimeout); err != nil {
			log.WithError(err).WithFields(logger.Fields{
				"at":   "SearchReplyPrefetcher.LookupUnknown",
				"peer": logutil.HashPrefix(router),
			}).Debug("Failed to look up unknown router")
			return
		}
		found()
	})
	return true
}

func (p *SearchReplyPrefetcher) shouldSkipPeer(peerHash common.Hash) bool {
	now := time.Now()

	p.mu.Lock()
	defer p.mu.Unlock()

	if last, ok := p.lastAttempt[peerHash]; ok {
		if now.Sub(last) < p.cooldown {
			return true
		}
	}
	p.lastAttempt[peerHash] = now
	return false
}

func (p *SearchReplyPrefetcher) hasLocalRouterInfo(peerHash common.Hash) bool {
	if p.db == nil {
		return false
	}

	ch := p.db.GetRouterInfo(peerHash)
	if ch == nil {
		return false
	}

	ri, ok := <-ch
	if !ok {
		return false
	}

	_, err := ri.IdentHash()
	return err == nil
}

// SetOurHash updates the prefetcher's resolver with our router identity hash.
// This is called when the router's identity becomes available after startup.
// If ourHash was initially zero, this repairs the prefetcher so it can perform
// lookups instead of silently rejecting them.
func (p *SearchReplyPrefetcher) SetOurHash(hash common.Hash) {
	if p == nil || p.resolver == nil {
		return
	}
	p.resolver.SetOurHash(hash)
}
