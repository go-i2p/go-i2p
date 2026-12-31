package bootstrap

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net/http/httptrace"
	"time"

	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/crypto/rand"
	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/go-i2p/go-i2p/lib/netdb/reseed"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// ReseedResult holds the result from a single reseed server fetch operation.
type ReseedResult struct {
	// ServerURL is the URL of the reseed server
	ServerURL string
	// RouterInfos contains the successfully retrieved and validated RouterInfos
	RouterInfos []router_info.RouterInfo
	// Error contains any error that occurred during the fetch
	Error error
	// Duration is how long the fetch took
	Duration time.Duration
}

// logMultiServerReseedStart logs the start of a multi-server reseed operation.
func logMultiServerReseedStart(minServers, totalServers int, strategy string) {
	// Logging consolidated to error paths only
}

// validateReseedResults checks if enough servers responded and returns an error if not.
func validateReseedResults(successfulResults, results []ReseedResult, minServers int) error {
	if len(successfulResults) >= minServers {
		return nil
	}
	log.WithFields(logger.Fields{
		"at":                 "(ReseedBootstrap) MultiServerReseed",
		"phase":              "bootstrap",
		"reason":             "insufficient successful reseed servers",
		"successful_servers": len(successfulResults),
		"min_required":       minServers,
		"total_attempted":    len(results),
	}).Error("multi-server reseed failed: insufficient servers responded")
	return oops.Errorf("insufficient reseed servers: got %d, need %d",
		len(successfulResults), minServers)
}

// allowsSingleServer reports whether one good server may do when no other answers.
// It may not when the operator asked for more servers than the default, or for
// RouterInfos that several servers agree on.
func (rb *ReseedBootstrap) allowsSingleServer() bool {
	return rb.config.MinReseedServers <= config.DefaultMinReseedServers &&
		rb.config.ReseedStrategy != config.ReseedStrategyIntersection
}

// acceptsSingleServer reports whether the only good answer is used. Every
// configured server must have been asked, and the answer must hold enough
// RouterInfos to start the router.
func (rb *ReseedBootstrap) acceptsSingleServer(ctx context.Context, successful, results []ReseedResult) bool {
	if !rb.allowsSingleServer() || len(successful) != 1 ||
		len(results) < len(rb.config.ReseedServers) || errors.Is(ctx.Err(), context.Canceled) {
		return false
	}
	floor := rb.config.EmergencyReseedFloor
	if floor <= 0 {
		floor = config.DefaultEmergencyReseedFloor
	}
	if len(successful[0].RouterInfos) < floor {
		return false
	}
	log.WithFields(logger.Fields{
		"at":              "(ReseedBootstrap) MultiServerReseed",
		"phase":           "bootstrap",
		"reason":          "no other reseed server gave a usable answer",
		"server_url":      successful[0].ServerURL,
		"router_count":    len(successful[0].RouterInfos),
		"min_required":    rb.config.MinReseedServers,
		"total_attempted": len(results),
	}).Warn("using RouterInfos from a single reseed server")
	return true
}

// logMultiServerReseedComplete logs successful completion of multi-server reseed.
func logMultiServerReseedComplete(successfulCount, combinedCount int, strategy string) {
	// Logging consolidated to error paths only
}

// newShuffleRng creates a new random source for shuffling operations.
func newShuffleRng() *rand.Rand {
	return rand.New(rand.NewSource(time.Now().UnixNano()))
}

// shuffleRouterInfos randomizes the order of router infos unless random weighted strategy is used.
func (rb *ReseedBootstrap) shuffleRouterInfos(combined []router_info.RouterInfo) {
	if rb.config.ReseedStrategy == config.ReseedStrategyRandom {
		return
	}
	rng := newShuffleRng()
	rng.Shuffle(len(combined), func(i, j int) {
		combined[i], combined[j] = combined[j], combined[i]
	})
}

// MultiServerReseed fetches RouterInfos from multiple servers concurrently
// and applies the configured strategy to combine results.
// It requires at least MinReseedServers successful responses, unless
// acceptsSingleServer allows the only one.
func (rb *ReseedBootstrap) MultiServerReseed(ctx context.Context, n int) ([]router_info.RouterInfo, error) {
	minServers := rb.config.MinReseedServers
	if minServers < 1 {
		minServers = 1
	}

	servers := rb.rankServersByHealth()
	logMultiServerReseedStart(minServers, len(servers), rb.config.ReseedStrategy)

	results := rb.fetchFromServers(ctx, servers, minServers)
	successfulResults := filterSuccessful(results)

	if !rb.acceptsSingleServer(ctx, successfulResults, results) {
		if err := validateReseedResults(successfulResults, results, minServers); err != nil {
			return nil, err
		}
	}

	combined := rb.applyStrategy(successfulResults)
	rb.shuffleRouterInfos(combined)

	if n > 0 && len(combined) > n {
		combined = combined[:n]
	}

	logMultiServerReseedComplete(len(successfulResults), len(combined), rb.config.ReseedStrategy)
	return combined, nil
}

// shuffleServers returns a randomized copy of configured servers
// to distribute load and avoid always hitting the same servers first.
func (rb *ReseedBootstrap) shuffleServers() []*config.ReseedConfig {
	servers := make([]*config.ReseedConfig, len(rb.config.ReseedServers))
	copy(servers, rb.config.ReseedServers)

	rng := newShuffleRng()
	rng.Shuffle(len(servers), func(i, j int) {
		servers[i], servers[j] = servers[j], servers[i]
	})
	return servers
}

// rankServersByHealth returns a copy of the configured servers ordered so that
// historically healthy (fast and reliable) servers are tried first.
//
// The servers are first shuffled (preserving the privacy property of not always
// contacting the same servers first) and then stably sorted by descending health score.
// Because the sort is stable, servers with equal scores — including all servers with no
// recorded history, which is the case on the very first reseed — keep their random
// order, so the ranking degrades gracefully to a plain shuffle when no health data
// exists yet.
func (rb *ReseedBootstrap) rankServersByHealth() []*config.ReseedConfig {
	servers := rb.shuffleServers()
	if rb.health == nil {
		return servers
	}

	urls := make([]string, len(servers))
	for i, s := range servers {
		urls[i] = s.URL
	}
	rankedURLs := rb.health.rank(urls)

	ranked := make([]*config.ReseedConfig, 0, len(servers))
	for _, url := range rankedURLs {
		for _, s := range servers {
			if s.URL == url {
				ranked = append(ranked, s)
				break
			}
		}
	}
	return ranked
}

// reseedRound asks reseed servers in order and collects their answers. Only the
// goroutine running fetchFromServers uses it; fetches report through the channels.
type reseedRound struct {
	rb         *ReseedBootstrap
	servers    []*config.ReseedConfig
	minServers int
	asked      int
	success    int
	results    []ReseedResult
	answers    chan ReseedResult
	progress   chan struct{}
}

// open reports whether the round still needs, and can get, an answer.
func (r *reseedRound) open() bool {
	return r.success < r.minServers && len(r.results) < r.asked
}

// ask contacts up to n servers that were not asked yet, unless enough answered.
func (r *reseedRound) ask(ctx context.Context, n int) {
	ctx = httptrace.WithClientTrace(ctx, r.progressTrace())
	for ; n > 0 && r.success < r.minServers && r.asked < len(r.servers); n-- {
		server := r.servers[r.asked]
		r.asked++
		go func() { r.answers <- r.rb.fetchFromSingleServer(ctx, server) }()
	}
}

// progressTrace reports each step a server completes, so that a slow network is
// not mistaken for silent servers.
func (r *reseedRound) progressTrace() *httptrace.ClientTrace {
	step := func(err error) {
		if err != nil {
			return
		}
		select {
		case r.progress <- struct{}{}:
		default:
		}
	}
	return &httptrace.ClientTrace{
		ConnectDone:          func(_, _ string, err error) { step(err) },
		TLSHandshakeDone:     func(_ tls.ConnectionState, err error) { step(err) },
		GotFirstResponseByte: func() { step(nil) },
	}
}

func (r *reseedRound) record(result ReseedResult) {
	r.results = append(r.results, result)
	if result.Error == nil && len(result.RouterInfos) > 0 {
		r.success++
	}
}

// onlySecondSourceMissing reports whether every server was asked and one good
// answer, which may do on its own, is in.
func (r *reseedRound) onlySecondSourceMissing() bool {
	return r.asked == len(r.servers) && r.success > 0 && r.rb.allowsSingleServer()
}

// collect gathers answers until minServers are good, every server has answered,
// or the wait for a second source is over. A silent server does not hold its slot:
// more servers are asked when nothing happens for reseedHedgeDelay.
func (r *reseedRound) collect(ctx context.Context) {
	silence := time.NewTimer(reseedHedgeDelay)
	defer silence.Stop()
	var grace <-chan time.Time
	for r.open() {
		if grace == nil && r.onlySecondSourceMissing() {
			grace = time.After(reseedSecondSourceGrace)
		}
		select {
		case result := <-r.answers:
			r.record(result)
			r.ask(ctx, 1)
		case <-r.progress:
		case <-silence.C:
			r.ask(ctx, maxConcurrentReseedServers)
		case <-grace:
			return
		case <-ctx.Done():
			return
		}
		silence.Reset(reseedHedgeDelay)
	}
}

// fetchFromServers fetches from servers concurrently, see collect for when it stops,
// and returns one result per server asked. Requests still running at the end are
// cancelled to avoid unnecessary network exposure.
func (rb *ReseedBootstrap) fetchFromServers(ctx context.Context, servers []*config.ReseedConfig, minServers int) []ReseedResult {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	round := &reseedRound{
		rb:         rb,
		servers:    servers,
		minServers: minServers,
		answers:    make(chan ReseedResult, len(servers)),
		progress:   make(chan struct{}, 1),
	}
	round.ask(ctx, maxConcurrentReseedServers)
	round.collect(ctx)

	cancel()
	for len(round.results) < round.asked {
		round.record(<-round.answers)
	}
	return round.results
}

// fetchFromSingleServer fetches RouterInfos from a single reseed server.
//
// The request is bounded by a per-server timeout (reseedRequestTimeout) derived from the
// passed context, so a slow or unresponsive server is cut off rather than blocking the
// whole reseed. Because the derived context is also cancelled when the parent context is
// cancelled (the overall ReseedTimeout, or the early-exit cancel once enough servers
// succeed), in-flight requests are actually aborted in both cases.
func (rb *ReseedBootstrap) fetchFromSingleServer(ctx context.Context, server *config.ReseedConfig) ReseedResult {
	startTime := time.Now()

	log.WithFields(logger.Fields{
		"at":         "(ReseedBootstrap) fetchFromSingleServer",
		"phase":      "bootstrap",
		"reason":     "fetching from server",
		"server_url": server.URL,
	}).Debug("starting fetch from reseed server")

	// Check context before making request
	if ctx.Err() != nil {
		return ReseedResult{
			ServerURL: server.URL,
			Error:     ctx.Err(),
			Duration:  time.Since(startTime),
		}
	}

	// Derive a per-server timeout so a single slow server cannot stall the reseed.
	// The derived context is also cancelled when the parent is cancelled, so the
	// early-exit "enough servers succeeded" cancel and the overall ReseedTimeout both
	// abort this in-flight request.
	reseedCtx, cancel := context.WithTimeout(ctx, reseedRequestTimeout)
	defer cancel()

	reseeder := reseed.NewReseed()
	routerInfos, err := reseeder.SingleReseedWithContext(reseedCtx, server.URL)
	duration := time.Since(startTime)

	if err != nil {
		rb.recordReseedFailure(server.URL)
		log.WithError(err).WithFields(logger.Fields{
			"at":          "(ReseedBootstrap) fetchFromSingleServer",
			"phase":       "bootstrap",
			"reason":      "fetch failed",
			"server_url":  server.URL,
			"duration_ms": duration.Milliseconds(),
		}).Warn("reseed fetch failed")
		return ReseedResult{
			ServerURL: server.URL,
			Error:     err,
			Duration:  duration,
		}
	}

	// Validate and filter RouterInfos
	validRouterInfos := rb.validateAndFilterRouterInfos(routerInfos, server.URL)

	rb.recordReseedSuccess(server.URL, duration)

	log.WithFields(logger.Fields{
		"at":            "(ReseedBootstrap) fetchFromSingleServer",
		"phase":         "bootstrap",
		"reason":        "fetch completed",
		"server_url":    server.URL,
		"duration_ms":   duration.Milliseconds(),
		"total_fetched": len(routerInfos),
		"valid_count":   len(validRouterInfos),
	}).Info("reseed fetch completed")

	return ReseedResult{
		ServerURL:   server.URL,
		RouterInfos: validRouterInfos,
		Duration:    duration,
	}
}

// recordReseedSuccess records a successful reseed from the server in the health tracker.
// It is a no-op when no tracker is present (e.g. in tests that construct ReseedBootstrap
// directly without going through NewReseedBootstrap).
func (rb *ReseedBootstrap) recordReseedSuccess(url string, duration time.Duration) {
	if rb.health != nil {
		rb.health.recordSuccess(url, duration)
	}
}

// recordReseedFailure records a failed reseed from the server in the health tracker.
// It is a no-op when no tracker is present.
func (rb *ReseedBootstrap) recordReseedFailure(url string) {
	if rb.health != nil {
		rb.health.recordFailure(url)
	}
}

// applyStrategy combines RouterInfos according to the configured strategy.
func (rb *ReseedBootstrap) applyStrategy(results []ReseedResult) []router_info.RouterInfo {
	switch rb.config.ReseedStrategy {
	case config.ReseedStrategyIntersection:
		return rb.intersectionStrategy(results)
	case config.ReseedStrategyRandom:
		return rb.randomWeightedStrategy(results)
	default: // config.ReseedStrategyUnion
		return rb.unionStrategy(results)
	}
}

// unionStrategy returns all unique RouterInfos from any server.
// This provides the largest possible peer set.
func (rb *ReseedBootstrap) unionStrategy(results []ReseedResult) []router_info.RouterInfo {
	seen := collectUniqueRouterInfos(results)
	combined := buildCombinedList(seen)

	log.WithFields(logger.Fields{
		"at":             "(ReseedBootstrap) unionStrategy",
		"phase":          "bootstrap",
		"reason":         "union strategy applied",
		"server_count":   len(results),
		"unique_routers": len(combined),
	}).Debug("union strategy completed")

	return combined
}

// collectUniqueRouterInfos aggregates unique RouterInfos from all results.
func collectUniqueRouterInfos(results []ReseedResult) map[string]router_info.RouterInfo {
	seen := make(map[string]router_info.RouterInfo)

	for _, r := range results {
		for _, ri := range r.RouterInfos {
			hash, ok := validRouterInfoHash(ri)
			if !ok {
				continue // skip RouterInfos with broken identity hashes
			}
			if _, exists := seen[hash]; !exists {
				seen[hash] = ri
			}
		}
	}

	return seen
}

// buildCombinedList converts a map of unique RouterInfos to a slice.
func buildCombinedList(seen map[string]router_info.RouterInfo) []router_info.RouterInfo {
	combined := make([]router_info.RouterInfo, 0, len(seen))
	for _, ri := range seen {
		combined = append(combined, ri)
	}
	return combined
}

// filterByCount filters RouterInfos by their count, returning only those
// that appear exactly the specified number of times.
func filterByCount(ric *routerInfoCounts, requiredCount int) []router_info.RouterInfo {
	var filtered []router_info.RouterInfo
	for hash, count := range ric.counts {
		if count == requiredCount {
			filtered = append(filtered, ric.riMap[hash])
		}
	}
	return filtered
}

// intersectionStrategy returns only RouterInfos present in ALL server responses.
// This provides stronger validation but may result in fewer peers.
func (rb *ReseedBootstrap) intersectionStrategy(results []ReseedResult) []router_info.RouterInfo {
	if len(results) == 0 {
		return nil
	}

	ric := aggregateRouterInfos(results)
	intersection := filterByCount(ric, len(results))

	log.WithFields(logger.Fields{
		"at":                   "(ReseedBootstrap) intersectionStrategy",
		"phase":                "bootstrap",
		"reason":               "intersection strategy applied",
		"server_count":         len(results),
		"intersection_routers": len(intersection),
	}).Debug("intersection strategy completed")

	return intersection
}

// routerInfoCounts holds aggregated counts and RouterInfo mappings from multiple servers.
type routerInfoCounts struct {
	counts map[string]int
	riMap  map[string]router_info.RouterInfo
}

// newRouterInfoCounts creates an initialized routerInfoCounts struct.
func newRouterInfoCounts() *routerInfoCounts {
	return &routerInfoCounts{
		counts: make(map[string]int),
		riMap:  make(map[string]router_info.RouterInfo),
	}
}

// aggregateRouterInfos counts appearances of each RouterInfo across results.
// Each RouterInfo is counted once per server (no double-counting within a server).
func aggregateRouterInfos(results []ReseedResult) *routerInfoCounts {
	ric := newRouterInfoCounts()
	for _, r := range results {
		seen := make(map[string]bool)
		for _, ri := range r.RouterInfos {
			hash, ok := validRouterInfoHash(ri)
			if !ok {
				continue // skip RouterInfos with broken identity hashes
			}
			if !seen[hash] {
				ric.counts[hash]++
				seen[hash] = true
				ric.riMap[hash] = ri
			}
		}
	}
	return ric
}

// buildWeightedList creates a weighted list where RouterInfos appear
// multiple times based on how many servers returned them.
func buildWeightedList(ric *routerInfoCounts) []router_info.RouterInfo {
	var weighted []router_info.RouterInfo
	for hash, count := range ric.counts {
		ri := ric.riMap[hash]
		for i := 0; i < count; i++ {
			weighted = append(weighted, ri)
		}
	}
	return weighted
}

// shuffleRouterInfos shuffles the given slice in place using a random source.
func shuffleRouterInfos(infos []router_info.RouterInfo) {
	rng := newShuffleRng()
	rng.Shuffle(len(infos), func(i, j int) {
		infos[i], infos[j] = infos[j], infos[i]
	})
}

// deduplicateRouterInfos removes duplicates while preserving order.
func deduplicateRouterInfos(infos []router_info.RouterInfo) []router_info.RouterInfo {
	seen := make(map[string]bool)
	var result []router_info.RouterInfo
	for _, ri := range infos {
		hash, ok := validRouterInfoHash(ri)
		if !ok {
			continue // skip RouterInfos with broken identity hashes
		}
		if !seen[hash] {
			result = append(result, ri)
			seen[hash] = true
		}
	}
	return result
}

// randomWeightedStrategy randomly selects RouterInfos, weighted by how many servers returned each.
// RouterInfos returned by multiple servers are more likely to appear earlier in the result,
// making them more likely to be selected when the caller applies a limit.
// The algorithm shuffles a weighted list (where each RouterInfo appears count times),
// then deduplicates by taking the first occurrence of each entry.
// Because higher-weighted items have more copies in the shuffled list,
// they are statistically more likely to appear earlier after the shuffle.
func (rb *ReseedBootstrap) randomWeightedStrategy(results []ReseedResult) []router_info.RouterInfo {
	ric := aggregateRouterInfos(results)
	weighted := buildWeightedList(ric)
	shuffleRouterInfos(weighted)

	// Deduplicate by first occurrence in the shuffled weighted list.
	// Higher-weighted entries (more copies) are more likely to have an
	// earlier first occurrence, providing the weighted selection bias.
	result := deduplicateRouterInfos(weighted)

	log.WithFields(logger.Fields{
		"at":             "(ReseedBootstrap) randomWeightedStrategy",
		"phase":          "bootstrap",
		"reason":         "random weighted strategy applied",
		"server_count":   len(results),
		"unique_routers": len(result),
	}).Debug("random weighted strategy completed")

	return result
}

// routerInfoHash generates a unique hash for a RouterInfo based on its identity.
// Unlike GetRouterHashString which truncates for logging, this returns the full hash
// for accurate deduplication in strategy functions.
// Returns empty string if the identity hash cannot be computed, indicating
// the RouterInfo should be excluded from strategy processing.
func routerInfoHash(ri router_info.RouterInfo) string {
	hash, err := ri.IdentHash()
	if err != nil {
		// Return empty string; callers must skip entries with empty hash
		// to prevent all errored RouterInfos from colliding on the same key.
		return ""
	}
	return hex.EncodeToString(hash[:])
}

// validRouterInfoHash returns the hash for a RouterInfo if valid, or an empty string
// indicating the RouterInfo should be skipped. The boolean result indicates validity.
func validRouterInfoHash(ri router_info.RouterInfo) (string, bool) {
	hash := routerInfoHash(ri)
	if hash == "" {
		return "", false
	}
	return hash, true
}

// filterSuccessful returns only successful ReseedResults (no error and has RouterInfos).
func filterSuccessful(results []ReseedResult) []ReseedResult {
	var successful []ReseedResult
	for _, r := range results {
		if r.Error == nil && len(r.RouterInfos) > 0 {
			successful = append(successful, r)
		}
	}
	return successful
}
