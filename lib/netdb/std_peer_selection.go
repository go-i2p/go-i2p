package netdb

import (
	"fmt"
	"math"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/go-i2p/crypto/rand"
	"github.com/samber/oops"

	"github.com/go-i2p/logger"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_address"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/bootstrap"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
)

// maxRouterInfoAge is the maximum age of a RouterInfo before it is considered
// too stale for tunnel building. Peers with stale RIs may have rotated their
// X25519 encryption keys, causing STBM record decryption failures.
// Java I2P accepts reseed-sourced RIs up to 48 hours old during bootstrapping.
// Using 48 hours here matches that tolerance and avoids rejecting all reseed
// peers on a cold start when no fresh NetDB data is available.
const maxRouterInfoAge = 48 * time.Hour

// capsAllowsTunnelParticipation returns true when the router's caps string
// indicates it is willing to participate as a tunnel hop. The caps string is
// treated as an explicit opt-out signal only: a router is excluded when it
// advertises 'H' (hidden — refuses to participate in others' tunnels) or 'U'
// (unreachable — it declares it cannot receive forwarded build records from a
// preceding hop).
//
// The 'R' (reachable) letter is deliberately NOT required. Reachability is
// enforced independently by hasReachableAddress, which only admits peers with a
// usable NTCP2/SSU2 host:port or SSU2 introducer. Requiring 'R' here was too
// strict: i2pd and many real routers (notably floodfills) advertise caps such
// as "Of" (bandwidth tier 'O' + floodfill 'f') without any reachability letter,
// so demanding 'R' collapsed the entire candidate set to zero and no tunnel
// could ever form. A published host:port is treated as reachable by default,
// matching Java I2P and i2pd behavior.
//
// RouterInfo.RouterCapabilities() may include a leading I2P length byte, so
// substring matching is used rather than equality.
func capsAllowsTunnelParticipation(caps string) bool {
	// 'H' (hidden) and 'U' (unreachable) are explicit opt-outs from tunnel
	// participation. 'U' wins over 'R' when both are present (a malformed
	// advertisement): the router's own "I cannot be reached" declaration is the
	// authoritative signal.
	if strings.ContainsRune(caps, 'H') {
		return false
	}
	if strings.ContainsRune(caps, 'U') {
		return false
	}
	return true
}

// GetAllRouterInfos returns all cached RouterInfos as a slice.
// It provides a snapshot of every RouterInfo currently in the NetDB, which
// peer selection and exploration use as the pool of known routers.
// See also [SelectPeers], [SelectFloodfillRouters].
func (db *StdNetDB) GetAllRouterInfos() (ri []router_info.RouterInfo) {
	log.WithFields(logger.Fields{
		"at":     "StdNetDB.GetAllRouterInfos",
		"reason": "bulk_retrieval",
	}).Debug("getting all RouterInfos")
	db.riCache.mu.RLock()
	ri = make([]router_info.RouterInfo, 0, len(db.riCache.entries))
	for _, e := range db.riCache.entries {
		if e.RouterInfo != nil {
			ri = append(ri, *e.RouterInfo)
		}
	}
	db.riCache.mu.RUnlock()
	return ri
}

// buildExcludeMap creates a map for fast hash lookup during peer filtering
func (db *StdNetDB) buildExcludeMap(exclude []common.Hash) map[common.Hash]bool {
	excludeMap := make(map[common.Hash]bool)
	for _, hash := range exclude {
		excludeMap[hash] = true
	}
	return excludeMap
}

// hasReachableAddress checks if a router is reachable via any supported transport:
// - Direct NTCP2 or SSU2 (host+port present)
// - SSU2 via introducers (ih0 key set)
// Returns (direct bool, viaIntroducer bool). Both false means no reachable address.
func hasReachableAddress(ri *router_info.RouterInfo) (direct, viaIntroducer bool) {
	if ri == nil {
		return false, false
	}
	if bootstrap.HasDirectConnectivity(*ri) {
		return true, false
	}
	if bootstrap.HasSSU2IntroducerConnectivity(*ri) {
		return false, true
	}
	return false, false
}

// filterAvailablePeers filters RouterInfos excluding specified hashes and checking reachability.
// Results are sorted by PeerTracker reliability score (reliable peers first).
func (db *StdNetDB) filterAvailablePeers(allRouterInfos []router_info.RouterInfo, excludeMap map[common.Hash]bool) []router_info.RouterInfo {
	stats := &peerFilterStats{}
	available := db.collectAvailablePeers(allRouterInfos, excludeMap, stats)
	logPeerFilteringResults(allRouterInfos, available, stats)
	db.sortPeersByReliability(available)
	return available
}

// sortPeersByReliability sorts peers in descending order of PeerTracker reliability score.
// Reliable peers (high success rate) appear first, unknown peers in the middle,
// and less reliable peers last.
func (db *StdNetDB) sortPeersByReliability(peers []router_info.RouterInfo) {
	if db.PeerTracker == nil || len(peers) < 2 {
		return
	}
	sort.SliceStable(peers, func(i, j int) bool {
		hashI, errI := peers[i].IdentHash()
		hashJ, errJ := peers[j].IdentHash()
		if errI != nil || errJ != nil {
			return errI == nil // peers with valid hashes first
		}
		return db.PeerTracker.ScorePeer(hashI) > db.PeerTracker.ScorePeer(hashJ)
	})
}

// peerFilterStats tracks filtering statistics for peer selection.
type peerFilterStats struct {
	skippedExcluded     int
	skippedNoAddresses  int
	skippedNotReachable int // no NTCP2/SSU2 direct address and no SSU2 introducer
	skippedHashError    int
	skippedStale        int
	skippedNoRCap       int // caps advertises 'U' or 'H' (explicit opt-out) — cannot be a tunnel hop
	directCount         int // accepted with direct NTCP2 or SSU2 connectivity
	viaIntroducer       int // accepted via SSU2 introducers
}

// collectAvailablePeers iterates through RouterInfos and filters out invalid or excluded peers.
// Accepted peers are those reachable directly (NTCP2 or SSU2 with host+port) or
// via SSU2 introducers.
func (db *StdNetDB) collectAvailablePeers(allRouterInfos []router_info.RouterInfo, excludeMap map[common.Hash]bool, stats *peerFilterStats) []router_info.RouterInfo {
	var available []router_info.RouterInfo

	for _, ri := range allRouterInfos {
		if shouldSkipPeer(ri, excludeMap, db.PeerTracker, stats) {
			continue
		}
		direct, viaIntro := hasReachableAddress(&ri)
		switch {
		case direct:
			stats.directCount++
			available = append(available, ri)
		case viaIntro:
			stats.viaIntroducer++
			available = append(available, ri)
		default:
			stats.skippedNotReachable++
		}
	}

	return available
}

// shouldSkipPeer determines if a peer should be filtered out based on various criteria.
func shouldSkipPeer(ri router_info.RouterInfo, excludeMap map[common.Hash]bool, tracker *PeerTracker, stats *peerFilterStats) bool {
	riHash, err := ri.IdentHash()
	if err != nil {
		log.WithError(err).Debug("Failed to get router hash, skipping router")
		stats.skippedHashError++
		return true
	}

	skipChecks := []func() bool{
		func() bool { return shouldSkipExcluded(riHash, excludeMap, stats) },
		func() bool { return shouldSkipNoAddresses(ri, stats) },
		func() bool { return classifyStalePeer(riHash, tracker, stats) },
		func() bool { return shouldSkipNoCaps(ri, riHash, stats) },
		func() bool { return shouldSkipOldRouterInfo(ri, riHash, stats) },
	}

	for _, shouldSkip := range skipChecks {
		if shouldSkip() {
			return true
		}
	}

	return false
}

// shouldSkipExcluded checks if the peer is in the exclude map.
func shouldSkipExcluded(riHash common.Hash, excludeMap map[common.Hash]bool, stats *peerFilterStats) bool {
	if excludeMap[riHash] {
		stats.skippedExcluded++
		return true
	}
	return false
}

// shouldSkipNoAddresses checks if the peer has no addresses.
func shouldSkipNoAddresses(ri router_info.RouterInfo, stats *peerFilterStats) bool {
	if len(ri.RouterAddresses()) == 0 {
		stats.skippedNoAddresses++
		return true
	}
	return false
}

// classifyStalePeer records stale peer status for observability but does not
// hard-exclude the peer from selection. Hard exclusion can starve candidate
// sets under transient network churn.
func classifyStalePeer(riHash common.Hash, tracker *PeerTracker, stats *peerFilterStats) bool {
	if tracker != nil && tracker.IsLikelyStale(riHash) {
		log.WithFields(logger.Fields{
			"peer_hash": logutil.HashPrefixPlain(riHash),
			"reason":    "peer_marked_stale_by_tracker",
		}).Debug("Classified peer as stale (kept eligible with lower priority)")
		stats.skippedStale++
	}
	return false
}

// shouldSkipNoCaps checks if the peer's capabilities opt it out of tunnel
// participation.
func shouldSkipNoCaps(ri router_info.RouterInfo, riHash common.Hash, stats *peerFilterStats) bool {
	// Tunnel hop participation is disqualifed only by an explicit opt-out: 'H'
	// (hidden) or 'U' (unreachable). Without this filter, hidden and unreachable
	// peers are picked as middle/end hops, the preceding hop fails to forward the
	// build record to them, and every exploratory build expires without a reply
	// (RCA: 100% exploratory tunnel build expiration). The 'R' letter is not
	// required — reachability is enforced by hasReachableAddress — so routers
	// advertising caps like i2pd's "Of" remain eligible.
	if !capsAllowsTunnelParticipation(ri.RouterCapabilities()) {
		log.WithFields(logger.Fields{
			"peer_hash": logutil.HashPrefixPlain(riHash),
			"caps":      ri.RouterCapabilities(),
			"reason":    "caps_advertises_U_or_H",
		}).Debug("Skipping peer ineligible to participate in tunnels")
		stats.skippedNoRCap++
		return true
	}
	return false
}

// shouldSkipOldRouterInfo checks if the RouterInfo is too old.
func shouldSkipOldRouterInfo(ri router_info.RouterInfo, riHash common.Hash, stats *peerFilterStats) bool {
	// Reject RouterInfos that are too old. Peers may rotate their X25519
	// encryption keys; if we encrypt STBM records with a stale key the
	// remote peer cannot decrypt the record and silently drops the message.
	if published := ri.Published(); published != nil {
		age := time.Since(published.Time())
		if age > maxRouterInfoAge {
			log.WithFields(logger.Fields{
				"peer_hash": logutil.HashPrefixPlain(riHash),
				"ri_age_s":  int(age.Seconds()),
				"reason":    "router_info_too_old",
			}).Debug("Skipping peer with stale RouterInfo")
			stats.skippedStale++
			return true
		}
	}
	return false
}

// logPeerFilteringResults logs detailed peer filtering statistics.
func logPeerFilteringResults(allRouterInfos, available []router_info.RouterInfo, stats *peerFilterStats) {
	log.WithFields(logger.Fields{
		"at":                    "filterAvailablePeers",
		"phase":                 "peer_filtering",
		"total":                 len(allRouterInfos),
		"available":             len(available),
		"direct":                stats.directCount,
		"via_introducer":        stats.viaIntroducer,
		"skipped_excluded":      stats.skippedExcluded,
		"skipped_no_addresses":  stats.skippedNoAddresses,
		"skipped_not_reachable": stats.skippedNotReachable,
		"skipped_stale":         stats.skippedStale,
		"skipped_no_r_cap":      stats.skippedNoRCap,
		"skipped_hash_error":    stats.skippedHashError,
		"usability_ratio":       fmt.Sprintf("%.1f%%", float64(len(available))*100.0/float64(len(allRouterInfos))),
	}).Debug("Peer filtering complete")
}

// selectRandomPeers selects the requested number of peers from the available
// pool. The pool here is one reachability tier (established / connecting /
// dial-on-demand), each of which SelectPeers draws from in turn.
//
// Selection is a weighted random sample without replacement (I2P-017): each
// candidate is assigned an exponential-race key and the count smallest keys
// win. The weight combines two spec signals:
//
//   - the per-pool Kademlia XOR-distance ordering key (spec 'should'), so
//     candidates closer to us in the keyspace are modestly favored; and
//   - the PeerTracker reliability score, applied exponentially, so proven-good
//     hops are favored over proven-bad ones.
//
// The draw uses the CSPRNG (crypto/rand), so it remains a genuine random
// sample rather than a deterministic top-N — the spec permits uniform
// selection, and weighting is a soft preference layered on top, not a hard
// filter. When neither an our-hash provider nor a PeerTracker is wired (cold
// start, or unit tests with unkeyed RouterInfos), every candidate gets equal
// weight and the race reduces to a uniform CSPRNG permutation — exactly the
// previous behavior.
//
// The resulting weighted order is then fed through the subnet/family diversity
// filter, which is why this returns the ordered candidate permutation rather
// than a raw top-count slice: the diversity pass may defer a high-weight peer
// and pick a lower-weight one to keep the hops spread across networks.
func (db *StdNetDB) selectRandomPeers(available []router_info.RouterInfo, count int) []router_info.RouterInfo {
	if count > len(available) {
		count = len(available)
	}
	if count <= 0 || len(available) == 0 {
		return nil
	}

	// Order the candidate indices by weighted exponential race. With uniform
	// weights this is a uniform CSPRNG permutation (the pre-I2P-017 behavior);
	// with weighting it is a weighted random permutation whose prefix is the
	// weighted sample without replacement.
	indices := weightedPeerOrder(db, available)

	selected, deferred := selectDiversePeers(available, indices, count)
	logDiversityFallback(count, len(selected), len(deferred))
	return appendDeferredPeers(selected, deferred, count)
}

// weightedPeerOrder returns the candidate indices ordered by ascending
// exponential-race key (Efraimidis-Spirakis weighted sampling without
// replacement): key = -ln(U)/weight for a CSPRNG U in (0,1]. A larger weight
// yields a smaller key and an earlier position, so the leading prefix of the
// returned order is the weighted sample.
func weightedPeerOrder(db *StdNetDB, available []router_info.RouterInfo) []int {
	indices := make([]int, len(available))
	for i := range indices {
		indices[i] = i
	}

	ourHash, haveOurHash := db.ourHash()
	keys := make([]float64, len(available))
	for i, ri := range available {
		keys[i] = exponentialRaceKey(db, ri, ourHash, haveOurHash)
	}

	sort.SliceStable(indices, func(a, b int) bool {
		return keys[indices[a]] < keys[indices[b]]
	})
	return indices
}

// exponentialRaceKey computes the selection key for one candidate. It draws a
// CSPRNG value and divides by the candidate's weight; smaller keys are picked
// first.
func exponentialRaceKey(db *StdNetDB, ri router_info.RouterInfo, ourHash common.Hash, haveOurHash bool) float64 {
	// U in [0,1); guard the zero draw so -ln(U) stays finite.
	u := rand.Float64()
	if u <= 0.0 {
		u = math.SmallestNonzeroFloat64
	}
	return -math.Log(u) / hopSelectionWeight(db, ri, ourHash, haveOurHash)
}

// hopSelectionWeight computes a candidate's selection weight from its
// reliability score and (when available) its Kademlia XOR-distance from us.
// It resolves the two signals from the RouterInfo and the db, then defers to
// hopWeightFor for the arithmetic. The result is always > 0 so the race key
// stays finite.
func hopSelectionWeight(db *StdNetDB, ri router_info.RouterInfo, ourHash common.Hash, haveOurHash bool) float64 {
	riHash, err := ri.IdentHash()

	// Reliability score: neutral for unknown/unhashable peers, otherwise the
	// PeerTracker's 0.0-1.0 assessment.
	score := float64(neutralPeerScore)
	if err == nil && db.PeerTracker != nil {
		score = db.PeerTracker.ScorePeer(riHash)
	}

	// Distance bucket (0 = nearest, maxKademliaBucket = farthest). Only
	// computable when we have both our own hash and the candidate's.
	if err == nil && haveOurHash {
		bucket := findMostSignificantDifferingBit(computeXORDistance(ourHash, riHash))
		return hopWeightFor(score, bucket, true)
	}
	return hopWeightFor(score, 0, false)
}

// hopWeightFor is the pure weighting arithmetic behind hopSelectionWeight: it
// combines a reliability score and an optional Kademlia distance bucket into a
// strictly positive selection weight. Split out so the math is unit-testable
// without forging signed RouterInfo hashes.
func hopWeightFor(score float64, distanceBucket int, haveDistance bool) float64 {
	// Reliability term: exponential in the score, floored so a proven-bad peer
	// (score 0.0) keeps a small but nonzero chance rather than being excluded
	// outright.
	weight := hopWeightScoreFloor + hopWeightScoreGain*score

	// Distance term: favor candidates closer to us in the keyspace. The bucket
	// index is normalized and inverted so a nearer peer gets a factor up to
	// (1+hopWeightDistanceGain). Skipped when no distance is available, leaving
	// score-only weighting.
	if haveDistance && hopWeightDistanceGain > 0 {
		normalized := float64(distanceBucket) / float64(maxKademliaBucket)
		weight *= 1.0 + hopWeightDistanceGain*(1.0-normalized)
	}

	return weight
}

func selectDiversePeers(available []router_info.RouterInfo, indices []int, count int) ([]router_info.RouterInfo, []router_info.RouterInfo) {
	selected := make([]router_info.RouterInfo, 0, count)
	deferred := make([]router_info.RouterInfo, 0, count)
	state := newPeerDiversityState()

	for _, index := range indices {
		candidate := available[index]
		if state.accepts(candidate) {
			selected = append(selected, candidate)
			if len(selected) == count {
				return selected, deferred
			}
			continue
		}
		deferred = append(deferred, candidate)
	}

	return selected, deferred
}

func logDiversityFallback(requested, selected, deferred int) {
	if deferred == 0 || selected >= requested {
		return
	}
	log.WithFields(logger.Fields{
		"at":               "StdNetDB.selectRandomPeers",
		"reason":           "diversity_pool_exhausted",
		"requested":        requested,
		"selected_diverse": selected,
		"fallback_needed":  requested - selected,
	}).Info("Relaxing peer diversity constraints to satisfy selection request")
}

func appendDeferredPeers(selected, deferred []router_info.RouterInfo, count int) []router_info.RouterInfo {
	if len(selected) >= count {
		return selected
	}
	for _, candidate := range deferred {
		selected = append(selected, candidate)
		if len(selected) == count {
			break
		}
	}
	return selected
}

type peerDiversityState struct {
	families     map[string]struct{}
	ipv4Prefixes map[[2]byte]struct{}
	ipv6Prefixes map[[6]byte]struct{}
}

func newPeerDiversityState() *peerDiversityState {
	return &peerDiversityState{
		families:     make(map[string]struct{}),
		ipv4Prefixes: make(map[[2]byte]struct{}),
		ipv6Prefixes: make(map[[6]byte]struct{}),
	}
}

func (state *peerDiversityState) accepts(ri router_info.RouterInfo) bool {
	family := routerFamilyName(ri)
	if family != "" {
		if _, exists := state.families[family]; exists {
			return false
		}
	}

	for _, addr := range ri.RouterAddresses() {
		prefix, familyType, ok := routerAddressPrefix(addr)
		if !ok {
			continue
		}
		switch familyType {
		case ipv4AddressFamily:
			if _, exists := state.ipv4Prefixes[prefix.ipv4]; exists {
				return false
			}
		case ipv6AddressFamily:
			if _, exists := state.ipv6Prefixes[prefix.ipv6]; exists {
				return false
			}
		}
	}

	if family != "" {
		state.families[family] = struct{}{}
	}
	for _, addr := range ri.RouterAddresses() {
		prefix, familyType, ok := routerAddressPrefix(addr)
		if !ok {
			continue
		}
		switch familyType {
		case ipv4AddressFamily:
			state.ipv4Prefixes[prefix.ipv4] = struct{}{}
		case ipv6AddressFamily:
			state.ipv6Prefixes[prefix.ipv6] = struct{}{}
		}
	}
	return true
}

type peerPrefix struct {
	ipv4 [2]byte
	ipv6 [6]byte
}

func routerAddressPrefix(addr *router_address.RouterAddress) (peerPrefix, int, bool) {
	if addr == nil {
		return peerPrefix{}, 0, false
	}
	host, err := addr.Host()
	if err != nil {
		return peerPrefix{}, 0, false
	}
	ip := net.ParseIP(host.String())
	if ip == nil {
		return peerPrefix{}, 0, false
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		return peerPrefix{ipv4: [2]byte{ipv4[0], ipv4[1]}}, ipv4AddressFamily, true
	}
	ipv6 := ip.To16()
	if ipv6 == nil {
		return peerPrefix{}, 0, false
	}
	return peerPrefix{ipv6: [6]byte{ipv6[0], ipv6[1], ipv6[2], ipv6[3], ipv6[4], ipv6[5]}}, ipv6AddressFamily, true
}

func routerFamilyName(ri router_info.RouterInfo) string {
	familyKey, err := common.ToI2PString("family")
	if err != nil {
		return ""
	}
	familyValue := ri.Options().Values().Get(familyKey)
	if familyValue == nil {
		return ""
	}
	family, err := familyValue.Data()
	if err != nil {
		return ""
	}
	return family
}

// SelectPeers selects a random subset of peers for tunnel building
// Filters out unreachable routers and excludes specified hashes
func (db *StdNetDB) SelectPeers(count int, exclude []common.Hash) ([]router_info.RouterInfo, error) {
	return db.selectPeers(count, exclude, db.selectPreferringConnected)
}

// SelectClientPeers selects peers for a client tunnel. It prefers those that
// recently accepted our tunnels, and otherwise works like [StdNetDB.SelectPeers].
func (db *StdNetDB) SelectClientPeers(count int, exclude []common.Hash) ([]router_info.RouterInfo, error) {
	return db.selectPeers(count, exclude, db.selectPreferringProven)
}

// RecordTunnelBuild records whether a peer accepted a tunnel.
func (db *StdNetDB) RecordTunnelBuild(hash common.Hash, accepted bool) {
	if db.PeerTracker != nil {
		db.PeerTracker.RecordTunnelBuild(hash, accepted)
	}
}

func (db *StdNetDB) selectPreferringProven(available []router_info.RouterInfo, count int) []router_info.RouterInfo {
	if db.PeerTracker == nil {
		return db.selectPreferringConnected(available, count)
	}
	proven := db.PeerTracker.ProvenPeers(hashesOf(available))
	selected := db.selectRandomPeers(partitionByHashes(available, proven, nil), count)
	if len(selected) >= count {
		return selected
	}
	others := excludeByHash(available, hashesOfSelected(selected))
	return append(selected, db.selectPreferringConnected(others, count-len(selected))...)
}

func hashesOf(peers []router_info.RouterInfo) []common.Hash {
	hashes := make([]common.Hash, 0, len(peers))
	for _, ri := range peers {
		if hash, err := ri.IdentHash(); err == nil {
			hashes = append(hashes, hash)
		}
	}
	return hashes
}

func (db *StdNetDB) selectPeers(count int, exclude []common.Hash, pick func([]router_info.RouterInfo, int) []router_info.RouterInfo) ([]router_info.RouterInfo, error) {
	log.WithFields(logger.Fields{
		"count":   count,
		"exclude": len(exclude),
	}).Debug("Selecting peers for tunnel building")

	allRouterInfos := db.GetAllRouterInfos()
	if len(allRouterInfos) == 0 {
		return nil, oops.Errorf("insufficient router infos available for peer selection")
	}

	excludeMap := db.buildExcludeMap(exclude)
	available := db.filterAvailablePeers(allRouterInfos, excludeMap)

	if len(available) == 0 {
		// Enhanced metrics for Critical Priority Issue #2: Peer Selection Diagnostics
		// This provides operators with actionable information about NetDB composition
		log.WithFields(logger.Fields{
			"at":              "StdNetDB.SelectPeers",
			"phase":           "peer_selection",
			"total_peers":     len(allRouterInfos),
			"excluded_peers":  len(exclude),
			"filtered_peers":  len(available),
			"requested_count": count,
			"diagnosis":       "no reachable peers: all lack direct NTCP2/SSU2 addresses and SSU2 introducer addresses",
			"impact":          "tunnel building will fail until reachable peers are available",
		}).Error("No reachable peers available after filtering")
		return nil, oops.Errorf("insufficient suitable peers after filtering: need %d reachable peers, but 0 available from %d total peers (%d excluded)", count, len(allRouterInfos), len(exclude))
	}

	// If we have fewer available peers than requested, return all
	if len(available) <= count {
		log.WithFields(logger.Fields{
			"at":              "StdNetDB.SelectPeers",
			"reason":          "requested_exceeds_available",
			"available_peers": len(available),
		}).Debug("returning all available peers")
		return available, nil
	}

	selected := pick(available, count)
	log.WithFields(logger.Fields{
		"at":             "StdNetDB.SelectPeers",
		"reason":         "selection_complete",
		"selected_peers": len(selected),
	}).Debug("peer selection completed")
	return selected, nil
}

// selectPreferringConnected biases selection toward peers we can actually
// reach, in an explicit order of decreasing reachability certainty:
//
//  1. peers with an established, writable transport session;
//  2. peers whose dial is already in flight (another goroutine is connecting);
//  3. dial-on-demand, i.e. every remaining candidate.
//
// This is the shape issue #55 asked for. The old code had only tiers 1 and 3,
// and the jump from "we have a session" straight to "we will dial whoever
// advertises an address" is what let selection keep landing on peers it could
// not then dial: with 124 established sessions and 63 "available" peers, builds
// still committed to peers there was no session for, paid a full build timeout
// for the privilege, marked them failed, and retried with the same odds.
//
// Tier 2 exists because a peer already being dialed is a better bet than one
// not yet started, and re-picking it avoids a competing dial that usually
// fails.
//
// The bias is soft rather than a hard stop at the first non-empty tier, and
// that is deliberate: an N-hop tunnel needs N distinct candidates, so a tier
// holding fewer than the request cannot be the whole answer. Drawing each tier
// in full before descending keeps the ordering honest while still filling the
// request. When no provider is wired, or no peer is connected yet (cold start),
// this degrades exactly to the previous random-diverse behavior.
func (db *StdNetDB) selectPreferringConnected(available []router_info.RouterInfo, count int) []router_info.RouterInfo {
	connected := db.connectedPeers()
	connecting := db.connectingPeers()

	// Cold start / nothing wired: every candidate is equally unknown, so the
	// previous random-diverse behaviour applies unchanged.
	if len(connected) == 0 && len(connecting) == 0 {
		return db.selectRandomPeers(available, count)
	}

	// Tier 1: established sessions.
	var selected []router_info.RouterInfo
	if len(connected) > 0 {
		tier1 := partitionByHashes(available, connected, nil)
		logConnectedBias(len(tier1), len(available)-len(tier1), count)
		selected = db.selectRandomPeers(tier1, count)
		if len(selected) >= count {
			return selected
		}
	}

	// Tier 2: dials already in flight, excluding anything already chosen.
	chosen := hashesOfSelected(selected)
	if tier2 := partitionByHashes(available, connecting, chosen); len(tier2) > 0 {
		logReachabilityTier("connecting", len(tier2), count-len(selected))
		selected = append(selected, db.selectRandomPeers(tier2, count-len(selected))...)
		if len(selected) >= count {
			return selected
		}
	}

	// Tier 3: dial-on-demand for whatever remains.
	chosen = hashesOfSelected(selected)
	tier3 := excludeByHash(available, chosen)
	logReachabilityTier("dial_on_demand", len(tier3), count-len(selected))
	return append(selected, db.selectRandomPeers(tier3, count-len(selected))...)
}

// hashesOfSelected indexes the peers already picked so later tiers cannot
// return a duplicate.
func hashesOfSelected(selected []router_info.RouterInfo) map[common.Hash]struct{} {
	out := make(map[common.Hash]struct{}, len(selected))
	for _, ri := range selected {
		if hash, err := ri.IdentHash(); err == nil {
			out[hash] = struct{}{}
		}
	}
	return out
}

// partitionByHashes returns the available peers whose hash is in include but
// not in exclude. Peers whose hash cannot be computed are left out of a
// reachability tier: their reachability is unknown, and the tiers are ordered
// by known reachability.
func partitionByHashes(
	available []router_info.RouterInfo,
	include, exclude map[common.Hash]struct{},
) []router_info.RouterInfo {
	out := make([]router_info.RouterInfo, 0, len(available))
	for _, ri := range available {
		hash, err := ri.IdentHash()
		if err != nil {
			continue
		}
		if _, skip := exclude[hash]; skip {
			continue
		}
		if _, ok := include[hash]; ok {
			out = append(out, ri)
		}
	}
	return out
}

// excludeByHash returns the available peers whose hash is not in exclude,
// including peers whose hash cannot be computed (they are only ever reachable
// by dialling, which is what tier 3 is).
func excludeByHash(available []router_info.RouterInfo, exclude map[common.Hash]struct{}) []router_info.RouterInfo {
	out := make([]router_info.RouterInfo, 0, len(available))
	for _, ri := range available {
		hash, err := ri.IdentHash()
		if err != nil {
			out = append(out, ri)
			continue
		}
		if _, skip := exclude[hash]; !skip {
			out = append(out, ri)
		}
	}
	return out
}

// logReachabilityTier records which tier filled the shortfall, so a build
// failure can be attributed to a tier being empty rather than reconstructed
// from debug logs.
func logReachabilityTier(tier string, tierSize, requested int) {
	log.WithFields(logger.Fields{
		"at":              "StdNetDB.SelectPeers",
		"reason":          "reachability_tier",
		"tier":            tier,
		"tier_candidates": tierSize,
		"requested_count": requested,
	}).Debug("topped up tunnel candidates from reachability tier")
}

// partitionByConnected splits peers into those with an established transport
// session and the rest, preserving the reliability-sorted input order within
// each group. Peers whose hash cannot be computed fall into the "other" group.
func partitionByConnected(available []router_info.RouterInfo, connected map[common.Hash]struct{}) (connectedPeers, otherPeers []router_info.RouterInfo) {
	for _, ri := range available {
		hash, err := ri.IdentHash()
		if err != nil {
			otherPeers = append(otherPeers, ri)
			continue
		}
		if _, ok := connected[hash]; ok {
			connectedPeers = append(connectedPeers, ri)
		} else {
			otherPeers = append(otherPeers, ri)
		}
	}
	return connectedPeers, otherPeers
}

// logConnectedBias records how the connected-peer bias partitioned the
// candidate set for observability of tunnel-build convergence.
func logConnectedBias(connectedCount, otherCount, requested int) {
	log.WithFields(logger.Fields{
		"at":              "StdNetDB.SelectPeers",
		"reason":          "connected_peer_bias",
		"connected_peers": connectedCount,
		"other_peers":     otherCount,
		"requested_count": requested,
	}).Debug("biasing tunnel peer selection toward peers with established sessions")
}

// SelectFloodfillRouters selects the closest floodfill routers to a target hash
// using XOR distance metric (Kademlia-style selection).
//
// This method:
// 1. Filters all RouterInfos to find only floodfill routers (caps contains 'f')
// 2. Calculates XOR distance between target hash and each floodfill router
// 3. Returns up to 'count' closest floodfill routers sorted by distance
//
// Parameters:
//   - targetHash: The hash to find closest floodfill routers to (e.g., LeaseSet hash)
//   - count: Maximum number of floodfill routers to return
//
// Returns:
//   - Slice of RouterInfo for closest floodfill routers (may be less than count if insufficient floodfills available)
//   - Error if no floodfill routers are available in NetDB
func (db *StdNetDB) SelectFloodfillRouters(targetHash common.Hash, count int) ([]router_info.RouterInfo, error) {
	db.loadRouterInfosNear(targetHash)
	log.WithFields(logger.Fields{
		"target_hash": logutil.HashPrefixPlain(targetHash),
		"count":       count,
	}).Debug("Selecting closest floodfill routers")

	// Get all router infos
	allRouterInfos := db.GetAllRouterInfos()
	if len(allRouterInfos) == 0 {
		return nil, oops.Errorf("no router infos available in NetDB")
	}

	// Filter for floodfill routers
	floodfills := db.filterFloodfillRouters(allRouterInfos)
	if len(floodfills) == 0 {
		return nil, oops.Errorf("no floodfill routers available in NetDB")
	}

	log.WithFields(logger.Fields{
		"at":              "StdNetDB.SelectFloodfillRouters",
		"reason":          "floodfill_selection_complete",
		"floodfill_count": len(floodfills),
	}).Debug("found floodfill routers")

	// Calculate XOR distances and select closest
	return db.selectClosestByXORDistance(floodfills, targetHash, count), nil
}

// filterFloodfillRouters filters RouterInfos to return only floodfill routers
// that are not marked stale by PeerTracker.
// A router is considered floodfill if its "caps" option contains the character 'f'.
func (db *StdNetDB) filterFloodfillRouters(routers []router_info.RouterInfo) []router_info.RouterInfo {
	fresh := make([]router_info.RouterInfo, 0)
	stale := make([]router_info.RouterInfo, 0)

	for _, ri := range routers {
		if !db.isFloodfillRouter(ri) {
			continue
		}
		if db.PeerTracker != nil {
			if riHash, err := ri.IdentHash(); err == nil && db.PeerTracker.IsLikelyStale(riHash) {
				log.WithField("peer_hash", logutil.HashPrefixPlain(riHash)).
					Debug("Classified floodfill router as stale (de-prioritized, retained as fallback)")
				stale = append(stale, ri)
				continue
			}
		}
		fresh = append(fresh, ri)
	}

	floodfills := append(fresh, stale...)
	return floodfills
}

// isFloodfillRouter checks if a RouterInfo represents a floodfill router.
// Delegates to the shared IsFloodfillRouter function.
func (db *StdNetDB) isFloodfillRouter(ri router_info.RouterInfo) bool {
	return IsFloodfillRouter(ri)
}

// selectClosestByXORDistance selects up to 'count' routers closest to targetHash
// using XOR distance metric (Kademlia).
func (db *StdNetDB) selectClosestByXORDistance(routers []router_info.RouterInfo, targetHash common.Hash, count int) []router_info.RouterInfo {
	// Build a list filtering out routers with hash extraction errors.
	// The generic helper will calculate distances and select the closest.
	var validRouters []router_info.RouterInfo
	for _, ri := range routers {
		_, err := ri.IdentHash()
		if err != nil {
			log.WithError(err).Warn("Failed to get router hash for XOR distance calculation, skipping")
			continue
		}
		validRouters = append(validRouters, ri)
	}

	result := selectClosestByDistance(validRouters, func(ri router_info.RouterInfo) common.Hash {
		hash, _ := ri.IdentHash()
		return hash
	}, targetHash, count)

	log.WithFields(logger.Fields{
		"requested": count,
		"available": len(validRouters),
		"selected":  len(result),
	}).Debug("Selected closest floodfill routers by XOR distance")

	return result
}

// selectClosestByDistance is a generic helper that selects up to 'count' items
// closest to target hash by XOR distance. Items are sorted and returned in order.
// The getHash function extracts a Hash from each item for distance calculation.
func selectClosestByDistance[T any](items []T, getHash func(T) common.Hash, target common.Hash, count int) []T {
	type distancedItem struct {
		item     T
		distance []byte
	}

	distances := make([]distancedItem, 0, len(items))
	for _, item := range items {
		hash := getHash(item)
		distance := CalculateXORDistance(target, hash)
		distances = append(distances, distancedItem{item: item, distance: distance})
	}

	sort.Slice(distances, func(i, j int) bool {
		return CompareXORDistances(distances[i].distance, distances[j].distance)
	})

	resultCount := count
	if len(distances) < count {
		resultCount = len(distances)
	}

	result := make([]T, resultCount)
	for i := 0; i < resultCount; i++ {
		result[i] = distances[i].item
	}

	return result
}
