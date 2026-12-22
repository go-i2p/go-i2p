package netdb

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// SessionProvider provides access to the transport layer for sending I2NP messages.
// This interface allows the Publisher to send messages to gateway routers without
// tight coupling to the router/transport implementation.
type SessionProvider interface {
	// GetSession obtains a transport session with a router given its RouterInfo.
	// If a session with this router is NOT already made, attempts to create one.
	// Returns an established TransportSession and nil on success.
	// Returns nil and an error on error.
	GetSession(routerInfo router_info.RouterInfo) (I2NPSender, error)

	// ReleaseSession decrements the transport pool slot counter. Must be called
	// after each GetSession to release the reserved slot, even if the underlying
	// connection is reused.. Callers typically
	// call this via defer immediately after GetSession succeeds.
	ReleaseSession()
}

// I2NPSender represents a session for sending I2NP messages to a router.
// The Publisher uses this to hand off DatabaseStore messages to the transport
// layer, which delivers them to the target floodfill router. Keeping this as an
// interface decouples publishing from a concrete session implementation.
// See also [SessionProvider].
type I2NPSender interface {
	// QueueSendI2NP queues an I2NP message to be sent over the session.
	// Returns an error if the session is closed or send queue is full.
	QueueSendI2NP(msg i2np.Message) error
}

// RouterInfoProvider provides access to the local router's RouterInfo.
// This interface allows the Publisher to get the current RouterInfo without
// tight coupling to the router implementation, enabling easier testing.
type RouterInfoProvider interface {
	// GetRouterInfo returns the current RouterInfo for this router.
	// Returns an error if the RouterInfo cannot be constructed or retrieved.
	GetRouterInfo() (*router_info.RouterInfo, error)
}

// Publisher handles publishing RouterInfo and LeaseSets to floodfill routers.
// Publishing ensures that our router and client destinations can be found
// by other routers in the network. It periodically sends DatabaseStore
// messages to the closest floodfill routers so the NetDB replicates our data.
// See [I2P Spec: I2NP](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/i2np.rst) for the DatabaseStore message format.
// See also [NewPublisher], [PublisherConfig].
type Publisher struct {
	// netdb for floodfill router selection
	db NetworkDatabase

	// tunnel pool for sending DatabaseStore messages
	pool *tunnel.Pool

	// inboundPool is used to select a reply tunnel for DatabaseStore acknowledgments.
	// Optional: if nil or no active tunnel is available, reply routing fields remain unset.
	inboundPool *tunnel.Pool

	// fieldMu protects transport from concurrent read/write
	fieldMu sync.RWMutex

	// transport for sending I2NP messages to gateway routers
	transport SessionProvider

	// lookupTransport performs direct DatabaseLookup probes used to verify
	// post-publication RouterInfo retrievability from remote floodfills.
	lookupTransport LookupTransport

	// forceTargetHash, when non-nil, pins publication to a single router hash
	// instead of normal floodfill selection. Only set by tests via
	// SetForceTargetHash. Never read in production paths.
	forceTargetHash *common.Hash

	// forceTargetResolver is used together with forceTargetHash when the
	// target hash is not in local NetDB. Only set by tests via
	// SetForceTargetResolver.
	forceTargetResolver Resolver

	// routerInfoProvider supplies our local RouterInfo for publishing
	routerInfoProvider RouterInfoProvider

	// routerInfoFilePath is where our own RouterInfo is written on each
	// publish, for external tooling to parse the ident hash. Guarded by
	// fieldMu; empty disables the write.
	routerInfoFilePath string

	// publishing control
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// configuration
	routerInfoInterval time.Duration // how often to republish RouterInfo
	leaseSetInterval   time.Duration // how often to republish LeaseSets
	floodfillCount     int           // how many floodfills to publish to

	// verification settings and counters
	verifyTimeout            time.Duration
	sendAttemptTimeout       time.Duration
	ackTimeout               time.Duration // how long to wait for a floodfill DeliveryStatus ACK
	routerInfoPublishSuccess atomic.Uint64
	routerInfoPublishFail    atomic.Uint64
	// routerInfoPublishDirectNoAck counts publications accepted on a direct reply
	// route without a DeliveryStatus ACK (best-effort ack). See waitForPublishAckTokens.
	routerInfoPublishDirectNoAck atomic.Uint64
	routerInfoSendSuccess        atomic.Uint64
	routerInfoSendFail           atomic.Uint64
	routerInfoVerifySuccess      atomic.Uint64
	routerInfoVerifyFail         atomic.Uint64
	ackReplyTokenReceived        atomic.Uint64
	ackReplyTokenUnexpected      atomic.Uint64

	// pendingReplyTokens tracks outstanding DatabaseStore reply tokens awaiting
	// DeliveryStatus acknowledgements from floodfills.
	pendingReplyTokens sync.Map // map[uint32]time.Time
	// ackedReplyTokens tracks recently acknowledged reply tokens so publication
	// attempts can wait on their own tokens instead of a global ack counter.
	ackedReplyTokens sync.Map // map[uint32]time.Time
	// directReplyTokens marks reply tokens whose DatabaseStore used a direct
	// reply route (reply_tunnel_id == 0, reply_gateway == our own hash). On that
	// route the floodfill stores and floods the entry the moment it receives the
	// DatabaseStore, but the DeliveryStatus ack must be delivered back to us
	// directly over transport - which a brand-new router cannot receive until its
	// own RouterInfo has propagated to the floodfill. Publication on a direct
	// route therefore treats the ack as best-effort rather than mandatory.
	directReplyTokens sync.Map // map[uint32]time.Time
}

type publisherLoopSpec struct {
	interval time.Duration
	action   func()
}

// PublisherConfig holds configuration for database publishing.
// It controls how often the Publisher republishes the local RouterInfo and
// LeaseSets, and how many of the closest floodfill routers to publish to.
// See also [DefaultPublisherConfig], [NewPublisher].
type PublisherConfig struct {
	// RouterInfoInterval is how often to republish our RouterInfo (default: 30 minutes)
	RouterInfoInterval time.Duration

	// LeaseSetInterval is how often to republish LeaseSets (default: 5 minutes)
	LeaseSetInterval time.Duration

	// FloodfillCount is how many closest floodfills to publish to (default: 4)
	FloodfillCount int
}

// DefaultPublisherConfig returns the default publisher configuration.
// It republishes the RouterInfo every 30 minutes, LeaseSets every 5 minutes,
// and publishes to the 4 closest floodfill routers.
// See also [PublisherConfig], [NewPublisher].
func DefaultPublisherConfig() PublisherConfig {
	return PublisherConfig{
		RouterInfoInterval: defaultRouterInfoPublishInterval,
		LeaseSetInterval:   defaultLeaseSetPublishInterval,
		FloodfillCount:     defaultFloodfillPeers,
	}
}

// NewPublisher creates a new database publisher.
// The publisher periodically distributes RouterInfo and LeaseSets to
// the closest floodfill routers based on Kademlia XOR distance.
// Parameters:
// - db: NetworkDatabase for floodfill router selection
// - pool: Tunnel pool for sending DatabaseStore messages (can be nil initially)
// - transport: TransportManager for sending I2NP messages to gateway routers (can be nil initially)
// - routerInfoProvider: Provider for accessing local RouterInfo (can be nil if not publishing RouterInfo)
// - config: Publisher configuration (intervals, floodfill count)
func NewPublisher(db NetworkDatabase, pool *tunnel.Pool, transport SessionProvider, routerInfoProvider RouterInfoProvider, config PublisherConfig) *Publisher {
	ctx, cancel := context.WithCancel(context.Background())

	return &Publisher{
		db:                 db,
		pool:               pool,
		transport:          transport,
		routerInfoProvider: routerInfoProvider,
		ctx:                ctx,
		cancel:             cancel,
		routerInfoInterval: config.RouterInfoInterval,
		leaseSetInterval:   config.LeaseSetInterval,
		floodfillCount:     config.FloodfillCount,
		verifyTimeout:      publisherVerifyTimeout,
		sendAttemptTimeout: publisherSendAttemptTimeout,
		ackTimeout:         publisherAckTimeout,
	}
}

// SetInboundPool sets the inbound tunnel pool used for DatabaseStore reply routing.
// When configured and active inbound tunnels exist, published DatabaseStore messages
// include ReplyTunnelID/ReplyGateway so floodfill acknowledgments have a valid return path.
func (p *Publisher) SetInboundPool(inboundPool *tunnel.Pool) {
	p.fieldMu.Lock()
	p.inboundPool = inboundPool
	p.fieldMu.Unlock()
}

// SetAckTimeout overrides the DeliveryStatus ACK wait timeout used by
// PublishRouterInfo. Primarily intended for integration tests where
// live-network latency can exceed the default window.
func (p *Publisher) SetAckTimeout(timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	p.fieldMu.Lock()
	p.ackTimeout = timeout
	p.fieldMu.Unlock()
}

// SetForceTargetHash pins all RouterInfo publication to a single target hash
// for the lifetime of this Publisher. Intended for use in tests only; never
// call this from production code. When the target hash is not in local NetDB,
// a resolver set via SetForceTargetResolver is used to fetch it from the
// network.
func (p *Publisher) SetForceTargetHash(h common.Hash) {
	p.fieldMu.Lock()
	p.forceTargetHash = &h
	p.fieldMu.Unlock()
}

// SetForceTargetResolver pairs with SetForceTargetHash: when the forced target
// is not in local NetDB, this resolver performs a network lookup. Intended for
// use in tests only; never call this from production code.
func (p *Publisher) SetForceTargetResolver(r Resolver) {
	p.fieldMu.Lock()
	p.forceTargetResolver = r
	p.fieldMu.Unlock()
}

// SetRouterInfoFilePath configures where our own RouterInfo is written on each
// publish (base64, one line, atomic). External tooling — dashboards, topology
// collectors — parses that file to derive this router's ident hash instead of
// reaching into the NetDB. An empty path (the default) disables the write.
func (p *Publisher) SetRouterInfoFilePath(path string) {
	p.fieldMu.Lock()
	p.routerInfoFilePath = path
	p.fieldMu.Unlock()
}

// routerInfoFileConfigured reports the current router.info path under a read
// lock, so the publish loop never races a concurrent setter.
func (p *Publisher) routerInfoFileConfigured() string {
	p.fieldMu.RLock()
	defer p.fieldMu.RUnlock()
	return p.routerInfoFilePath
}

// Start begins periodic publishing of RouterInfo and LeaseSets.
// Publishing runs in background goroutines until Stop is called.
func (p *Publisher) Start() error {
	if p.pool == nil {
		return oops.Errorf("tunnel pool required for publishing")
	}
	p.fieldMu.RLock()
	transport := p.transport
	p.fieldMu.RUnlock()
	if transport == nil {
		return oops.Errorf("transport manager required for publishing")
	}

	log.WithFields(logger.Fields{
		"router_info_interval": p.routerInfoInterval,
		"lease_set_interval":   p.leaseSetInterval,
		"floodfill_count":      p.floodfillCount,
	}).Info("Starting database publisher")

	for _, loop := range p.publisherLoopSpecs() {
		p.wg.Add(1)
		go p.runPublisherLoop(loop)
	}

	return nil
}

// Stop halts database publishing and waits for in-flight publishes to complete.
// It cancels the publisher context so the periodic publish loops stop, then
// blocks until all running publish goroutines have finished, so no DatabaseStore
// messages are sent after Stop returns.
// See also [Publisher].
func (p *Publisher) Stop() {
	log.WithFields(logger.Fields{"at": "Stop"}).Info("Stopping database publisher")
	p.cancel()
	p.wg.Wait()
	log.WithFields(logger.Fields{"at": "Stop"}).Info("Database publisher stopped")
}

// periodicLoop runs a periodic action at the specified interval until context is cancelled.
// It calls the action immediately on start, then again after each tick.
// The caller should call wg.Done() to signal completion (via defer in the goroutine).
func (p *Publisher) periodicLoop(interval time.Duration, action func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// Execute action immediately on start
	p.runPublishAction(action)

	for {
		select {
		case <-p.ctx.Done():
			return
		case <-ticker.C:
			p.runPublishAction(action)
		}
	}
}

// runPublishAction runs one publisher action with panic recovery. The publish
// loops parse and act on network responses with no upstream recover seam; a
// panic in one action must not permanently kill the periodic publisher, so it
// is recovered here and the loop continues to the next tick.
func (p *Publisher) runPublishAction(action func()) {
	defer func() {
		if r := recover(); r != nil {
			logAt("Publisher.periodicLoop").WithField("panic", r).
				Error("recovered from panic in publisher action; continuing loop")
		}
	}()
	action()
}

func (p *Publisher) publisherLoopSpecs() []publisherLoopSpec {
	return []publisherLoopSpec{
		{interval: p.routerInfoInterval, action: p.publishOurRouterInfo},
		{interval: p.leaseSetInterval, action: p.publishAllLeaseSets},
	}
}

func (p *Publisher) runPublisherLoop(loop publisherLoopSpec) {
	defer p.wg.Done()
	p.periodicLoop(loop.interval, loop.action)
}

// publishOurRouterInfo publishes our local RouterInfo to floodfill routers.
// This makes our router discoverable in the I2P network by distributing our
// RouterInfo to the closest floodfill routers in the DHT.
func (p *Publisher) publishOurRouterInfo() {
	p.cleanupStaleReplyTokens(replyTokenMaxAge)

	log.WithFields(logger.Fields{"at": "publishOurRouterInfo"}).Debug("Publishing our RouterInfo")

	// Check if RouterInfo provider is configured
	if p.routerInfoProvider == nil {
		log.WithFields(logger.Fields{"at": "publishOurRouterInfo"}).Debug("RouterInfoProvider not configured, skipping RouterInfo publishing")
		return
	}

	// Get our local RouterInfo from the provider
	ri, err := p.routerInfoProvider.GetRouterInfo()
	if err != nil {
		log.WithError(err).Warn("Failed to get local RouterInfo for publishing")
		return
	}

	// DIAGNOSTIC: Log our RouterInfo identity
	riHash, err := ri.IdentHash()
	if err == nil {
		log.WithFields(logger.Fields{
			"at":                     "publishOurRouterInfo",
			"router_identity_prefix": riHash.String()[:hashLogPrefixHexChars],
			"router_identity_full":   riHash.String(),
		}).Debug("RouterInfo details before publishing")
	}

	// Validate RouterInfo before publishing
	if !ri.IsValid() {
		log.WithFields(logger.Fields{"at": "publishOurRouterInfo"}).Warn("Local RouterInfo is invalid, skipping publishing")
		return
	}

	// The on-disk copy declares our current identity to local tooling, so it is
	// written before the network publish and independently of it: a small
	// testnet may have no floodfill routers at all, which is exactly when the
	// operator needs the hash. It is written after IsValid() (a broken identity
	// must not reach the file) but before the publishability check below,
	// because address publishability is a network concern — a hidden or
	// unreachable router still has an identity worth observing.
	if path := p.routerInfoFileConfigured(); path != "" {
		logRouterInfoFileWrite(path, WriteRouterInfoFile(path, *ri))
	}

	if err := ri.ValidatePublishable(); err != nil {
		log.WithError(err).Warn("Local RouterInfo contains unpublishable addresses, skipping publishing")
		return
	}

	// Publish the RouterInfo using the existing PublishRouterInfo method
	if err := p.PublishRouterInfo(*ri); err != nil {
		log.WithError(err).Warn("Failed to publish local RouterInfo")
		return
	}

	log.WithFields(logger.Fields{
		"at":              "publishOurRouterInfo",
		"router_identity": riHash.String()[:hashLogPrefixHexChars],
		"timestamp":       time.Now().UTC().Format(time.RFC3339),
	}).Info("Successfully published our RouterInfo to floodfill routers")
}

// ForceRouterInfoRepublish immediately republishes our RouterInfo to all known floodfill routers.
// This should be called when:
// 1. Encryption keys are regenerated or detected as inconsistent
// 2. Garlic message decryption failures spike (indicates peers have old RouterInfo)
// 3. Router restarts and needs to propagate new identity to network
// Without forced republish, it can take 30+ minutes for the network to converge
// on the new RouterInfo, causing 100% garlic decryption failures during that window.
func (p *Publisher) ForceRouterInfoRepublish() error {
	log.WithFields(logger.Fields{
		"at":        "ForceRouterInfoRepublish",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"reason":    "forced republish to propagate key changes and resolve garlic decryption conflicts",
	}).Info("Forcing immediate RouterInfo republish to all floodfill routers")

	p.publishOurRouterInfo()
	return nil
}

// publishAllLeaseSets publishes all LeaseSets in the database
func (p *Publisher) publishAllLeaseSets() {
	p.cleanupStaleReplyTokens(replyTokenMaxAge)

	log.WithFields(logger.Fields{"at": "publishAllLeaseSets"}).Debug("Publishing all LeaseSets")

	// Get all LeaseSets from the database
	leaseSets := p.db.GetAllLeaseSets()
	if len(leaseSets) == 0 {
		log.Trace("No LeaseSets to publish")
		return
	}

	log.WithField("count", len(leaseSets)).Debug("Found LeaseSets to publish")

	// Publish each LeaseSet to floodfill routers
	for _, lsEntry := range leaseSets {
		if err := p.publishLeaseSetEntry(lsEntry); err != nil {
			log.WithError(err).WithField("hash", logutil.HashPrefix(lsEntry.Hash)).Warn("Failed to publish LeaseSet")
		}
	}

	log.WithField("count", len(leaseSets)).Debug("Completed publishing all LeaseSets")
}

// publishLeaseSetEntry publishes a single LeaseSetEntry to floodfill routers.
// This is a helper method that determines which type of LeaseSet to publish.
// The DatabaseStore type byte must match the actual LeaseSet type per the I2P spec:
// - DatabaseStoreTypeLeaseSet (1) for original LeaseSet
// - DatabaseStoreTypeLeaseSet2 (3) for LeaseSet2
// - DatabaseStoreTypeEncryptedLeaseSet (5) for EncryptedLeaseSet
// - DatabaseStoreTypeMetaLeaseSet (7) for MetaLeaseSet
func (p *Publisher) publishLeaseSetEntry(lsEntry LeaseSetEntry) error {
	// Determine which type of LeaseSet we have, serialize it, and select the correct store type
	var lsBytes []byte
	var err error
	var storeType byte

	switch {
	case lsEntry.Entry.LeaseSet != nil:
		lsBytes, err = lsEntry.Entry.LeaseSet.Bytes()
		storeType = i2np.DatabaseStoreTypeLeaseSet
	case lsEntry.Entry.LeaseSet2 != nil:
		lsBytes, err = lsEntry.Entry.LeaseSet2.Bytes()
		storeType = i2np.DatabaseStoreTypeLeaseSet2
	case lsEntry.Entry.EncryptedLeaseSet != nil:
		lsBytes, err = lsEntry.Entry.EncryptedLeaseSet.Bytes()
		storeType = i2np.DatabaseStoreTypeEncryptedLeaseSet
	case lsEntry.Entry.MetaLeaseSet != nil:
		lsBytes, err = lsEntry.Entry.MetaLeaseSet.Bytes()
		storeType = i2np.DatabaseStoreTypeMetaLeaseSet
	default:
		return oops.Errorf("LeaseSetEntry contains no valid LeaseSet data")
	}

	if err != nil {
		return oops.Errorf("failed to serialize LeaseSet: %w", err)
	}

	// Select closest floodfill routers
	floodfills, err := p.selectFloodfillsForPublishing(lsEntry.Hash)
	if err != nil {
		return oops.Errorf("failed to select floodfills: %w", err)
	}

	// Send DatabaseStore message to each selected floodfill with the correct store type
	return p.sendDatabaseStoreMessages(lsEntry.Hash, lsBytes, storeType, floodfills)
}

// PublishLeaseSet publishes raw LeaseSet bytes to floodfill routers.
// This method satisfies the i2cp.LeaseSetPublisher interface and is used
// for publishing I2CP client LeaseSets (which are LeaseSet2) via the tunnel-anonymous path.
// The provided bytes are assumed to be a serialized LeaseSet2 (dataType=3).
// This method enables complete migration to tunnel-anonymous publishing
// for all LeaseSets, eliminating the separate router.LeaseSetPublisher direct-session approach.
// Parameters:
// - hash: The destination hash (SHA256 of the destination)
// - leaseSetData: Raw serialized LeaseSet2 bytes
// Returns an error if publishing to floodfill routers fails.
func (p *Publisher) PublishLeaseSet(hash common.Hash, leaseSetData []byte) error {
	log.WithField("hash", logutil.HashPrefixPlain(hash)).Debug("Publishing LeaseSet via PublishLeaseSet")

	// Validate input
	if len(leaseSetData) == 0 {
		return oops.Errorf("cannot publish empty LeaseSet bytes")
	}

	// Store LeaseSet in local NetDB for internal use only.
	// Uses StoreOwnLeaseSet to mark as "local-use-only" so it won't be served
	// to external lookup queries, maintaining privacy. This ensures:
	// 1. Local router can find its own inbound tunnel entrance points
	// 2. Periodic re-publication loop includes session-created LeaseSets
	// 3. Other local components can query LeaseSets via NetDB
	// 4. Privacy: external lookups don't leak our session LeaseSets
	// Without this store, session-created LeaseSets are invisible locally and inbound
	// tunnels are unreachable - external routers know about them but THIS router doesn't.
	if err := p.db.StoreOwnLeaseSet(hash, leaseSetData, i2np.DatabaseStoreTypeLeaseSet2); err != nil {
		log.WithField("hash", logutil.HashPrefixPlain(hash)).Warn("Failed to store LeaseSet in local NetDB during publication")
		// Log the error but continue with network publication (best-effort pattern)
	}

	// Select closest floodfill routers
	floodfills, err := p.selectFloodfillsForPublishing(hash)
	if err != nil {
		return oops.Errorf("failed to select floodfills: %w", err)
	}

	// Assume LeaseSet2 (dataType=3) for I2CP published content
	// This ensures consistent tunnel-anonymous publishing via the I2P network
	return p.sendDatabaseStoreMessages(hash, leaseSetData, i2np.DatabaseStoreTypeLeaseSet2, floodfills)
}

// PublishRouterInfo publishes a specific RouterInfo to floodfill routers.
// It validates the RouterInfo, selects the closest floodfill routers by
// Kademlia XOR distance, gzip-compresses the RouterInfo (as required by the
// DatabaseStore message format), and sends a DatabaseStore message to each.
// See [I2P Spec: I2NP](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/i2np.rst) for the DatabaseStore message format.
// See also [Publisher], [PublishLeaseSet].
func (p *Publisher) PublishRouterInfo(ri router_info.RouterInfo) error {
	hash, err := ri.IdentHash()
	if err != nil {
		return oops.Errorf("failed to get router hash: %w", err)
	}
	if !ri.IsValid() {
		return oops.Errorf("refusing to publish invalid RouterInfo")
	}
	if err := ri.ValidatePublishable(); err != nil {
		return oops.Errorf("refusing to publish unpublishable RouterInfo: %w", err)
	}
	if !isPublishableLocalRouterInfo(&ri) {
		return oops.Errorf("refusing to publish unreachable RouterInfo: caps=%q addresses=%d", string(ri.RouterCapabilities()), len(ri.RouterAddresses()))
	}
	log.WithFields(logger.Fields{
		"at":        "PublishRouterInfo",
		"hash":      logutil.HashPrefixPlain(hash),
		"full_hash": hash.String(),
	}).Debug("Publishing RouterInfo to floodfills")

	// Select closest floodfill routers
	floodfills, err := p.selectFloodfillsForPublishing(hash)
	if err != nil {
		return oops.Errorf("failed to select floodfills: %w", err)
	}

	// DIAGNOSTIC: Log which floodfills we're publishing to
	if len(floodfills) > 0 {
		ffHashes := make([]string, 0, len(floodfills))
		for _, ff := range floodfills {
			ffHash, _ := ff.IdentHash()
			ffHashes = append(ffHashes, ffHash.String()[:hashLogPrefixHexChars])
		}
		log.WithFields(logger.Fields{
			"at":               "PublishRouterInfo",
			"floodfill_count":  len(floodfills),
			"floodfill_hashes": ffHashes,
		}).Debug("Selected floodfill routers for publication")
	}

	// Send DatabaseStore message to each selected floodfill.
	// Per I2P spec, RouterInfo data in DatabaseStore must be gzip-compressed.
	riBytes, err := ri.Bytes()
	if err != nil {
		return oops.Errorf("failed to serialize RouterInfo: %w", err)
	}

	log.WithFields(logger.Fields{
		"at":                "PublishRouterInfo",
		"router_info_bytes": len(riBytes),
		"hash":              hash.String()[:hashLogPrefixHexChars],
	}).Debug("RouterInfo serialized for distribution")

	compressed, err := gzipCompress(riBytes)
	if err != nil {
		return oops.Errorf("failed to gzip-compress RouterInfo: %w", err)
	}

	// RouterInfo DatabaseStore payload MUST be: 2-byte compressed length + gzip bytes.
	payload := make([]byte, databaseStoreLengthFieldSize+len(compressed))
	binary.BigEndian.PutUint16(payload[:databaseStoreLengthFieldSize], uint16(len(compressed)))
	copy(payload[databaseStoreLengthFieldSize:], compressed)

	log.WithFields(logger.Fields{
		"at":                "PublishRouterInfo",
		"uncompressed_size": len(riBytes),
		"compressed_size":   len(compressed),
		"hash":              hash.String()[:hashLogPrefixHexChars],
	}).Debug("RouterInfo compressed for transmission")

	// Live networks can temporarily lack direct transport reachability to one of
	// the selected floodfills. Requiring only one successful send keeps
	// publication progressing to ACK validation while still proving at least one
	// floodfill accepted transport delivery.
	minSends := 1
	ackTokens, err := p.sendDatabaseStoreMessagesWithMinSuccess(hash, payload, i2np.DatabaseStoreTypeRouterInfo, floodfills, minSends)
	if err != nil {
		p.routerInfoSendFail.Add(1)
		p.routerInfoPublishFail.Add(1)
		return err
	}
	p.routerInfoSendSuccess.Add(1)

	// Wait for a DeliveryStatus ACK from at least one floodfill. A matching ACK
	// is proof the floodfill accepted and stored the DatabaseStore message.
	// Without an ACK the DSM was silently dropped or rejected by all floodfills,
	// UNLESS the publication used a direct reply route, where the ack cannot reach
	// a not-yet-propagated router even though the floodfill stored and flooded the
	// entry on receipt (see waitForPublishAckTokens).
	if confirmed, ackReceived := p.waitForPublishAckTokens(ackTokens, p.ackTimeout); confirmed {
		p.routerInfoPublishSuccess.Add(1)
		if ackReceived {
			log.WithFields(logger.Fields{
				"at":   "PublishRouterInfo",
				"hash": logutil.HashPrefixPlain(hash),
			}).Debug("RouterInfo publication confirmed by floodfill ACK")
		} else {
			p.routerInfoPublishDirectNoAck.Add(1)
			log.WithFields(logger.Fields{
				"at":   "PublishRouterInfo",
				"hash": logutil.HashPrefixPlain(hash),
			}).Debug("RouterInfo publication accepted on direct reply route (best-effort ACK not received)")
		}
		return nil
	}

	p.routerInfoPublishFail.Add(1)
	return oops.Errorf("floodfill did not acknowledge RouterInfo DatabaseStore within %s (DSM sent but no ACK received)", p.ackTimeout)
}

// sendDatabaseStoreMessagesWithMinSuccess sends DatabaseStore messages to floodfills
// and returns the reply tokens from successful sends. It fails if successful sends
// are below minSuccess.
func (p *Publisher) sendDatabaseStoreMessagesWithMinSuccess(hash common.Hash, data []byte, dataType byte, floodfills []router_info.RouterInfo, minSuccess int) ([]uint32, error) {
	if len(floodfills) == 0 {
		return nil, oops.Errorf("failed to send to any floodfill: no floodfills selected")
	}
	if minSuccess <= 0 {
		minSuccess = 1
	}
	if minSuccess > len(floodfills) {
		minSuccess = len(floodfills)
	}

	type sendResult struct {
		token uint32
		err   error
	}

	resultCh := make(chan sendResult, len(floodfills))
	for _, ff := range floodfills {
		go func(floodfill router_info.RouterInfo) {
			// The collector below reads exactly len(floodfills) results, so a
			// panic must still produce one or the join hangs. Recover, log, and
			// report the failure as an error result.
			defer func() {
				if r := recover(); r != nil {
					logAt("sendDatabaseStoreMessagesWithMinSuccess").WithField("panic", r).
						Error("recovered from panic in floodfill DatabaseStore send goroutine")
					resultCh <- sendResult{err: oops.Errorf("panic in floodfill send: %v", r)}
				}
			}()
			token, err := p.sendDatabaseStoreToFloodfill(hash, data, dataType, floodfill)
			resultCh <- sendResult{token: token, err: err}
		}(ff)
	}

	errors := make([]error, 0, len(floodfills))
	ackTokens := make([]uint32, 0, len(floodfills))
	for i := 0; i < len(floodfills); i++ {
		result := <-resultCh
		if result.err != nil {
			errors = append(errors, result.err)
			continue
		}
		if result.token != 0 {
			ackTokens = append(ackTokens, result.token)
		}
	}

	successes := len(floodfills) - len(errors)
	if successes < minSuccess {
		if len(errors) == 0 {
			return nil, oops.Errorf("floodfill send quorum not met: successes=%d min_required=%d", successes, minSuccess)
		}
		return nil, oops.Errorf("floodfill send quorum not met: successes=%d min_required=%d first_error=%w", successes, minSuccess, errors[0])
	}

	if len(ackTokens) == 0 {
		return nil, oops.Errorf("floodfill send succeeded but no reply tokens were produced")
	}

	return ackTokens, nil
}

// verifyRouterInfoRetrievable probes selected floodfills with a RouterInfo lookup
// for our hash. Success requires at least one DatabaseStore RouterInfo response
// matching the target hash, proving network retrievability beyond local publish.
func (p *Publisher) verifyRouterInfoRetrievable(target common.Hash, floodfills []router_info.RouterInfo) error {
	p.fieldMu.RLock()
	transport := p.lookupTransport
	p.fieldMu.RUnlock()
	if transport == nil {
		log.WithFields(logger.Fields{
			"at":     "verifyRouterInfoRetrievable",
			"target": logutil.HashPrefixPlain(target),
			"reason": "lookup transport not configured; skipping post-publish verification",
		}).Warn("RouterInfo publication verification skipped")
		return nil
	}

	if len(floodfills) == 0 {
		return oops.Errorf("no floodfills available for RouterInfo verification")
	}

	from := target
	if p.routerInfoProvider != nil {
		if ri, err := p.routerInfoProvider.GetRouterInfo(); err == nil {
			if riHash, err := ri.IdentHash(); err == nil {
				from = riHash
			}
		}
	}

	replyTunnelID, replyGateway, hasReplyRoute := p.selectReplyRoute()

	type verifyResult struct {
		matched bool
		reason  string
	}

	results := make(chan verifyResult, len(floodfills))
	for _, ff := range floodfills {
		go func(floodfill router_info.RouterInfo) {
			// The collector below reads exactly len(floodfills) results, so a
			// panic must still produce one or the join hangs. Every normal send
			// in this body is immediately followed by return, so a panic can only
			// happen before the first send; recovering here emits a non-matching
			// result without double-sending.
			defer func() {
				if r := recover(); r != nil {
					logAt("verifyRouterInfoRetrievable").WithField("panic", r).
						Error("recovered from panic in floodfill verification goroutine")
					results <- verifyResult{matched: false, reason: fmt.Sprintf("panic in verification: %v", r)}
				}
			}()
			ctx, cancel := context.WithTimeout(p.ctx, p.verifyTimeout)
			defer cancel()

			ffHash, ffHashErr := floodfill.IdentHash()
			lookup := i2np.NewDatabaseLookup(target, from, i2np.DatabaseLookupFlagTypeRI, nil)
			if hasReplyRoute {
				lookup = i2np.NewDatabaseLookupWithTunnel(target, replyGateway, replyTunnelID, i2np.DatabaseLookupFlagTypeRI, nil)
			}
			respData, msgType, err := sendDatabaseLookupWithTimeout(ctx, transport, floodfill, lookup)
			if err != nil {
				reason := fmt.Sprintf("lookup_failed ff=%s err=%v", safeLogHashPrefix(ffHash, ffHashErr), err)
				log.WithError(err).WithFields(logger.Fields{
					"at":             "verifyRouterInfoRetrievable",
					"target":         logutil.HashPrefixPlain(target),
					"floodfill_hash": safeLogHashPrefix(ffHash, ffHashErr),
				}).Warn("RouterInfo verification lookup failed")
				results <- verifyResult{matched: false, reason: reason}
				return
			}

			if msgType != i2np.I2NPMessageTypeDatabaseStore {
				reason := fmt.Sprintf("unexpected_msg_type ff=%s type=%d", safeLogHashPrefix(ffHash, ffHashErr), msgType)
				log.WithFields(logger.Fields{
					"at":             "verifyRouterInfoRetrievable",
					"target":         logutil.HashPrefixPlain(target),
					"floodfill_hash": safeLogHashPrefix(ffHash, ffHashErr),
					"msg_type":       msgType,
				}).Warn("RouterInfo verification received non-DatabaseStore reply")
				results <- verifyResult{matched: false, reason: reason}
				return
			}

			store := &i2np.DatabaseStore{BaseI2NPMessage: i2np.NewBaseI2NPMessage(i2np.I2NPMessageTypeDatabaseStore)}
			if err := store.UnmarshalBinary(respData); err != nil {
				reason := fmt.Sprintf("store_unmarshal_failed ff=%s err=%v", safeLogHashPrefix(ffHash, ffHashErr), err)
				log.WithError(err).WithFields(logger.Fields{
					"at":             "verifyRouterInfoRetrievable",
					"target":         logutil.HashPrefixPlain(target),
					"floodfill_hash": safeLogHashPrefix(ffHash, ffHashErr),
				}).Warn("RouterInfo verification could not parse DatabaseStore reply")
				results <- verifyResult{matched: false, reason: reason}
				return
			}

			log.WithFields(logger.Fields{
				"at":                "verifyRouterInfoRetrievable",
				"target":            logutil.HashPrefixPlain(target),
				"floodfill_hash":    safeLogHashPrefix(ffHash, ffHashErr),
				"store_type":        store.GetLeaseSetType(),
				"store_key":         logutil.HashPrefixPlain(store.GetStoreKey()),
				"reply_token":       binary.BigEndian.Uint32(store.ReplyToken[:]),
				"reply_gateway_set": store.ReplyGateway != (common.Hash{}),
			}).Debug("RouterInfo verification received DatabaseStore reply")

			matched := store.GetLeaseSetType() == i2np.DatabaseStoreTypeRouterInfo && store.GetStoreKey() == target
			if matched {
				results <- verifyResult{matched: true}
				return
			}
			results <- verifyResult{matched: false, reason: fmt.Sprintf("mismatch ff=%s store_type=%d store_key=%s", safeLogHashPrefix(ffHash, ffHashErr), store.GetLeaseSetType(), logutil.HashPrefixPlain(store.GetStoreKey()))}
		}(ff)
	}

	failureReasons := make([]string, 0, len(floodfills))
	for i := 0; i < len(floodfills); i++ {
		result := <-results
		if result.matched {
			log.WithFields(logger.Fields{
				"at":     "verifyRouterInfoRetrievable",
				"target": logutil.HashPrefixPlain(target),
			}).Debug("RouterInfo post-publish verification succeeded")
			return nil
		}
		if result.reason != "" {
			failureReasons = append(failureReasons, result.reason)
		}
	}

	if len(failureReasons) == 0 {
		return oops.Errorf("post-publish RouterInfo verification failed: no floodfill returned matching RouterInfo")
	}
	return oops.Errorf("post-publish RouterInfo verification failed: no floodfill returned matching RouterInfo; details: %s", strings.Join(failureReasons, "; "))
}

// selectFloodfillsForPublishing selects the closest floodfills for a given hash.
// Per the I2P spec the DHT key used for peer selection is the routing key,
// not the raw hash: routing_key = SHA256(hash || yyyyMMdd_UTC).
func (p *Publisher) selectFloodfillsForPublishing(hash common.Hash) ([]router_info.RouterInfo, error) {
	p.fieldMu.RLock()
	forcedHash := p.forceTargetHash
	resolver := p.forceTargetResolver
	p.fieldMu.RUnlock()

	if forcedHash != nil {
		routers := p.db.GetAllRouterInfos()
		for _, ri := range routers {
			riHash, riErr := ri.IdentHash()
			if riErr != nil {
				continue
			}
			if riHash == *forcedHash {
				log.WithFields(logger.Fields{
					"at":          "selectFloodfillsForPublishing",
					"forced_hash": logutil.HashPrefixPlain(*forcedHash),
					"target_hash": logutil.HashPrefixPlain(hash),
				}).Debug("forced target router found in local NetDB; using as sole publication target")
				return []router_info.RouterInfo{ri}, nil
			}
		}
		log.WithFields(logger.Fields{
			"at":            "selectFloodfillsForPublishing",
			"forced_hash":   logutil.HashPrefixPlain(*forcedHash),
			"known_routers": len(routers),
		}).Warn("forced target router not in local NetDB; attempting network lookup")

		if resolver != nil {
			if ri, rerr := resolver.Lookup(*forcedHash, defaultLookupTimeout); rerr == nil && ri != nil {
				p.db.StoreRouterInfo(*ri)
				log.WithFields(logger.Fields{
					"at":          "selectFloodfillsForPublishing",
					"forced_hash": logutil.HashPrefixPlain(*forcedHash),
				}).Debug("forced target router resolved from network; using as sole publication target")
				return []router_info.RouterInfo{*ri}, nil
			} else if rerr != nil {
				log.WithError(rerr).WithFields(logger.Fields{
					"at":          "selectFloodfillsForPublishing",
					"forced_hash": logutil.HashPrefixPlain(*forcedHash),
				}).Warn("forced target router network lookup failed; falling back to normal floodfill selection")
			}
		} else {
			log.WithFields(logger.Fields{
				"at":          "selectFloodfillsForPublishing",
				"forced_hash": logutil.HashPrefixPlain(*forcedHash),
			}).Warn("forced target router not found and no resolver configured; falling back to normal floodfill selection")
		}
	}

	floodfills, err := p.db.SelectFloodfillRouters(RoutingKey(hash, time.Now()), p.floodfillCount)
	if err != nil {
		log.WithError(err).Error("Failed to select floodfill routers")
		return nil, err
	}

	eligible := make([]router_info.RouterInfo, 0, len(floodfills))
	for _, ri := range floodfills {
		if isEligiblePublishFloodfill(ri) {
			eligible = append(eligible, ri)
		}
	}

	if len(eligible) == 0 {
		prioritized := prioritizeFloodfillFallback(p.db, floodfills)
		log.WithFields(logger.Fields{
			"hash":        logutil.HashPrefixPlain(hash),
			"floodfills":  len(floodfills),
			"prioritized": len(prioritized),
		}).Warn("No eligible floodfills after publication hardening; falling back to prioritized floodfill set")
		return prioritized, nil
	}

	log.WithFields(logger.Fields{
		"hash":                logutil.HashPrefixPlain(hash),
		"floodfills":          len(floodfills),
		"eligible_floodfills": len(eligible),
	}).Debug("Selected floodfill routers for publishing")

	return eligible, nil
}

// prioritizeFloodfillFallback returns a deterministic fallback ordering that
// prefers non-stale and higher-score peers when publication hardening filters
// everything out. This preserves liveness while reducing repeated publication
// attempts to chronically weak floodfills.
func prioritizeFloodfillFallback(db NetworkDatabase, candidates []router_info.RouterInfo) []router_info.RouterInfo {
	stdDB, ok := db.(*StdNetDB)
	if !ok || stdDB.PeerTracker == nil || len(candidates) <= 1 {
		return candidates
	}

	type scoredFloodfill struct {
		ri    router_info.RouterInfo
		score float64
		stale bool
	}

	scored := make([]scoredFloodfill, 0, len(candidates))
	for _, ri := range candidates {
		hash, err := ri.IdentHash()
		if err != nil {
			scored = append(scored, scoredFloodfill{ri: ri, score: neutralPeerScore, stale: false})
			continue
		}
		scored = append(scored, scoredFloodfill{
			ri:    ri,
			score: stdDB.PeerTracker.ScorePeer(hash),
			stale: stdDB.PeerTracker.IsLikelyStale(hash),
		})
	}

	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].stale != scored[j].stale {
			return !scored[i].stale
		}
		if scored[i].score == scored[j].score {
			return i < j
		}
		return scored[i].score > scored[j].score
	})

	prioritized := make([]router_info.RouterInfo, 0, len(scored))
	for _, candidate := range scored {
		prioritized = append(prioritized, candidate.ri)
	}

	return prioritized
}

// isEligiblePublishFloodfill applies additional publication-time eligibility checks
// beyond the caps="f" floodfill marker. Publishing to unreachable or stale floodfills
// can make RouterInfo look successfully published locally while remaining
// unretrievable by remote routers.
func isEligiblePublishFloodfill(ri router_info.RouterInfo) bool {
	if !strings.ContainsRune(ri.RouterCapabilities(), 'R') || strings.ContainsRune(ri.RouterCapabilities(), 'H') {
		return false
	}

	direct, viaIntro := hasReachableAddress(&ri)
	if !direct && !viaIntro {
		return false
	}

	if published := ri.Published(); published != nil {
		if time.Since(published.Time()) > maxRouterInfoAge {
			return false
		}
	}

	return true
}

func isPublishableLocalRouterInfo(ri *router_info.RouterInfo) bool {
	if ri == nil {
		return false
	}
	if strings.ContainsRune(ri.RouterCapabilities(), 'H') || !strings.ContainsRune(ri.RouterCapabilities(), 'R') {
		return false
	}
	direct, viaIntro := hasReachableAddress(ri)
	return direct || viaIntro
}

// sendDatabaseStoreMessages sends DatabaseStore messages to specified floodfills
func (p *Publisher) sendDatabaseStoreMessages(hash common.Hash, data []byte, dataType byte, floodfills []router_info.RouterInfo) error {
	if len(floodfills) == 0 {
		return oops.Errorf("failed to send to any floodfill: no floodfills selected")
	}

	type sendResult struct {
		err error
	}

	resultCh := make(chan sendResult, len(floodfills))
	for _, ff := range floodfills {
		go func(floodfill router_info.RouterInfo) {
			// The collector below reads exactly len(floodfills) results, so a
			// panic must still produce one or the join hangs. The channel is
			// buffered and never closed, so the send itself cannot panic; a panic
			// can only occur in sendDatabaseStoreToFloodfill, before the send.
			defer func() {
				if r := recover(); r != nil {
					logAt("sendDatabaseStoreMessages").WithField("panic", r).
						Error("recovered from panic in floodfill DatabaseStore send goroutine")
					resultCh <- sendResult{err: oops.Errorf("panic in floodfill send: %v", r)}
				}
			}()
			_, err := p.sendDatabaseStoreToFloodfill(hash, data, dataType, floodfill)
			resultCh <- sendResult{err: err}
		}(ff)
	}

	var errors []error
	for i := 0; i < len(floodfills); i++ {
		result := <-resultCh
		if result.err != nil {
			errors = append(errors, result.err)
		}
	}

	if len(errors) > 0 {
		// Build a summary of error messages for debugging
		errMsgs := make([]string, 0, len(errors))
		for _, e := range errors {
			errMsgs = append(errMsgs, e.Error())
		}
		log.WithFields(logger.Fields{
			"hash":         logutil.HashPrefixPlain(hash),
			"errors":       len(errors),
			"total":        len(floodfills),
			"error_detail": errMsgs,
		}).Warn("Some DatabaseStore messages failed to send")
		return oops.Errorf("failed to send to %d of %d floodfills: first error: %w", len(errors), len(floodfills), errors[0])
	}

	log.WithFields(logger.Fields{
		"hash":       logutil.HashPrefixPlain(hash),
		"floodfills": len(floodfills),
	}).Debug("Successfully published to all floodfills")

	return nil
}

// sendDatabaseStoreToFloodfill sends a DatabaseStore message to a specific floodfill
// through an outbound tunnel for anonymity. This method coordinates the tunnel selection,
// message creation, and delivery to the gateway router.
func (p *Publisher) sendDatabaseStoreToFloodfill(hash common.Hash, data []byte, dataType byte, floodfill router_info.RouterInfo) (uint32, error) {
	// For RouterInfo publication, prefer direct delivery to the selected floodfill.
	// This guarantees destination targeting for the highest-impact publication path.
	// Do NOT fall back to tunnel-gateway wrapping for RouterInfo: a bare
	// DatabaseStore injected into an outbound tunnel is delivered to that
	// tunnel's endpoint, not explicitly to the selected floodfill.
	if dataType == i2np.DatabaseStoreTypeRouterInfo {
		ffHash, err := floodfill.IdentHash()
		if err != nil {
			return 0, oops.Errorf("failed to get floodfill hash: %w", err)
		}

		log.WithFields(logger.Fields{
			"data_hash":      logutil.HashPrefixPlain(hash),
			"floodfill_hash": logutil.HashPrefixPlain(ffHash),
		}).Debug("Sending RouterInfo DatabaseStore directly to selected floodfill")

		token, err := p.sendDatabaseStoreDirect(hash, data, dataType, floodfill)
		if err != nil {
			return 0, err
		}
		return token, nil
	}

	// For non-RouterInfo entries keep tunnel-anonymous publication behavior.
	var unreachable error
	for attempt := 1; ; attempt++ {
		selectedTunnel, gatewayHash, err := p.selectAndValidateTunnel()
		if err != nil {
			if unreachable != nil {
				return 0, unreachable
			}
			return 0, err
		}
		token, err := p.sendDatabaseStoreThroughTunnel(selectedTunnel, gatewayHash, hash, data, dataType, floodfill)
		if !errors.Is(err, tunnel.ErrGatewayUnreachable) {
			return token, err
		}
		// Nothing can be sent through this tunnel any more, so try another.
		p.pool.RemoveTunnel(selectedTunnel.ID)
		unreachable = err
		if attempt == maxTunnelAttempts {
			return 0, err
		}
	}
}

// maxTunnelAttempts is how many outbound tunnels are tried for one message when
// their first hops cannot be reached.
const maxTunnelAttempts = 3

// sendDatabaseStoreThroughTunnel sends a DatabaseStore message for a floodfill
// through the given outbound tunnel.
func (p *Publisher) sendDatabaseStoreThroughTunnel(selectedTunnel *tunnel.TunnelState, gatewayHash, hash common.Hash, data []byte, dataType byte, floodfill router_info.RouterInfo) (uint32, error) {
	ffHash, err := floodfill.IdentHash()
	if err != nil {
		return 0, oops.Errorf("failed to get floodfill hash: %w", err)
	}

	log.WithFields(logger.Fields{
		"data_hash":      logutil.HashPrefixPlain(hash),
		"floodfill_hash": logutil.HashPrefixPlain(ffHash),
		"tunnel_id":      selectedTunnel.ID,
	}).Trace("Sending DatabaseStore message to floodfill through tunnel")

	// Build the DatabaseStore I2NP message and serialize it. These bytes are the
	// tunnel payload; the gateway wraps them in delivery instructions, fragments
	// them to fit 1003-byte blocks, and encrypts one AES layer per hop.
	dbStoreMsg, err := p.createDatabaseStoreMessage(hash, data, dataType)
	if err != nil {
		return 0, err
	}
	dbStoreBytes, err := dbStoreMsg.MarshalBinary()
	if err != nil {
		return 0, oops.Errorf("failed to marshal DatabaseStore I2NP message: %w", err)
	}

	// Encapsulate as the tunnel's creator. A bare type-19 TunnelGateway handed to
	// hop 0 is not a degraded send: hop 0 cannot consume a gateway message for a
	// tunnel it only participates in, and the cleartext payload identifies us as
	// the sender (the I2P-002 leak class). Only the creator holds every hop's
	// layer key, so only it can build a peelable record.
	gw, err := selectedTunnel.CreatorGateway()
	if err != nil {
		return 0, oops.Wrapf(err, "outbound tunnel %d cannot encapsulate traffic", selectedTunnel.ID)
	}

	// DTLocal delivery: the tunnel's endpoint router processes the DatabaseStore
	// in its router context (stores it and floods it toward the target), which is
	// how reference implementations publish through an exploratory outbound
	// tunnel. We have no inbound tunnel for the floodfill, so DTTunnel addressing
	// is not available here.
	records, err := gw.SendWithDelivery(dbStoreBytes, tunnel.LocalDelivery())
	if err != nil {
		return 0, oops.Wrapf(err, "failed to encapsulate DatabaseStore for tunnel %d", selectedTunnel.ID)
	}

	// Hand each layered record to hop 0 as a type-18 TunnelData addressed with
	// hop 0's own receive tunnel ID.
	hopReceiveID := gw.HopReceiveTunnelID()
	for i, record := range records {
		if err := p.sendTunnelRecordToGateway(gatewayHash, hopReceiveID, record); err != nil {
			return 0, oops.Wrapf(err, "failed to send tunnel record %d/%d to gateway", i+1, len(records))
		}
	}

	log.WithFields(logger.Fields{
		"data_hash":      logutil.HashPrefixPlain(hash),
		"floodfill_hash": logutil.HashPrefixPlain(ffHash),
		"tunnel_id":      selectedTunnel.ID,
		"gateway_hash":   logutil.HashPrefixPlain(gatewayHash),
		"record_count":   len(records),
	}).Debug("DatabaseStore encapsulated and sent to tunnel gateway")

	return 0, nil
}

// sendTunnelRecordToGateway wraps one 1028-byte layered tunnel record in a
// type-18 TunnelData message and hands it to the gateway router (hop 0).
//
// The TunnelData header carries hop 0's own receive tunnel ID; the record's
// first 4 bytes (the in-clear next-hop ID) travel inside the 1024-byte payload,
// so the header carries record bytes 4..1027.
func (p *Publisher) sendTunnelRecordToGateway(gatewayHash common.Hash, hopReceiveID tunnel.TunnelID, record []byte) error {
	if len(record) != tunnel.TunnelMessageSize {
		return oops.Errorf("tunnel record must be %d bytes, got %d", tunnel.TunnelMessageSize, len(record))
	}

	var payload [i2np.TunnelDataPayloadSize]byte
	copy(payload[:], record[tunnel.TunnelIDSize:])

	msg := i2np.NewTunnelDataMessage(hopReceiveID, payload)
	return p.sendMessageThroughGateway(gatewayHash, msg)
}

// sendDatabaseStoreDirect sends a DatabaseStore message directly to a floodfill
// over the transport session. This is only used as a bootstrap path for
// RouterInfo publication when no outbound exploratory tunnel is available yet.
func (p *Publisher) sendDatabaseStoreDirect(hash common.Hash, data []byte, dataType byte, floodfill router_info.RouterInfo) (uint32, error) {
	msg, err := p.createDatabaseStoreMessage(hash, data, dataType)
	if err != nil {
		return 0, err
	}
	replyToken := uint32(0)
	if dbStore, ok := msg.(*i2np.DatabaseStore); ok {
		replyToken = binary.BigEndian.Uint32(dbStore.ReplyToken[:])
	}

	ffHash, err := floodfill.IdentHash()
	if err != nil {
		return 0, oops.Errorf("failed to get floodfill hash: %w", err)
	}

	log.WithFields(logger.Fields{
		"data_hash":      logutil.HashPrefixPlain(hash),
		"floodfill_hash": logutil.HashPrefixPlain(ffHash),
		"msg_type":       msg.Type(),
	}).Debug("Sending DatabaseStore directly to floodfill")
	if dbStore, ok := msg.(*i2np.DatabaseStore); ok {
		exp := dbStore.Expiration()
		log.WithFields(logger.Fields{
			"at":              "sendDatabaseStoreDirect",
			"data_hash":       logutil.HashPrefixPlain(hash),
			"floodfill_hash":  logutil.HashPrefixPlain(ffHash),
			"message_id":      dbStore.MessageID(),
			"expiration_utc":  exp.UTC().Format(time.RFC3339Nano),
			"expires_in":      time.Until(exp).String(),
			"reply_token":     binary.BigEndian.Uint32(dbStore.ReplyToken[:]),
			"reply_tunnel_id": binary.BigEndian.Uint32(dbStore.ReplyTunnelID[:]),
			"reply_gateway":   logutil.HashPrefixPlain(dbStore.ReplyGateway),
		}).Debug("RouterInfo DatabaseStore reply route fields")
	}

	p.fieldMu.RLock()
	transport := p.transport
	p.fieldMu.RUnlock()
	if transport == nil {
		return 0, oops.Errorf("transport manager not available")
	}

	session, err := transport.GetSession(floodfill)
	if err != nil {
		return 0, oops.Errorf("failed to get transport session to floodfill: %w", err)
	}
	defer transport.ReleaseSession()
	if err := session.QueueSendI2NP(msg); err != nil {
		return 0, oops.Errorf("failed to queue direct DatabaseStore transmission: %w", err)
	}
	return replyToken, nil
}

// selectAndValidateTunnel selects an active outbound tunnel and validates it has hops.
// Retries up to 3 times with a short delay to handle transient tunnel unavailability
// during startup when tunnels are still being built.
// Returns the selected tunnel, gateway hash, and any error encountered.
func (p *Publisher) selectAndValidateTunnel() (*tunnel.TunnelState, common.Hash, error) {
	const maxRetries = 3
	const retryDelay = 2 * time.Second

	var lastErr error
	for attempt := 0; attempt < maxRetries; attempt++ {
		selectedTunnel, gatewayHash, err := p.attemptTunnelSelection()
		if err == nil {
			return selectedTunnel, gatewayHash, nil
		}

		lastErr = err
		if attempt < maxRetries-1 {
			log.WithField("attempt", attempt+1).Debug("Tunnel selection failed, retrying after delay")
			time.Sleep(retryDelay)
		}
	}
	return nil, common.Hash{}, lastErr
}

// attemptTunnelSelection attempts to select a tunnel and validate it has hops.
func (p *Publisher) attemptTunnelSelection() (*tunnel.TunnelState, common.Hash, error) {
	selectedTunnel := p.pool.SelectTunnel()
	if selectedTunnel == nil {
		return nil, common.Hash{}, oops.Errorf("no active outbound tunnels available")
	}

	if len(selectedTunnel.Hops) == 0 {
		return nil, common.Hash{}, oops.Errorf("tunnel has no hops")
	}

	gatewayHash := selectedTunnel.Hops[0]
	return selectedTunnel, gatewayHash, nil
}

// createDatabaseStoreMessage creates a DatabaseStore I2NP message with the provided
// hash, data, and type. The dataType should be one of the DATABASE_STORE_TYPE_* constants:
// - DatabaseStoreTypeRouterInfo (0): For RouterInfo entries
// - DatabaseStoreTypeLeaseSet (1): For original LeaseSet entries
// - DatabaseStoreTypeLeaseSet2 (3): For LeaseSet2 entries (standard as of 0.9.38+)
// - DatabaseStoreTypeEncryptedLeaseSet (5): For EncryptedLeaseSet entries (0.9.39+)
// - DatabaseStoreTypeMetaLeaseSet (7): For MetaLeaseSet entries (0.9.40+)
func (p *Publisher) createDatabaseStoreMessage(hash common.Hash, data []byte, dataType byte) (i2np.Message, error) {
	dbStore := i2np.NewDatabaseStore(hash, data, dataType)
	useTunnelReplyRoute := false
	var replyTunnelID [4]byte
	var replyGateway common.Hash
	if rtID, rg, ok := p.selectReplyRoute(); ok {
		replyTunnelID = rtID
		replyGateway = rg
		useTunnelReplyRoute = true
		// RouterInfo publication needs ACK reliability over strict anonymity.
		// If the selected reply route resolves to our own router hash as gateway,
		// treat it as a direct-reply scenario instead of a tunnel reply route.
		if dataType == i2np.DatabaseStoreTypeRouterInfo {
			if localRouterHash, ok := p.localRouterHash(); ok && replyGateway == localRouterHash {
				log.WithFields(logger.Fields{
					"at":            "createDatabaseStoreMessage",
					"data_hash":     logutil.HashPrefixPlain(hash),
					"store_type":    dataType,
					"reply_gateway": logutil.HashPrefixPlain(replyGateway),
					"reply_route":   "direct_router_fallback",
				}).Debug("RouterInfo reply route uses local gateway hash; falling back to direct reply fields")
				useTunnelReplyRoute = false
			}
		}
	}

	if useTunnelReplyRoute {
		replyToken, err := generateReplyToken()
		if err != nil {
			return nil, oops.Errorf("failed to generate DatabaseStore reply token: %w", err)
		}
		dbStore.ReplyToken = replyToken
		dbStore.ReplyTunnelID = replyTunnelID
		dbStore.ReplyGateway = replyGateway
		log.WithFields(logger.Fields{
			"at":              "createDatabaseStoreMessage",
			"data_hash":       logutil.HashPrefixPlain(hash),
			"store_type":      dataType,
			"reply_token":     binary.BigEndian.Uint32(replyToken[:]),
			"reply_tunnel_id": binary.BigEndian.Uint32(replyTunnelID[:]),
			"reply_gateway":   logutil.HashPrefixPlain(replyGateway),
			"reply_route":     "inbound_tunnel",
		}).Debug("DatabaseStore reply route selected")
		p.registerPendingReplyToken(replyToken)
	} else if dataType == i2np.DatabaseStoreTypeRouterInfo {
		// For RouterInfo publication, request a DeliveryStatus/flood even when no
		// inbound reply tunnel is available by setting a direct-reply gateway.
		// With reply token > 0, DatabaseStore includes reply routing fields.
		replyToken, err := generateReplyToken()
		if err != nil {
			return nil, oops.Errorf("failed to generate DatabaseStore reply token: %w", err)
		}
		dbStore.ReplyToken = replyToken
		gatewayResolved := false
		if p.routerInfoProvider != nil {
			if ri, err := p.routerInfoProvider.GetRouterInfo(); err == nil {
				if riHash, err := ri.IdentHash(); err == nil {
					dbStore.ReplyGateway = riHash
					gatewayResolved = riHash != (common.Hash{})
				}
			}
		}
		log.WithFields(logger.Fields{
			"at":              "createDatabaseStoreMessage",
			"data_hash":       logutil.HashPrefixPlain(hash),
			"store_type":      dataType,
			"reply_token":     binary.BigEndian.Uint32(replyToken[:]),
			"reply_tunnel_id": binary.BigEndian.Uint32(dbStore.ReplyTunnelID[:]),
			"reply_gateway":   logutil.HashPrefixPlain(dbStore.ReplyGateway),
			"reply_route":     "direct_router",
		}).Debug("DatabaseStore direct reply route selected")
		p.registerPendingReplyToken(replyToken)
		// Only a direct route with a resolved reply gateway can ever receive the
		// DeliveryStatus (the floodfill reflects it back to that hash). Mark it
		// best-effort so bootstrap publication is not blocked by the propagation
		// chicken-and-egg. A zero gateway means the floodfill has nowhere to send
		// the ack, so publication still requires the ack there.
		if gatewayResolved {
			p.registerDirectReplyToken(replyToken)
		}
	}
	return dbStore, nil
}

func (p *Publisher) localRouterHash() (common.Hash, bool) {
	if p.routerInfoProvider == nil {
		return common.Hash{}, false
	}
	ri, err := p.routerInfoProvider.GetRouterInfo()
	if err != nil || ri == nil {
		return common.Hash{}, false
	}
	h, err := ri.IdentHash()
	if err != nil || h == (common.Hash{}) {
		return common.Hash{}, false
	}
	return h, true
}

// waitForPublishAckTokens waits for a DeliveryStatus ACK for one of the provided
// reply tokens. This avoids cross-attribution between concurrent publish attempts.
//
// It returns (confirmed, ackReceived):
//   - ackReceived=true: a matching DeliveryStatus arrived; publication is proven.
//   - confirmed=true, ackReceived=false: no ack arrived but every candidate token
//     used a direct reply route, where the floodfill stores and floods the entry
//     on receipt and the ack cannot reach a not-yet-propagated router. The
//     successful send is accepted as proof of publication (best-effort ack).
//   - confirmed=false: no ack and at least one token used a tunnel reply route,
//     where the ack reliably returns; the missing ack is a real failure.
func (p *Publisher) waitForPublishAckTokens(tokens []uint32, timeout time.Duration) (confirmed, ackReceived bool) {
	if len(tokens) == 0 {
		return false, false
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	poll := time.NewTicker(publishAckPollInterval)
	defer poll.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return false, false
		case <-deadline.C:
			pendingTokenCount := 0
			directRouteCount := 0
			candidateCount := 0
			for _, token := range tokens {
				if token == 0 {
					continue
				}
				candidateCount++
				if _, ok := p.pendingReplyTokens.Load(token); ok {
					pendingTokenCount++
				}
				if _, ok := p.directReplyTokens.Load(token); ok {
					directRouteCount++
				}
			}
			// A direct reply route (reply_tunnel_id == 0, reply_gateway == our own
			// hash) means the floodfill must return the DeliveryStatus to us over a
			// direct transport session. A brand-new router cannot receive that reply
			// until its own RouterInfo has propagated to the floodfill, so the ack is
			// expected to be lost during bootstrap even though the floodfill stored
			// and flooded the entry on receipt. Accept the successful send as proof of
			// publication only when EVERY candidate token used the direct route; if
			// any token used a tunnel reply route (where the ack reliably returns), a
			// missing ack is a genuine failure and we must not mask it.
			if candidateCount > 0 && directRouteCount == candidateCount {
				log.WithFields(logger.Fields{
					"at":                       "waitForPublishAckTokens",
					"timeout":                  timeout.String(),
					"candidate_tokens":         candidateCount,
					"candidate_tokens_pending": pendingTokenCount,
					"direct_route_tokens":      directRouteCount,
					"ack_ok_total":             p.ackReplyTokenReceived.Load(),
					"ack_unexpected_total":     p.ackReplyTokenUnexpected.Load(),
				}).Debug("No DeliveryStatus ACK on direct reply route; accepting send as publication (best-effort ack)")
				return true, false
			}
			log.WithFields(logger.Fields{
				"at":                       "waitForPublishAckTokens",
				"timeout":                  timeout.String(),
				"candidate_tokens":         candidateCount,
				"candidate_tokens_pending": pendingTokenCount,
				"direct_route_tokens":      directRouteCount,
				"ack_ok_total":             p.ackReplyTokenReceived.Load(),
				"ack_unexpected_total":     p.ackReplyTokenUnexpected.Load(),
			}).Debug("timed out waiting for DeliveryStatus ACK tokens")
			return false, false
		case <-poll.C:
			for _, token := range tokens {
				if token == 0 {
					continue
				}
				if _, ok := p.ackedReplyTokens.Load(token); ok {
					return true, true
				}
			}
		}
	}
}

// HandleDeliveryStatus records DeliveryStatus acknowledgements for pending
// DatabaseStore reply tokens. It is wired into MessageProcessor via router
// startup and allows publication diagnostics to confirm token round-trips.
func (p *Publisher) HandleDeliveryStatus(msgID int, timestamp time.Time) error {
	if msgID <= 0 || uint64(msgID) > math.MaxUint32 {
		p.ackReplyTokenUnexpected.Add(1)
		log.WithFields(logger.Fields{
			"at":         "Publisher.HandleDeliveryStatus",
			"message_id": msgID,
			"timestamp":  timestamp,
			"reason":     "out-of-range message id",
		}).Debug("Ignoring unexpected DeliveryStatus")
		return nil
	}

	token := uint32(msgID)
	if createdAt, ok := p.pendingReplyTokens.LoadAndDelete(token); ok {
		p.ackReplyTokenReceived.Add(1)
		p.ackedReplyTokens.Store(token, time.Now())
		if ts, ok := createdAt.(time.Time); ok {
			log.WithFields(logger.Fields{
				"at":         "Publisher.HandleDeliveryStatus",
				"message_id": msgID,
				"timestamp":  timestamp,
				"ack_delay":  time.Since(ts).String(),
			}).Debug("Received DeliveryStatus for tracked DatabaseStore reply token")
		}
		return nil
	}

	p.ackReplyTokenUnexpected.Add(1)
	log.WithFields(logger.Fields{
		"at":         "Publisher.HandleDeliveryStatus",
		"message_id": msgID,
		"timestamp":  timestamp,
		"reason":     "no pending reply token",
	}).Debug("Received DeliveryStatus for unknown reply token")
	return nil
}

func (p *Publisher) registerPendingReplyToken(token [4]byte) {
	key := binary.BigEndian.Uint32(token[:])
	if key == 0 {
		return
	}
	p.pendingReplyTokens.Store(key, time.Now())
}

// registerDirectReplyToken marks a reply token as belonging to a DatabaseStore
// that used a direct reply route, so waitForPublishAckTokens can treat its ack
// as best-effort. See [Publisher.directReplyTokens].
func (p *Publisher) registerDirectReplyToken(token [4]byte) {
	key := binary.BigEndian.Uint32(token[:])
	if key == 0 {
		return
	}
	p.directReplyTokens.Store(key, time.Now())
}

func (p *Publisher) cleanupStaleReplyTokens(ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	cutoff := time.Now().Add(-ttl)
	p.pendingReplyTokens.Range(func(key, value any) bool {
		createdAt, ok := value.(time.Time)
		if !ok || createdAt.Before(cutoff) {
			p.pendingReplyTokens.Delete(key)
		}
		return true
	})
	p.ackedReplyTokens.Range(func(key, value any) bool {
		ackedAt, ok := value.(time.Time)
		if !ok || ackedAt.Before(cutoff) {
			p.ackedReplyTokens.Delete(key)
		}
		return true
	})
	p.directReplyTokens.Range(func(key, value any) bool {
		createdAt, ok := value.(time.Time)
		if !ok || createdAt.Before(cutoff) {
			p.directReplyTokens.Delete(key)
		}
		return true
	})
}

// selectReplyRoute returns a reply tunnel ID and gateway hash for DatabaseStore acks.
// ReplyGateway must identify the inbound tunnel gateway router (IBGW), not our
// local router hash, because the sender targets the gateway that owns the
// ReplyTunnelID path.
// Returns ok=false when no valid inbound reply route is available.
func (p *Publisher) selectReplyRoute() ([4]byte, common.Hash, bool) {
	p.fieldMu.RLock()
	inboundPool := p.inboundPool
	p.fieldMu.RUnlock()

	if inboundPool == nil {
		return [4]byte{}, common.Hash{}, false
	}

	active := inboundPool.GetActiveTunnels()
	if len(active) == 0 {
		return [4]byte{}, common.Hash{}, false
	}

	// Prefer multi-hop inbound tunnels for reply routing. A multi-hop tunnel has
	// a distinct remote IBGW, which is the canonical destination for
	// DatabaseStore DeliveryStatus replies from floodfills.
	inbound := active[0]
	for _, candidate := range active {
		if candidate != nil && len(candidate.Hops) > 0 {
			inbound = candidate
			break
		}
	}

	replyID := inbound.GatewayTunnelID
	if replyID == 0 {
		replyID = inbound.ID
	}

	var replyTunnelID [4]byte
	binary.BigEndian.PutUint32(replyTunnelID[:], uint32(replyID))

	// For a multi-hop inbound tunnel the first hop is the IBGW in our stored
	// hop ordering. For a
	// zero-hop tunnel (Hops is empty) we ARE the gateway ourselves — use our
	// own router hash so the floodfill can route the DeliveryStatus back.
	var gateway common.Hash
	if len(inbound.Hops) > 0 {
		gateway = inbound.Hops[0]
	} else if p.routerInfoProvider != nil {
		if ri, err := p.routerInfoProvider.GetRouterInfo(); err == nil {
			if h, err := ri.IdentHash(); err == nil {
				gateway = h
			}
		}
	}
	if gateway == (common.Hash{}) {
		return [4]byte{}, common.Hash{}, false
	}

	return replyTunnelID, gateway, true
}

// generateReplyToken returns a cryptographically random non-zero DatabaseStore reply token.
// Floodfills use a non-zero token to decide whether to flood the store entry.
func generateReplyToken() ([4]byte, error) {
	var token [4]byte
	for attempt := 0; attempt < replyTokenGenerationAttempts; attempt++ {
		if _, err := crand.Read(token[:]); err != nil {
			return [4]byte{}, err
		}
		if token != ([4]byte{}) {
			return token, nil
		}
	}

	// Extremely unlikely fallback: preserve non-zero invariant even if RNG repeatedly returns all-zero bytes.
	token[3] = 1
	return token, nil
}

func safeLogHashPrefix(hash common.Hash, err error) string {
	if err != nil {
		return "unknown"
	}
	return logutil.HashPrefixPlain(hash)
}

func sendDatabaseLookupWithTimeout(ctx context.Context, transport LookupTransport, ff router_info.RouterInfo, lookup *i2np.DatabaseLookup) ([]byte, int, error) {
	return transport.SendDatabaseLookup(ctx, ff, lookup)
}

// sendMessageThroughGateway sends an I2NP message to a gateway router via transport.
// This retrieves the gateway RouterInfo, establishes a transport session, and queues
// the message for transmission.
func (p *Publisher) sendMessageThroughGateway(gatewayHash common.Hash, msg i2np.Message) error {
	// Get gateway router's RouterInfo from NetDB
	gatewayRouterInfo, err := p.getGatewayRouterInfo(gatewayHash)
	if err != nil {
		return oops.Errorf("failed to get gateway RouterInfo: %w: %w", tunnel.ErrGatewayUnreachable, err)
	}

	// Get or create transport session to gateway router
	p.fieldMu.RLock()
	transport := p.transport
	p.fieldMu.RUnlock()
	if transport == nil {
		return oops.Errorf("transport manager not available")
	}
	session, err := transport.GetSession(*gatewayRouterInfo)
	if err != nil {
		return oops.Errorf("failed to get transport session to gateway: %w: %w", tunnel.ErrGatewayUnreachable, err)
	}
	defer transport.ReleaseSession()

	// Queue message for transmission
	if err := session.QueueSendI2NP(msg); err != nil {
		return oops.Errorf("failed to queue message for transmission: %w", err)
	}
	return nil
}

// getGatewayRouterInfo retrieves the RouterInfo for a gateway router from the NetDB.
// Returns an error if the RouterInfo cannot be retrieved or has no identity.
func (p *Publisher) getGatewayRouterInfo(gatewayHash common.Hash) (*router_info.RouterInfo, error) {
	// Get RouterInfo from NetDB using the hash
	riChan := p.db.GetRouterInfo(gatewayHash)
	if riChan == nil {
		return nil, oops.Errorf("gateway %x not found in NetDB", gatewayHash[:hashLogPrefixBytes])
	}
	ri, ok := <-riChan
	if !ok {
		return nil, oops.Errorf("failed to retrieve RouterInfo for gateway %x", gatewayHash[:hashLogPrefixBytes])
	}

	// Check if RouterInfo has a valid identity by verifying we can get its hash.
	// Note: We don't use IsValid() because in test environments, RouterInfo without
	// addresses may be considered invalid even though they have valid identities.
	// For transport purposes, we only need a valid identity to establish a session.
	_, err := ri.IdentHash()
	if err != nil {
		return nil, oops.Errorf("gateway %x not found in NetDB or has no valid identity: %w", gatewayHash[:hashLogPrefixBytes], err)
	}

	return &ri, nil
}

// SetTransport sets the transport manager after publisher creation.
// This allows the transport to be configured after initial publisher setup.
func (p *Publisher) SetTransport(transport SessionProvider) {
	p.fieldMu.Lock()
	p.transport = transport
	p.fieldMu.Unlock()
}

// SetLookupTransport configures the direct lookup transport used for
// post-publication RouterInfo retrievability checks.
func (p *Publisher) SetLookupTransport(transport LookupTransport) {
	p.fieldMu.Lock()
	p.lookupTransport = transport
	p.fieldMu.Unlock()
}

// PublishOurRouterInfo triggers an immediate republication of our RouterInfo
// to floodfill routers. Use this when the RouterInfo has changed (e.g. after
// introducer addresses are updated following NAT detection).
func (p *Publisher) PublishOurRouterInfo() {
	p.publishOurRouterInfo()
}

// GetStats returns statistics about publishing activity.
// It snapshots the publisher's configuration and the success/failure counters
// for RouterInfo publishing, sending, and verification, so operators can
// monitor whether the local RouterInfo is being published and verified.
// See also [PublisherStats], [Publisher].
func (p *Publisher) GetStats() PublisherStats {
	return PublisherStats{
		RouterInfoInterval:           p.routerInfoInterval,
		LeaseSetInterval:             p.leaseSetInterval,
		FloodfillCount:               p.floodfillCount,
		IsRunning:                    p.ctx.Err() == nil,
		RouterInfoPublishSuccess:     p.routerInfoPublishSuccess.Load(),
		RouterInfoPublishFail:        p.routerInfoPublishFail.Load(),
		RouterInfoPublishDirectNoAck: p.routerInfoPublishDirectNoAck.Load(),
		RouterInfoSendSuccess:        p.routerInfoSendSuccess.Load(),
		RouterInfoSendFail:           p.routerInfoSendFail.Load(),
		RouterInfoVerifySuccess:      p.routerInfoVerifySuccess.Load(),
		RouterInfoVerifyFail:         p.routerInfoVerifyFail.Load(),
		ReplyTokenAckReceived:        p.ackReplyTokenReceived.Load(),
		ReplyTokenAckUnexpected:      p.ackReplyTokenUnexpected.Load(),
	}
}

// PublisherStats contains statistics about publisher activity.
// It captures the publisher's configuration (intervals, floodfill count),
// whether it is currently running, and the success/failure counters for
// RouterInfo publishing, sending, and verification, plus reply-token ACK
// accounting. It is returned by GetStats for monitoring and diagnostics.
// See also [GetStats], [Publisher].
type PublisherStats struct {
	RouterInfoInterval       time.Duration
	LeaseSetInterval         time.Duration
	FloodfillCount           int
	IsRunning                bool
	RouterInfoPublishSuccess uint64
	RouterInfoPublishFail    uint64
	// RouterInfoPublishDirectNoAck counts publications accepted on a direct reply
	// route without a DeliveryStatus ACK (best-effort ack).
	RouterInfoPublishDirectNoAck uint64
	RouterInfoSendSuccess        uint64
	RouterInfoSendFail           uint64
	RouterInfoVerifySuccess      uint64
	RouterInfoVerifyFail         uint64
	ReplyTokenAckReceived        uint64
	ReplyTokenAckUnexpected      uint64
}

// Compile-time interface check
var _ interface {
	Start() error
	Stop()
	PublishLeaseSet(hash common.Hash, leaseSetData []byte) error
	PublishRouterInfo(ri router_info.RouterInfo) error
	HandleDeliveryStatus(msgID int, timestamp time.Time) error
} = (*Publisher)(nil)
