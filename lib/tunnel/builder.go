package tunnel

import (
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/go-i2p/crypto/rand"

	"github.com/go-i2p/go-i2p/lib/tunnel/buildrecord"
	"github.com/samber/oops"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/common/session_key"
	"github.com/go-i2p/logger"
)

// TunnelBuilder handles the creation of tunnel build request messages.
// It generates encrypted build records for each hop in a tunnel and constructs
// VariableTunnelBuild messages for transmission over the I2P network.
type TunnelBuilder struct {
	peerSelector PeerSelector
}

// NewTunnelBuilder creates a new TunnelBuilder with the given peer selector.
// The peer selector is used to choose routers for tunnel hops.
//
// Returns an error if the peer selector is nil.
func NewTunnelBuilder(selector PeerSelector) (*TunnelBuilder, error) {
	log.WithFields(logger.Fields{
		"at":     "(TunnelBuilder) NewTunnelBuilder",
		"phase":  "tunnel_build",
		"step":   1,
		"reason": "initializing tunnel builder",
	}).Debug("creating new tunnel builder")
	if selector == nil {
		log.WithFields(logger.Fields{
			"at":     "(TunnelBuilder) NewTunnelBuilder",
			"phase":  "tunnel_build",
			"reason": "peer selector is nil",
		}).Error("peer selector is nil")
		return nil, oops.Errorf("peer selector cannot be nil")
	}
	log.WithFields(logger.Fields{
		"at":     "(TunnelBuilder) NewTunnelBuilder",
		"phase":  "tunnel_build",
		"reason": "tunnel builder initialized successfully",
	}).Debug("tunnel builder created successfully")
	return &TunnelBuilder{peerSelector: selector}, nil
}

// BuildTunnelRequest contains the parameters needed to build a tunnel.
//
// FIX: Added RequireDirectConnectivity to enable pre-filtering of introducer-only peers.
// This prevents session establishment failures by only selecting peers with direct NTCP2 addresses.
// Set to true in production; tests may leave false to test with mock peers.
type BuildTunnelRequest struct {
	HopCount                  int           // Number of hops in the tunnel (1-8)
	IsInbound                 bool          // True for inbound tunnel, false for outbound
	IsClientTunnel            bool          // True for I2CP session-scoped client pools (vs exploratory router pools)
	ClientSessionID           uint16        // Session ID if IsClientTunnel=true; 0 otherwise (for endpoint registration)
	OwnerPool                 *Pool         // Pool that receives the tunnel; nil = exploratory
	OurIdentity               common.Hash   // Our router identity hash
	ExcludePeers              []common.Hash // Peers to exclude from selection
	ReplyTunnelID             TunnelID      // Tunnel ID for receiving build replies (0 for outbound)
	ReplyGateway              common.Hash   // Gateway hash for build replies (empty for outbound)
	UseShortBuild             bool          // Use Short Tunnel Build (STBM - modern, default true)
	RequireDirectConnectivity bool          // Only select peers with direct NTCP2 connectivity (set true in production)
}

// TunnelBuildResult contains the result of building a tunnel request.
// It reports whether the build succeeded and, on success, the session keys
// and tunnel IDs needed to encrypt and route data through the new tunnel.
// See [I2P Spec: Tunnel Creation ECIES](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/tunnel-creation-ecies.rst) for the build protocol.
type TunnelBuildResult struct {
	TunnelID         TunnelID                       // The generated tunnel ID
	GatewayTunnelID  TunnelID                       // Inbound gateway receive tunnel ID
	EndpointTunnelID TunnelID                       // Our own receive tunnel ID (inbound only)
	Hops             []router_info.RouterInfo       // Selected router hops
	Records          []BuildRequestRecord           // Build records for each hop
	OurIdentity      common.Hash                    // Our router identity hash, needed to build the inbound phony record
	ReplyKeys        []session_key.SessionKey       // Reply decryption keys for each hop
	ReplyIVs         [][buildrecord.ReplyIVLen]byte // Reply IVs for each hop
	NoiseHashes      [][32]byte                     // Per-hop Noise transcript hashes (m_H) for STBM reply AEAD decryption
	UseShortBuild    bool                           // True if using Short Tunnel Build (STBM), false for Variable Tunnel Build
	IsInbound        bool                           // True if this is an inbound tunnel

	// RecordSlots maps PATH ENTRY index -> wire slot index, populated when the
	// build message is serialized. Build record order is randomized so middle
	// hops cannot learn their position in the tunnel
	// (tunnel-creation-ecies.rst "Build Records"). Everything else in this struct
	// stays in path order; only the wire layout is permuted, so reply decryption
	// must consult this map for its AEAD/ChaCha20 nonces.
	//
	// It is indexed by PATH ENTRY, not by hop: entries [0, len(Hops)) are the
	// real hops, entry len(Hops) is the phony record when HasPhonyRecord is set,
	// and any entries past those are random padding slots. Its length is
	// therefore the number of records put on the wire, which is at least 4.
	RecordSlots []int

	// HasPhonyRecord is set when the build carries a fake record standing in for
	// the originating router, which inbound builds must always include
	// (tunnel-creation-ecies.rst "Build Records"): it carries our own 16-byte
	// hash prefix and a real X25519 ephemeral key, so the closest hop cannot tell
	// that the next hop is the originator. Its wire slot is
	// RecordSlots[len(Hops)], and it is the last path entry that carries a real
	// layer target - the padding slots past it are never addressed to anybody.
	HasPhonyRecord bool

	// PhonyChecksum is the SHA-256 digest of the phony record as it was sent.
	// The spec mandates that an inbound-tunnel originator verify its fake
	// record was not modified in transit and discard the tunnel if it was.
	PhonyChecksum [sha256.Size]byte
}

// CreateBuildRequest generates a complete tunnel build request with encrypted records.
// logBuildRequestStart logs the initiation of a tunnel build request.
func logBuildRequestStart(req BuildTunnelRequest) {
	log.WithFields(logger.Fields{
		"at":              "(TunnelBuilder) CreateBuildRequest",
		"phase":           "tunnel_build",
		"step":            "start",
		"reason":          "initiating tunnel build request creation",
		"hop_count":       req.HopCount,
		"is_inbound":      req.IsInbound,
		"use_short_build": req.UseShortBuild,
		"exclude_count":   len(req.ExcludePeers),
	}).Debug("creating tunnel build request")
}

// logHopCountError logs an error when hop count validation fails.
func logHopCountError(err error, hopCount int) {
	log.WithError(err).WithFields(logger.Fields{
		"at":        "(TunnelBuilder) CreateBuildRequest",
		"phase":     "tunnel_build",
		"reason":    "hop count validation failed",
		"hop_count": hopCount,
		"min_hops":  minOutboundHops,
		"max_hops":  maxHops,
	}).Error("invalid hop count")
}

// logPeerSelectionError logs an error when peer selection fails.
func logPeerSelectionError(err error, hopCount, excludeCount int) {
	log.WithError(err).WithFields(logger.Fields{
		"at":            "(TunnelBuilder) CreateBuildRequest",
		"phase":         "tunnel_build",
		"reason":        "peer selection failed",
		"hop_count":     hopCount,
		"exclude_count": excludeCount,
	}).Error("failed to select tunnel peers")
}

// logTunnelIDError logs an error when tunnel ID generation fails.
func logTunnelIDError(err error) {
	log.WithError(err).WithFields(logger.Fields{
		"at":     "(TunnelBuilder) CreateBuildRequest",
		"phase":  "tunnel_build",
		"reason": "tunnel ID generation failed",
	}).Error("failed to generate tunnel ID")
}

// logTunnelIDGenerated logs successful tunnel ID generation.
func logTunnelIDGenerated(tunnelID TunnelID) {
	log.WithFields(logger.Fields{
		"at":        "(TunnelBuilder) CreateBuildRequest",
		"phase":     "tunnel_build",
		"step":      "id_generated",
		"reason":    "generated unique tunnel identifier",
		"tunnel_id": tunnelID,
	}).Debug("generated tunnel ID")
}

// logBuildRequestComplete logs successful completion of the build request.
func logBuildRequestComplete(req BuildTunnelRequest, tunnelID TunnelID, recordCount int) {
	log.WithFields(logger.Fields{
		"at":              "(TunnelBuilder) CreateBuildRequest",
		"phase":           "tunnel_build",
		"step":            "complete",
		"reason":          "tunnel build request created successfully",
		"tunnel_id":       tunnelID,
		"hop_count":       req.HopCount,
		"is_inbound":      req.IsInbound,
		"use_short_build": req.UseShortBuild,
		"records_created": recordCount,
	}).Debug("tunnel build request creation complete")
}

// CreateBuildRequest builds a tunnel by performing the following process:
// 1. Select peers for tunnel hops using the peer selector
// 2. Generate a unique tunnel ID for this tunnel
// 3. Create build request records for each hop with cryptographic keys
// 4. Prepare reply decryption keys for processing build replies
//
// Returns TunnelBuildResult with all necessary information, or an error if:
// - HopCount is invalid (must be 1-8 for outbound, 0-8 for inbound)
// - Peer selection fails
// - Cryptographic key generation fails
//
// Special case: HopCount=0 with IsInbound=true produces a zero-hop inbound
// tunnel where we are simultaneously the inbound gateway (IBGW) and inbound
// endpoint (IBEP). No peers are selected, no build records are emitted, and
// no on-the-wire build message will be sent. This matches Java I2P's
// hidden-mode fallback used when the router has no public reachability.
// Outbound zero-hop is rejected because the OBGW is always us — a 0-hop
// outbound tunnel has no path to the network.
func (tb *TunnelBuilder) CreateBuildRequest(req BuildTunnelRequest) (*TunnelBuildResult, error) {
	logBuildRequestStart(req)

	if err := tb.validateHopCount(req.HopCount, req.IsInbound); err != nil {
		logHopCountError(err, req.HopCount)
		return nil, err
	}

	// Zero-hop inbound short-circuit: we are both IBGW and IBEP, so there are no
	// peers to select, no build records to emit, and no build message to send.
	// The Pool will register the resulting tunnel directly as Active.
	if req.HopCount == 0 && req.IsInbound {
		return tb.createZeroHopInboundResult(req)
	}

	peers, err := tb.selectTunnelPeers(req)
	if err != nil {
		logPeerSelectionError(err, req.HopCount, len(req.ExcludePeers))
		return nil, err
	}

	hopTunnelIDs, err := generateHopTunnelIDs(req.HopCount)
	if err != nil {
		logTunnelIDError(err)
		return nil, oops.Errorf("failed to generate hop tunnel IDs: %w", err)
	}
	// The primary tunnel ID is the first hop's receive tunnel ID
	logTunnelIDGenerated(hopTunnelIDs[0])

	// The last hop of an inbound tunnel always forwards to us.
	var endpointTunnelID TunnelID
	if req.IsInbound {
		if endpointTunnelID, err = generateTunnelID(); err != nil {
			return nil, oops.Errorf("failed to generate endpoint tunnel ID: %w", err)
		}
		req.ReplyTunnelID = endpointTunnelID
		req.ReplyGateway = req.OurIdentity
	}

	records, replyKeys, replyIVs, err := tb.createAllHopRecords(req, hopTunnelIDs, peers)
	if err != nil {
		return nil, err
	}

	logBuildRequestComplete(req, hopTunnelIDs[0], len(records))

	gatewayTunnelID := hopTunnelIDs[0]

	return &TunnelBuildResult{
		TunnelID:         hopTunnelIDs[0],
		GatewayTunnelID:  gatewayTunnelID,
		EndpointTunnelID: endpointTunnelID,
		Hops:             peers,
		Records:          records,
		OurIdentity:      req.OurIdentity,
		ReplyKeys:        replyKeys,
		ReplyIVs:         replyIVs,
		UseShortBuild:    req.UseShortBuild,
		IsInbound:        req.IsInbound,
	}, nil
}

// BuildTunnel implements BuilderInterface by invoking CreateBuildRequest and
// converting the result to BuildTunnelResult. This enables TunnelBuilder to be
// used directly by Pool without requiring a wrapper or mock in production.
//
// Returns a BuildTunnelResult containing the tunnel ID and hashes of selected
// peers, or an error if tunnel building fails.
func (tb *TunnelBuilder) BuildTunnel(req BuildTunnelRequest) (*BuildTunnelResult, error) {
	log.WithFields(logger.Fields{
		"at":         "(TunnelBuilder) BuildTunnel",
		"phase":      "tunnel_build",
		"hop_count":  req.HopCount,
		"is_inbound": req.IsInbound,
	}).Debug("initiating tunnel build")

	buildResult, err := tb.CreateBuildRequest(req)
	if err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at":    "(TunnelBuilder) BuildTunnel",
			"phase": "tunnel_build",
		}).Error("tunnel build failed")
		return &BuildTunnelResult{
			TunnelID:   0,
			PeerHashes: nil,
		}, err
	}

	// Extract peer hashes from RouterInfo objects. The returned PeerHashes
	// slice must be 1:1 aligned with buildResult.Hops so that callers can
	// correlate failed hops with peers to exclude on retry. Failing the
	// whole build on a single missing hash is preferable to silently
	// shrinking the slice and re-selecting the same broken peer.
	peerHashes := make([]common.Hash, 0, len(buildResult.Hops))
	for i, hop := range buildResult.Hops {
		hash, hashErr := hop.IdentHash()
		if hashErr != nil {
			log.WithError(hashErr).WithFields(logger.Fields{
				"at":        "(TunnelBuilder) BuildTunnel",
				"phase":     "tunnel_build",
				"hop_index": i,
			}).Error("failed to get hop identity hash")
			return nil, oops.Errorf("hop %d ident hash: %w", i, hashErr)
		}
		peerHashes = append(peerHashes, hash)
	}

	log.WithFields(logger.Fields{
		"at":         "(TunnelBuilder) BuildTunnel",
		"phase":      "tunnel_build",
		"tunnel_id":  buildResult.TunnelID,
		"peer_count": len(peerHashes),
	}).Debug("tunnel build request created successfully")

	return &BuildTunnelResult{
		TunnelID:   buildResult.TunnelID,
		PeerHashes: peerHashes,
	}, nil
}

// validateHopCount validates that the hop count is within I2P spec limits.
// Outbound tunnels require 1-8 hops. Inbound tunnels accept 0-8 hops, where
// 0 means a zero-hop inbound tunnel with us serving as both gateway and
// endpoint (used in hidden mode and as a NAT-fallback reply path).
func (tb *TunnelBuilder) validateHopCount(hopCount int, isInbound bool) error {
	log.WithFields(logger.Fields{
		"at":         "validateHopCount",
		"hop_count":  hopCount,
		"is_inbound": isInbound,
	}).Debug("Validating hop count")

	minHops := minOutboundHops
	if isInbound {
		minHops = minInboundHops
	}
	if hopCount < minHops || hopCount > maxHops {
		log.WithFields(logger.Fields{
			"at":         "validateHopCount",
			"hop_count":  hopCount,
			"is_inbound": isInbound,
			"min_hops":   minHops,
			"reason":     "hop count out of range",
		}).Error("Invalid hop count")
		return oops.Errorf("hop count must be between %d and 8, got %d", minHops, hopCount)
	}
	return nil
}

// createZeroHopInboundResult builds a TunnelBuildResult for a zero-hop inbound
// tunnel. The tunnel ID is freshly generated, but Hops, Records, ReplyKeys,
// and ReplyIVs are all empty: there is no remote hop to encrypt for and no
// build reply to wait for.
func (tb *TunnelBuilder) createZeroHopInboundResult(req BuildTunnelRequest) (*TunnelBuildResult, error) {
	tunnelID, err := generateTunnelID()
	if err != nil {
		return nil, oops.Errorf("failed to generate tunnel ID for zero-hop inbound: %w", err)
	}
	logTunnelIDGenerated(tunnelID)
	log.WithFields(logger.Fields{
		"at":        "(TunnelBuilder) createZeroHopInboundResult",
		"tunnel_id": tunnelID,
		"reason":    "zero-hop inbound tunnel built locally; no build message required",
	}).Debug("created zero-hop inbound tunnel")
	return &TunnelBuildResult{
		TunnelID:         tunnelID,
		GatewayTunnelID:  tunnelID,
		EndpointTunnelID: tunnelID,
		Hops:             nil,
		Records:          nil,
		ReplyKeys:        nil,
		ReplyIVs:         nil,
		UseShortBuild:    req.UseShortBuild,
		IsInbound:        true,
	}, nil
}

// selectTunnelPeers selects and validates peers for tunnel hops.
func (tb *TunnelBuilder) selectTunnelPeers(req BuildTunnelRequest) ([]router_info.RouterInfo, error) {
	log.WithFields(logger.Fields{
		"at":                          "(TunnelBuilder) selectTunnelPeers",
		"phase":                       "tunnel_build",
		"step":                        "peer_selection",
		"reason":                      "selecting routers for tunnel hops",
		"hop_count":                   req.HopCount,
		"exclude_count":               len(req.ExcludePeers),
		"require_direct_connectivity": req.RequireDirectConnectivity,
	}).Debug("selecting tunnel peers")

	selectPeers := tb.peerSelector.SelectPeers
	if selector, ok := tb.peerSelector.(ClientPeerSelector); ok && req.IsClientTunnel {
		selectPeers = selector.SelectClientPeers
	}
	peers, err := selectPeers(req.HopCount, req.ExcludePeers)
	if err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at":            "(TunnelBuilder) selectTunnelPeers",
			"phase":         "tunnel_build",
			"reason":        "peer selector returned error",
			"hop_count":     req.HopCount,
			"exclude_count": len(req.ExcludePeers),
		}).Error("peer selection failed")
		return nil, oops.Errorf("failed to select peers: %w", err)
	}

	if len(peers) < req.HopCount {
		log.WithFields(logger.Fields{
			"at":         "(TunnelBuilder) selectTunnelPeers",
			"phase":      "tunnel_build",
			"reason":     "insufficient peers returned by selector",
			"needed":     req.HopCount,
			"got":        len(peers),
			"shortfall":  req.HopCount - len(peers),
			"impact":     "tunnel build will fail",
			"suggestion": "ensure sufficient peers in netDb or complete bootstrap",
		}).Warn("not enough peers available for tunnel building")
		// Wrap with ErrInsufficientPeers so the pool can tell "the exclusion
		// set starved selection" (I2P-010: too many sibling hops excluded) from
		// a reachability/refusal failure, and relax the exclusion instead of
		// failing the build.
		return nil, oops.Wrapf(ErrInsufficientPeers, "insufficient peers: need %d, got %d", req.HopCount, len(peers))
	}

	log.WithFields(logger.Fields{
		"at":         "(TunnelBuilder) selectTunnelPeers",
		"phase":      "tunnel_build",
		"step":       "peer_selection",
		"reason":     "peer selection completed successfully",
		"peer_count": len(peers),
	}).Debug("successfully selected tunnel peers")
	return peers, nil
}

// generateHopTunnelIDs generates a unique tunnel ID for each hop in the tunnel.
// Per I2P spec, each hop must have its own receive tunnel ID so messages can
// be independently routed through the chain.
func generateHopTunnelIDs(hopCount int) ([]TunnelID, error) {
	ids := make([]TunnelID, hopCount)
	seen := make(map[TunnelID]bool, hopCount)
	for i := 0; i < hopCount; i++ {
		id, err := generateTunnelID()
		if err != nil {
			return nil, oops.Errorf("failed to generate tunnel ID for hop %d: %w", i, err)
		}
		// Ensure uniqueness across hops (collision is astronomically unlikely but we check anyway)
		for seen[id] {
			id, err = generateTunnelID()
			if err != nil {
				return nil, oops.Errorf("failed to regenerate tunnel ID for hop %d: %w", i, err)
			}
		}
		seen[id] = true
		ids[i] = id
	}
	return ids, nil
}

// createAllHopRecords creates build records for all hops in a tunnel.
// Each hop gets a unique tunnel ID. Returns the build records, reply keys,
// reply IVs, and the per-hop tunnel IDs.
func (tb *TunnelBuilder) createAllHopRecords(
	req BuildTunnelRequest,
	hopTunnelIDs []TunnelID,
	peers []router_info.RouterInfo,
) ([]BuildRequestRecord, []session_key.SessionKey, [][buildrecord.ReplyIVLen]byte, error) {
	records := make([]BuildRequestRecord, req.HopCount)
	replyKeys := make([]session_key.SessionKey, req.HopCount)
	replyIVs := make([][buildrecord.ReplyIVLen]byte, req.HopCount)

	for i := 0; i < req.HopCount; i++ {
		hopRecord, err := tb.generateHopRecord(i, req, hopTunnelIDs, peers)
		if err != nil {
			log.WithError(err).WithFields(logger.Fields{
				"at":        "(TunnelBuilder) createAllHopRecords",
				"phase":     "tunnel_build",
				"reason":    "hop record creation failed",
				"hop_index": i,
				"hop_count": req.HopCount,
			}).Error("failed to create hop record")
			return nil, nil, nil, oops.Errorf("failed to create record for hop %d: %w", i, err)
		}

		records[i] = hopRecord.record
		replyKeys[i] = hopRecord.replyKey
		replyIVs[i] = hopRecord.replyIV
	}

	return records, replyKeys, replyIVs, nil
}

// generatedHopRecord contains all generated artifacts for a single hop.
type generatedHopRecord struct {
	record   BuildRequestRecord
	replyKey session_key.SessionKey
	replyIV  [buildrecord.ReplyIVLen]byte
}

// determineHopPosition determines the position of a hop in the tunnel (gateway, endpoint, or participant).
func (tb *TunnelBuilder) determineHopPosition(hopIndex, hopCount int, isInbound bool) string {
	if hopIndex == 0 {
		if isInbound {
			return "endpoint"
		}
		return "gateway"
	}
	if hopIndex == hopCount-1 {
		if isInbound {
			return "gateway"
		}
		return "endpoint"
	}
	return "participant"
}

// logHopRecordCreation logs the successful creation of a hop record with detailed context.
func (tb *TunnelBuilder) logHopRecordCreation(hopIndex int, req BuildTunnelRequest, tunnelID TunnelID, peer router_info.RouterInfo) {
	position := tb.determineHopPosition(hopIndex, req.HopCount, req.IsInbound)
	routerHash, _ := peer.IdentHash()
	routerHashStr := fmt.Sprintf("%x", routerHash[:])

	log.WithFields(logger.Fields{
		"at":             "(TunnelBuilder) createAllHopRecords",
		"phase":          "tunnel_build",
		"step":           hopIndex + 1,
		"reason":         "hop record created successfully",
		"tunnel_id":      tunnelID,
		"hop_index":      hopIndex,
		"hop_position":   position,
		"router_hash":    fmt.Sprintf("%.12s...", routerHashStr),
		"is_inbound":     req.IsInbound,
		"keys_generated": true,
	}).Debug("created build record for tunnel hop")
}

// generateHopRecord creates and logs a build request record for a single tunnel hop.
//
// The record contains:
// - Tunnel IDs for routing (receive and next hop)
// - Router identity hashes (this hop and next hop)
// - Cryptographic keys for tunnel message encryption (layer key, IV key)
// - Reply encryption keys for build response
// - Timestamp and message ID
func (tb *TunnelBuilder) generateHopRecord(
	hopIndex int,
	req BuildTunnelRequest,
	hopTunnelIDs []TunnelID,
	peers []router_info.RouterInfo,
) (generatedHopRecord, error) {
	layerKey, ivKey, replyKey, replyIV, err := generateHopCryptoKeys()
	if err != nil {
		return generatedHopRecord{}, err
	}

	receiveTunnel, nextTunnel, ourIdent, nextIdent, err := tb.determineRoutingParams(
		hopIndex, req, hopTunnelIDs, peers,
	)
	if err != nil {
		return generatedHopRecord{}, oops.Errorf("failed to determine routing params: %w", err)
	}

	padding, err := generateRecordPadding()
	if err != nil {
		return generatedHopRecord{}, err
	}

	sendMessageID, err := generateMessageID()
	if err != nil {
		return generatedHopRecord{}, oops.Errorf("failed to generate message ID: %w", err)
	}

	flag := determineBuildRecordFlag(hopIndex, req.HopCount, req.IsInbound)
	record := assembleBuildRecord(
		receiveTunnel, nextTunnel, ourIdent, nextIdent,
		layerKey, ivKey, replyKey, replyIV, padding,
		sendMessageID, flag,
	)
	tb.logHopRecordCreation(hopIndex, req, hopTunnelIDs[hopIndex], peers[hopIndex])

	return generatedHopRecord{
		record:   record,
		replyKey: replyKey,
		replyIV:  replyIV,
	}, nil
}

// generateHopCryptoKeys generates all cryptographic keys needed for a tunnel hop.
func generateHopCryptoKeys() (layerKey, ivKey, replyKey session_key.SessionKey, replyIV [buildrecord.ReplyIVLen]byte, err error) {
	layerKey, err = generateSessionKey()
	if err != nil {
		err = oops.Errorf("failed to generate layer key: %w", err)
		return layerKey, ivKey, replyKey, replyIV, err
	}

	ivKey, err = generateSessionKey()
	if err != nil {
		err = oops.Errorf("failed to generate IV key: %w", err)
		return layerKey, ivKey, replyKey, replyIV, err
	}

	replyKey, err = generateSessionKey()
	if err != nil {
		err = oops.Errorf("failed to generate reply key: %w", err)
		return layerKey, ivKey, replyKey, replyIV, err
	}

	if _, err = rand.Read(replyIV[:]); err != nil {
		err = oops.Errorf("failed to generate reply IV: %w", err)
		return layerKey, ivKey, replyKey, replyIV, err
	}

	return layerKey, ivKey, replyKey, replyIV, err
}

// generateRecordPadding generates random padding for a build request record.
func generateRecordPadding() ([buildrecord.LegacyPaddingLen]byte, error) {
	var padding [buildrecord.LegacyPaddingLen]byte
	if _, err := rand.Read(padding[:]); err != nil {
		return [buildrecord.LegacyPaddingLen]byte{}, oops.Errorf("failed to generate padding: %w", err)
	}
	return padding, nil
}

// Build record flag bits per I2P spec §tunnel-creation:
// Bit 7 (0x80): IBGW — if set, allow messages from anyone (inbound gateway)
// Bit 6 (0x40): OBEP — if set, allow messages to anyone (outbound endpoint)
const (
	// FlagIBGW marks a hop as an Inbound Gateway, allowing messages from
	// anyone to enter the tunnel at this hop.
	// See [I2P Spec: Tunnel Creation ECIES](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/tunnel-creation-ecies.rst) for the flag bits.
	// Defined in lib/tunnel/buildrecord so the record serializer and the
	// builder agree on one value.
	FlagIBGW = buildrecord.FlagIBGW
	// FlagOBEP marks a hop as an Outbound Endpoint, allowing messages to
	// leave the tunnel to anyone at this hop.
	// See [I2P Spec: Tunnel Creation ECIES](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/tunnel-creation-ecies.rst) for the flag bits.
	FlagOBEP = buildrecord.FlagOBEP
)

// determineBuildRecordFlag sets the IBGW/OBEP flag bits based on hop position.
// Per I2P spec §tunnel-creation (Request Record Specification):
// - Bit 7: if set, allow messages from anyone [IBGW]
// - Bit 6: if set, allow messages to anyone [OBEP]
func determineBuildRecordFlag(hopIndex, hopCount int, isInbound bool) int {
	isFirst := hopIndex == 0
	isLast := hopIndex == hopCount-1

	if isInbound {
		// Inbound tunnel: first hop is the gateway (receives from network),
		// last hop delivers to us
		if isFirst {
			return FlagIBGW
		}
	} else {
		// Outbound tunnel: last hop is the endpoint (sends to network)
		if isLast {
			return FlagOBEP
		}
	}
	return 0 // Participant: no special flags
}

// assembleBuildRecord creates a BuildRequestRecord from its components.
func assembleBuildRecord(
	receiveTunnel, nextTunnel TunnelID,
	ourIdent, nextIdent common.Hash,
	layerKey, ivKey, replyKey session_key.SessionKey,
	replyIV [16]byte,
	padding [29]byte,
	sendMessageID int,
	flag int,
) BuildRequestRecord {
	return BuildRequestRecord{
		ReceiveTunnel: receiveTunnel,
		OurIdent:      ourIdent,
		NextTunnel:    nextTunnel,
		NextIdent:     nextIdent,
		LayerKey:      layerKey,
		IVKey:         ivKey,
		ReplyKey:      replyKey,
		ReplyIV:       replyIV,
		Flag:          flag,
		RequestTime:   time.Now(),
		SendMessageID: sendMessageID,
		Padding:       padding,
	}
}

// determineRoutingParams calculates the tunnel routing parameters for a specific hop.
//
// For outbound tunnels:
// - First hop (gateway): receives from us (0), sends to next hop
// - Middle hops: receive from previous, send to next
// - Last hop (endpoint): receives from previous, sends to destination (0)
//
// For inbound tunnels:
// - First hop (gateway): receives from sender, sends to next hop
// - Middle hops: receive from previous, send to next
// - Last hop (endpoint): receives from previous, sends to us (specified tunnel ID)
func (tb *TunnelBuilder) determineRoutingParams(
	hopIndex int,
	req BuildTunnelRequest,
	hopTunnelIDs []TunnelID,
	peers []router_info.RouterInfo,
) (receiveTunnel, nextTunnel TunnelID, ourIdent, nextIdent common.Hash, err error) {
	ourIdent, err = peers[hopIndex].IdentHash()
	if err != nil {
		return 0, 0, common.Hash{}, common.Hash{}, oops.Errorf("failed to get hop %d identity: %w", hopIndex, err)
	}

	if req.IsInbound {
		receiveTunnel, nextTunnel, nextIdent, err = tb.determineInboundRouting(hopIndex, req, hopTunnelIDs, peers)
		if err != nil {
			return 0, 0, common.Hash{}, common.Hash{}, err
		}
	} else {
		receiveTunnel, nextTunnel, nextIdent, err = tb.determineOutboundRouting(hopIndex, req, hopTunnelIDs, peers)
		if err != nil {
			return 0, 0, common.Hash{}, common.Hash{}, err
		}
	}

	return receiveTunnel, nextTunnel, ourIdent, nextIdent, err
}

func (tb *TunnelBuilder) determineInboundRouting(
	hopIndex int,
	req BuildTunnelRequest,
	hopTunnelIDs []TunnelID,
	peers []router_info.RouterInfo,
) (receiveTunnel, nextTunnel TunnelID, nextIdent common.Hash, err error) {
	isLastHop := hopIndex == len(peers)-1

	// Inbound tunnel: messages flow from network toward us
	// Each hop has its own unique receive tunnel ID from hopTunnelIDs
	receiveTunnel = hopTunnelIDs[hopIndex]

	if isLastHop {
		// Endpoint (last hop) sends to our specified tunnel
		nextTunnel = req.ReplyTunnelID
		nextIdent = req.ReplyGateway
	} else {
		// Gateway/middle sends to next hop using that hop's receive tunnel ID
		nextTunnel = hopTunnelIDs[hopIndex+1]
		nextIdent, err = peers[hopIndex+1].IdentHash()
		if err != nil {
			return 0, 0, common.Hash{}, oops.Errorf("failed to get next hop identity at index %d: %w", hopIndex+1, err)
		}
	}

	return receiveTunnel, nextTunnel, nextIdent, err
}

func (tb *TunnelBuilder) determineOutboundRouting(
	hopIndex int,
	req BuildTunnelRequest,
	hopTunnelIDs []TunnelID,
	peers []router_info.RouterInfo,
) (receiveTunnel, nextTunnel TunnelID, nextIdent common.Hash, err error) {
	isLastHop := hopIndex == len(peers)-1

	// Outbound tunnel: messages flow from us toward network
	// Each hop has its own unique receive tunnel ID from hopTunnelIDs
	receiveTunnel = hopTunnelIDs[hopIndex]

	if isLastHop {
		// The OBEP wraps the build reply in a TunnelGateway addressed to
		// req.ReplyTunnelID at req.ReplyGateway (our inbound tunnel gateway).
		// A non-zero ReplyTunnelID is required so i2pd knows which inbound
		// tunnel to deliver the reply to.
		nextTunnel = req.ReplyTunnelID
		nextIdent = req.ReplyGateway
	} else {
		// Gateway/middle sends to next hop using that hop's receive tunnel ID
		nextTunnel = hopTunnelIDs[hopIndex+1]
		nextIdent, err = peers[hopIndex+1].IdentHash()
		if err != nil {
			return 0, 0, common.Hash{}, oops.Errorf("failed to get next hop identity at index %d: %w", hopIndex+1, err)
		}
	}

	return receiveTunnel, nextTunnel, nextIdent, err
}

// generateTunnelID creates a cryptographically random tunnel ID.
// Tunnel IDs are 32-bit unsigned integers used to route messages through tunnels.
// Zero is not a valid tunnel ID, so we retry up to a bounded number of times.
func generateTunnelID() (TunnelID, error) {
	const maxAttempts = 8
	for i := 0; i < maxAttempts; i++ {
		var buf [TunnelIDSize]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return 0, oops.Errorf("failed to read random data: %w", err)
		}

		id := TunnelID(uint32(buf[0])<<24 | uint32(buf[1])<<16 | uint32(buf[2])<<8 | uint32(buf[3]))
		if id != 0 {
			return id, nil
		}
	}
	return 0, oops.Errorf("failed to generate non-zero tunnel ID after %d attempts", maxAttempts)
}

// generateSessionKey creates a cryptographically random 32-byte session key.
// Session keys are used for AES-256 encryption in tunnel messages.
func generateSessionKey() (session_key.SessionKey, error) {
	var key session_key.SessionKey
	if _, err := rand.Read(key[:]); err != nil {
		return session_key.SessionKey{}, oops.Errorf("failed to read random data: %w", err)
	}
	return key, nil
}

// generateMessageID creates a random message ID for tracking build requests.
// The result is masked to 31 bits to ensure a positive value on all platforms,
// including 32-bit systems where int is 32 bits.
// Returns an error if the system's secure random number generator fails.
func generateMessageID() (int, error) {
	var buf [TunnelIDSize]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, oops.Errorf("tunnel: crypto/rand failed: %w", err)
	}
	// Mask to 31 bits to guarantee positive int on 32-bit platforms.
	return int((uint32(buf[0])<<24 | uint32(buf[1])<<16 | uint32(buf[2])<<8 | uint32(buf[3])) & 0x7FFFFFFF), nil
}
