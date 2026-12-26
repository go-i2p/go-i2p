package ntcp2

import (
	"net"
	"strings"

	"github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_address"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/transport"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/go-noise/ntcp2"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// NTCP2DialCandidate pairs a dialable network address with the exact
// RouterAddress entry that produced it. Outbound dialers must use this binding
// so the handshake static key/IV are selected from the same address record.
type NTCP2DialCandidate struct {
	Addr          net.Addr
	RouterAddress *router_address.RouterAddress
}

// Redirect to shared transport.ProbeIPv6.
// probeIPv6 wraps the shared transport.ProbeIPv6 for backward compatibility within ntcp2 package.
func probeIPv6() bool {
	return transport.ProbeIPv6()
}

// ExtractNTCP2Addr extracts the NTCP2 network address from a RouterInfo structure.
// It validates NTCP2 support and returns a properly wrapped NTCP2 address with router hash metadata.
func ExtractNTCP2Addr(routerInfo router_info.RouterInfo) (net.Addr, error) {
	candidates, err := ExtractNTCP2DialCandidates(routerInfo)
	if err != nil {
		return nil, err
	}
	return candidates[0], nil
}

// ExtractNTCP2DialCandidates extracts all valid dialable NTCP2 addresses from RouterInfo.
// Candidates are returned in preferred order: IPv4 first, then IPv6.
func ExtractNTCP2DialCandidates(routerInfo router_info.RouterInfo) ([]net.Addr, error) {
	detailedCandidates, err := ExtractNTCP2DialCandidatesWithMetadata(routerInfo)
	if err != nil {
		return nil, err
	}

	candidates := make([]net.Addr, 0, len(detailedCandidates))
	for _, candidate := range detailedCandidates {
		candidates = append(candidates, candidate.Addr)
	}

	return candidates, nil
}

// ExtractNTCP2DialCandidatesWithMetadata extracts all valid dialable NTCP2
// addresses from RouterInfo and preserves the source RouterAddress for each
// candidate.
func ExtractNTCP2DialCandidatesWithMetadata(routerInfo router_info.RouterInfo) ([]NTCP2DialCandidate, error) {
	routerHashBytes, err := getRouterHashBytes(routerInfo)
	if err != nil {
		return nil, err
	}

	if err := validateNTCP2Support(&routerInfo, routerHashBytes); err != nil {
		return nil, err
	}

	addresses := routerInfo.RouterAddresses()
	logAddressSearch(routerHashBytes, len(addresses))

	var ipv4Candidates []NTCP2DialCandidate
	var ipv6Candidates []NTCP2DialCandidate
	seen := make(map[string]struct{})

	for i, addr := range addresses {
		logAddressCheck(i, addr)

		// Consider "NTCP2" addresses and "NTCP" addresses carrying full
		// valid NTCP2 options (ntcp2.rst:1864-1867; see isNTCP2DialAddress).
		if !isNTCP2DialAddress(addr) {
			continue
		}

		candidate, err := processNTCP2Address(addr, routerInfo)
		if err != nil {
			logAddressProcessingFailure(i, err)
			continue
		}

		key := candidate.String()
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}

		dialCandidate := NTCP2DialCandidate{
			Addr:          candidate,
			RouterAddress: addr,
		}

		if isIPv4Candidate(candidate) {
			ipv4Candidates = append(ipv4Candidates, dialCandidate)
		} else {
			ipv6Candidates = append(ipv6Candidates, dialCandidate)
		}
	}

	candidates := append(ipv4Candidates, ipv6Candidates...)
	if len(candidates) == 0 {
		logNoValidAddressFound(routerHashBytes, len(addresses))
		return nil, ErrInvalidRouterInfo
	}

	log.WithFields(map[string]interface{}{
		"router_hash":     logutil.BytePrefix(routerHashBytes),
		"candidate_count": len(candidates),
		"ipv4_candidates": len(ipv4Candidates),
		"ipv6_candidates": len(ipv6Candidates),
	}).Debug("Successfully extracted NTCP2 dial candidates")

	return candidates, nil
}

func isIPv4Candidate(addr net.Addr) bool {
	switch a := addr.(type) {
	case *ntcp2.Addr:
		if tcpAddr, ok := a.UnderlyingAddr().(*net.TCPAddr); ok {
			return tcpAddr.IP != nil && tcpAddr.IP.To4() != nil
		}
	case *net.TCPAddr:
		return a.IP != nil && a.IP.To4() != nil
	}
	return false
}

// getRouterHashBytes retrieves and returns the router hash bytes from RouterInfo.
func getRouterHashBytes(routerInfo router_info.RouterInfo) ([]byte, error) {
	routerHash, err := routerInfo.IdentHash()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to get router hash")
	}
	hashBytes := routerHash.Bytes()
	return hashBytes[:], nil
}

// validateNTCP2Support checks if the RouterInfo supports NTCP2 transport.
func validateNTCP2Support(routerInfo *router_info.RouterInfo, hashBytes []byte) error {
	log.WithField("router_hash", logutil.BytePrefix(hashBytes)).Debug("Extracting NTCP2 address from RouterInfo")

	if !SupportsNTCP2(routerInfo) {
		log.WithField("router_hash", logutil.BytePrefix(hashBytes)).Warn("RouterInfo does not support NTCP2")
		return ErrNTCP2NotSupported
	}
	return nil
}

// logAddressSearch logs the start of NTCP2 address search.
func logAddressSearch(hashBytes []byte, addressCount int) {
	log.WithFields(map[string]interface{}{
		"router_hash":   logutil.BytePrefix(hashBytes),
		"address_count": addressCount,
	}).Debug("Searching for valid NTCP2 address")
}

// logAddressCheck logs the transport style of the address being checked.
func logAddressCheck(index int, addr *router_address.RouterAddress) {
	style := addr.TransportStyle()
	styleStr, _ := style.Data()
	log.WithFields(map[string]interface{}{
		"index":           index,
		"transport_style": styleStr,
	}).Debug("Checking router address")
}

// logAddressProcessingFailure logs when an NTCP2 address processing fails.
func logAddressProcessingFailure(index int, err error) {
	log.WithFields(map[string]interface{}{
		"index": index,
	}).WithError(err).Debug("Failed to process NTCP2 address, trying next")
}

// logNoValidAddressFound logs diagnostic information when no valid NTCP2 addresses are found.
func logNoValidAddressFound(hashBytes []byte, addressCount int) {
	log.WithFields(map[string]interface{}{
		"at":              "findValidNTCP2Address",
		"phase":           "address_extraction",
		"operation":       "find_valid_address",
		"router_hash":     logutil.BytePrefix(hashBytes),
		"addresses_total": addressCount,
		"addresses_tried": addressCount,
	}).Debug("No valid NTCP2 address found in RouterInfo after checking all addresses")
}

// processNTCP2Address resolves TCP address and wraps it with router hash.
// Returns an error for IPv6 addresses when the local host has no IPv6
// connectivity, causing callers to skip to the next address.
func processNTCP2Address(addr *router_address.RouterAddress, routerInfo router_info.RouterInfo) (net.Addr, error) {
	log.WithFields(logger.Fields{"at": "processNTCP2Address"}).Debug("Found NTCP2 transport address, resolving TCP address")
	tcpAddr, err := resolveTCPAddress(addr)
	if err != nil {
		// Enhanced logging for TCP resolution failures - links to host extraction Issue #1
		hashVal, _ := routerInfo.IdentHash()
		hashBytes := hashVal.Bytes()
		log.WithFields(map[string]interface{}{
			"at":            "processNTCP2Address",
			"phase":         "address_resolution",
			"operation":     "resolve_tcp",
			"error":         err.Error(),
			"router_hash":   logutil.HashPrefixPlain(hashBytes),
			"address_count": len(routerInfo.RouterAddresses()),
		}).Debug("Failed to resolve TCP address from NTCP2 router address")
		return nil, oops.Wrapf(err, "failed to resolve TCP address")
	}

	// Skip IPv6 peer addresses when the local host has no IPv6 connectivity.
	if concrete, ok := tcpAddr.(*net.TCPAddr); ok {
		if concrete.IP.To4() == nil && !probeIPv6() {
			log.WithFields(map[string]interface{}{
				"at":      "processNTCP2Address",
				"address": tcpAddr.String(),
			}).Debug("Skipping IPv6 NTCP2 address: no local IPv6 connectivity")
			return nil, oops.Errorf("skip IPv6 address %s: no local IPv6 connectivity", tcpAddr)
		}
	}

	hashVal, err := routerInfo.IdentHash()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to get router hash for wrapping")
	}

	return WrapNTCP2Addr(tcpAddr, hashVal)
}

// isNTCP2Transport checks if a router address uses the NTCP2 transport style.
func isNTCP2Transport(addr *router_address.RouterAddress) bool {
	style := addr.TransportStyle()
	str, err := style.Data()
	if err != nil {
		return false
	}
	// Check case-insensitively - some implementations use "NTCP2", others "ntcp2"
	return strings.EqualFold(str, "ntcp2")
}

// resolveTCPAddress extracts host and port from a router address and resolves them to a TCP address.
// It returns an error if host or port extraction fails, or if TCP address resolution fails.
func resolveTCPAddress(addr *router_address.RouterAddress) (net.Addr, error) {
	log.WithFields(logger.Fields{"at": "resolveTCPAddress"}).Debug("Getting host from RouterAddress")
	host, err := addr.Host()
	if err != nil {
		// Missing host key is normal for introducer-based addresses (NAT traversal).
		log.WithFields(logger.Fields{"at": "resolveTCPAddress"}).Debug("Cannot extract host from RouterAddress (introducer-only address)")
		return nil, oops.Wrapf(err, "failed to extract host (introducer-based address)")
	}

	port, err := addr.Port()
	if err != nil {
		// Port extraction failures are less common but still possible for malformed addresses
		// Downgrade to Warn since some legitimate scenarios may lack port (though rare)
		log.WithFields(map[string]interface{}{
			"at":        "resolveTCPAddress",
			"phase":     "address_parsing",
			"operation": "extract_port",
			"error":     err.Error(),
			"host":      host.String(),
			"cost":      addr.Cost(),
		}).Warn("Failed to extract port from RouterAddress")
		return nil, oops.Wrapf(err, "failed to extract port")
	}

	hostPort := net.JoinHostPort(host.String(), port)
	tcpAddr, err := net.ResolveTCPAddr("tcp", hostPort)
	if err != nil {
		log.WithFields(map[string]interface{}{
			"host": host.String(),
			"port": port,
		}).WithError(err).Debug("Failed to resolve TCP address")
		return nil, oops.Wrapf(err, "failed to resolve TCP address %s", hostPort)
	}

	return tcpAddr, nil
}

// HasDirectConnectivity checks if a RouterAddress has direct NTCP2 connectivity.
// Returns true if the address has both host and port keys (directly dialable).
// Returns false if the address is introducer-only (requires NAT traversal).
func HasDirectConnectivity(addr *router_address.RouterAddress) bool {
	if addr == nil {
		return false
	}

	// Check transport style
	style := addr.TransportStyle()
	styleStr, err := style.Data()
	if err != nil || !strings.EqualFold(styleStr, "ntcp2") {
		return false
	}

	// Try to extract host (will fail for introducer-only addresses)
	host, err := addr.Host()
	if err != nil || host == nil {
		return false
	}

	// Try to extract port
	port, err := addr.Port()
	if err != nil || port == "" {
		return false
	}

	return true
}

// HasDialableNTCP2Address checks if a RouterInfo has at least one directly
// dialable NTCP2 address (i.e., an NTCP2 address with both host and port).
// Introducer-only addresses are not dialable and will return false.
func HasDialableNTCP2Address(routerInfo *router_info.RouterInfo) bool {
	if routerInfo == nil {
		return false
	}
	for _, addr := range routerInfo.RouterAddresses() {
		if HasDirectConnectivity(addr) {
			return true
		}
	}
	return false
}

// SupportsNTCP2 checks if RouterInfo has an NTCP2 transport address. It is the
// cheap compatibility check used by the transport's Compatible method before
// attempting a session. An "NTCP" address published with full valid NTCP2
// options (s=, i=, v=) also signals NTCP2 support per ntcp2.rst:1864-1867.
// See also [SupportsDirectNTCP2].
func SupportsNTCP2(routerInfo *router_info.RouterInfo) bool {
	if routerInfo == nil {
		log.WithFields(logger.Fields{"at": "SupportsNTCP2"}).Debug("RouterInfo is nil, NTCP2 not supported")
		return false
	}
	for _, addr := range routerInfo.RouterAddresses() {
		if isNTCP2DialAddress(addr) {
			log.WithFields(logger.Fields{"at": "SupportsNTCP2"}).Debug("RouterInfo supports NTCP2")
			return true
		}
	}
	log.WithFields(logger.Fields{"at": "SupportsNTCP2"}).Debug("RouterInfo does not support NTCP2")
	return false
}

// WrapNTCP2Addr converts a net.Addr to ntcp2.Addr. It wraps a plain TCP
// address in the go-noise NTCP2 address type, which carries the peer's router
// hash and role so the handshake can bind to the correct peer.
func WrapNTCP2Addr(addr net.Addr, routerHash data.Hash) (*ntcp2.Addr, error) {
	if ntcp2Addr, ok := addr.(*ntcp2.Addr); ok {
		return ntcp2Addr, nil
	}
	// Create new NTCP2Addr from TCP address
	return ntcp2.NewNTCP2Addr(addr, routerHash, "initiator")
}

// SupportsDirectNTCP2 checks if a RouterInfo has at least one directly dialable NTCP2 address.
// Convenience function for peer selection; filters out introducer-only routers.
func SupportsDirectNTCP2(routerInfo *router_info.RouterInfo) bool {
	if routerInfo == nil {
		return false
	}

	for _, addr := range routerInfo.RouterAddresses() {
		if HasDirectConnectivity(addr) {
			return true
		}
	}

	return false
}
