package naming

import (
	"bufio"
	"crypto/sha256"
	"embed"
	"encoding/base32"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	i2pbase32 "github.com/go-i2p/common/base32"
	"github.com/go-i2p/common/base64"
	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/lease_set"
	"github.com/go-i2p/go-i2p/lib/util/logutil"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// LeaseSetLookup is the interface required to look up LeaseSets in the NetDB.
// This is used to resolve .b32.i2p addresses to full destinations.
type LeaseSetLookup interface {
	// GetLeaseSet returns a channel that yields the LeaseSet for the given hash,
	// or a closed channel if not found.
	GetLeaseSet(hash common.Hash) chan lease_set.LeaseSet
}

//go:embed hosts.txt
var defaultHostsFS embed.FS

// leaseSetLookupTimeout is the maximum time to wait for a NetDB LeaseSet lookup.
// This prevents goroutine leaks if the NetDB lookup channel never returns.
const leaseSetLookupTimeout = 10 * time.Second

// HostsTxtResolver resolves .i2p hostnames using an in-memory map
// loaded from a hosts.txt file. The default embedded hosts.txt is
// from the Java I2P router distribution.
//
// For .b32.i2p addresses, if a NetDB is configured, the resolver will
// look up the destination in the NetDB and return the full destination bytes.
type HostsTxtResolver struct {
	mu    sync.RWMutex
	hosts map[string][]byte // hostname -> decoded destination bytes
	netdb LeaseSetLookup    // optional: for resolving .b32.i2p addresses
}

// NewHostsTxtResolver creates a resolver preloaded with the embedded
// default hosts.txt from the Java I2P router.
func NewHostsTxtResolver() (*HostsTxtResolver, error) {
	data, err := defaultHostsFS.ReadFile("hosts.txt")
	if err != nil {
		return nil, oops.Wrapf(err, "failed to read embedded hosts.txt")
	}
	return newResolverFromData(data)
}

// newResolverFromData parses hosts.txt content and builds a resolver.
func newResolverFromData(data []byte) (*HostsTxtResolver, error) {
	r := &HostsTxtResolver{
		hosts: make(map[string][]byte),
	}

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hostname, destBytes, err := parseHostsLine(line)
		if err != nil {
			log.WithFields(logger.Fields{
				"at":    "naming.newResolverFromData",
				"line":  line[:min(len(line), maxLoggedHostsLineLength)],
				"error": err.Error(),
			}).Warn("skipping_invalid_hosts_line")
			continue
		}
		r.hosts[hostname] = destBytes
	}

	if err := scanner.Err(); err != nil {
		return nil, oops.Wrapf(err, "failed to scan hosts.txt")
	}

	log.WithFields(logger.Fields{
		"at":    "naming.NewHostsTxtResolver",
		"count": len(r.hosts),
	}).Info("hosts_txt_resolver_initialized")

	return r, nil
}

// parseHostsLine parses a single "hostname=base64destination" line.
func parseHostsLine(line string) (string, []byte, error) {
	idx := strings.IndexByte(line, '=')
	if idx < 1 {
		return "", nil, oops.Errorf("missing '=' separator")
	}

	hostname := strings.TrimSpace(line[:idx])
	// Address book servers add properties after the destination: name=dest#!key=value
	b64dest, _, _ := strings.Cut(line[idx+1:], "#!")
	b64dest = strings.TrimSpace(b64dest)

	if hostname == "" {
		return "", nil, oops.Errorf("empty hostname")
	}
	if b64dest == "" {
		return "", nil, oops.Errorf("empty destination for %s", hostname)
	}

	destBytes, err := base64.I2PEncoding.DecodeString(b64dest)
	if err != nil {
		return "", nil, oops.Wrapf(err, "invalid base64 destination for %s", hostname)
	}

	return hostname, destBytes, nil
}

// ResolveHostname resolves an I2P hostname to its raw Destination bytes.
// Returns the destination bytes and nil on success, or nil and an error
// if the hostname is not found.
//
// A .b32.i2p address is dispatched to Resolve rather than looked up in the
// hosts.txt map. It can never be a hosts.txt entry -- a b32 address is derived
// from a destination hash, not registered -- so a map-only lookup answered
// every b32 query with "hostname not found" in microseconds and never consulted
// the NetDB, even when a NetDB was configured. That is the
// "NAMING LOOKUP returns KEY_NOT_FOUND in 0.0s with no netDb lookup attempted"
// behaviour reported alongside issue #55.
//
// The dispatch happens before the read lock is taken: Resolve -> resolveB32
// acquires r.mu itself, and re-acquiring a read lock while holding it can
// deadlock against a writer that queues in between.
func (r *HostsTxtResolver) ResolveHostname(hostname string) ([]byte, error) {
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(hostname)), B32Suffix) {
		// An encrypted (b33) address carries a public key, not a destination
		// hash, and is stored under the blinded DHT key rather than under a
		// destination hash. The hash-keyed NetDB path cannot resolve it, and the
		// public key is not a Destination, so it cannot be returned as one.
		if i2pbase32.IsExtendedAddress(hostname) {
			return nil, oops.Errorf("encrypted b32 (b33) address %s cannot be resolved to a destination by hash lookup", hostname)
		}

		dest, isHash, err := r.Resolve(hostname)
		if err != nil {
			return nil, err
		}
		if isHash {
			// No NetDB is configured, so Resolve returned the 32-byte
			// destination hash rather than a Destination. Reporting it as a
			// resolved destination would hand the caller a truncated record it
			// cannot parse; an error keeps the reply an honest not-found.
			return nil, oops.Errorf("b32 address %s requires a configured NetDB to resolve", hostname)
		}
		return dest, nil
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	dest, ok := r.hosts[hostname]
	if !ok {
		return nil, oops.Errorf("hostname not found: %s", hostname)
	}

	// Return a copy to prevent callers from mutating the internal map
	result := make([]byte, len(dest))
	copy(result, dest)
	return result, nil
}

// Size returns the number of hostnames loaded in the resolver.
func (r *HostsTxtResolver) Size() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.hosts)
}

// HasNetDB reports whether a NetDB is wired for .b32.i2p lookups.
//
// SetNetDB is nil-tolerant, so a missing wiring step degrades silently: b32
// lookups fall back to returning a bare hash and every NAMING LOOKUP answers
// KEY_NOT_FOUND without attempting a netDb lookup. This accessor lets startup
// and tests assert the wiring rather than rely on inspection.
func (r *HostsTxtResolver) HasNetDB() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.netdb != nil
}

// SetNetDB configures the resolver to use the provided NetDB for .b32.i2p lookups.
// When a NetDB is set, Resolve() will perform LeaseSet lookups for b32 addresses
// to return the full destination bytes instead of just the hash.
func (r *HostsTxtResolver) SetNetDB(netdb LeaseSetLookup) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.netdb = netdb
}

// AddHostsFile loads additional hostname entries from a file on disk.
// This can be called after initialization to add address book subscriptions
// or user-maintained hosts files. Entries from the file override any existing
// entries with the same hostname.
func (r *HostsTxtResolver) AddHostsFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return oops.Wrapf(err, "failed to read hosts file %s", path)
	}

	return r.addHostsData(data, path)
}

// addHostsData parses hosts.txt content and adds entries to the resolver.
func (r *HostsTxtResolver) addHostsData(data []byte, source string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	added := 0
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hostname, destBytes, err := parseHostsLine(line)
		if err != nil {
			log.WithFields(logger.Fields{
				"at":     "naming.addHostsData",
				"source": source,
				"line":   line[:min(len(line), maxLoggedHostsLineLength)],
				"error":  err.Error(),
			}).Warn("skipping_invalid_hosts_line")
			continue
		}
		r.hosts[hostname] = destBytes
		added++
	}

	if err := scanner.Err(); err != nil {
		return oops.Wrapf(err, "failed to scan hosts data from %s", source)
	}

	log.WithFields(logger.Fields{
		"at":     "naming.AddHostsFile",
		"source": source,
		"added":  added,
		"total":  len(r.hosts),
	}).Info("hosts_file_loaded")

	return nil
}

// LoadAddressBooksFromDir loads all hosts.txt files from a directory.
// Files are loaded in alphabetical order, with later files overriding
// earlier entries for the same hostname.
func (r *HostsTxtResolver) LoadAddressBooksFromDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			log.WithFields(logger.Fields{
				"at":  "naming.LoadAddressBooksFromDir",
				"dir": dir,
			}).Debug("address_book_directory_not_found")
			return nil // Not an error if directory doesn't exist
		}
		return oops.Wrapf(err, "failed to read address book directory %s", dir)
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".txt") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if err := r.AddHostsFile(path); err != nil {
			log.WithFields(logger.Fields{
				"at":    "naming.LoadAddressBooksFromDir",
				"path":  path,
				"error": err.Error(),
			}).Warn("failed_to_load_address_book_file")
			// Continue loading other files
		}
	}

	return nil
}

// b32Encoding is the base32 encoding used for .b32.i2p addresses.
// I2P uses lowercase base32 without padding.
var b32Encoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// ResolveB32Address is a package-level convenience function to decode a .b32.i2p address.
// It returns the 32-byte hash, not the full destination.
// For full destination resolution with NetDB lookup, use HostsTxtResolver.Resolve().
func ResolveB32Address(address string) ([]byte, error) {
	return decodeB32Address(address)
}

// DestinationToB32 is a package-level convenience function to convert destination bytes
// to a .b32.i2p address string.
func DestinationToB32(destBytes []byte) string {
	hash := sha256.Sum256(destBytes)
	return b32Encoding.EncodeToString(hash[:]) + B32Suffix
}

// DecodeB33Address decodes an encrypted (b33) .b32.i2p address into its
// structured form: the destination's public key, the public-key and
// blinded-key signature types, and the flag bits (secret-required and
// per-client-auth).
//
// This implements the I2P spec "Encrypted B32 Addresses" (b33). The CRC-32
// checksum and reserved flag bits are validated. Standard (non-encrypted)
// 52-character B32 addresses are not b33 addresses and will return an error.
func DecodeB33Address(address string) (*i2pbase32.ExtendedAddress, error) {
	ext, err := i2pbase32.DecodeExtendedAddress(address)
	if err != nil {
		return nil, oops.Wrapf(err, "invalid encrypted b32 (b33) address")
	}
	return ext, nil
}

// decodeB32Address decodes a .b32.i2p address to its raw payload bytes.
// For standard (non-encrypted) B32 addresses this is the 32-byte SHA-256
// hash of the destination. For encrypted (b33) addresses this is the
// destination's public key.
func decodeB32Address(address string) ([]byte, error) {
	// Encrypted (b33) addresses are longer than standard B32 addresses and
	// carry a public key rather than a hash. Delegate to the common b33
	// implementation, which validates the CRC-32 checksum and flag bits.
	if i2pbase32.IsExtendedAddress(address) {
		ext, err := i2pbase32.DecodeExtendedAddress(address)
		if err != nil {
			return nil, oops.Wrapf(err, "invalid encrypted b32 (b33) address")
		}
		return ext.PublicKey, nil
	}

	// Strip .b32.i2p suffix if present
	address = strings.ToLower(address)
	address = strings.TrimSuffix(address, B32Suffix)

	// B32 addresses are 52 characters (256 bits in base32)
	if len(address) != B32AddressLength {
		return nil, oops.Errorf("invalid b32 address length: %d (expected %d)", len(address), B32AddressLength)
	}

	hashBytes, err := b32Encoding.DecodeString(address)
	if err != nil {
		return nil, oops.Wrapf(err, "invalid b32 encoding")
	}

	if len(hashBytes) != B32HashSize {
		return nil, oops.Errorf("decoded b32 hash is %d bytes (expected %d)", len(hashBytes), B32HashSize)
	}

	return hashBytes, nil
}

// ResolveB32Address resolves a .b32.i2p address to its raw hash bytes.
// The input can be either just the 52-character hash or the full address
// including the ".b32.i2p" suffix.
//
// Note: B32 addresses are a hash of the destination, so this function returns
// the hash bytes (32 bytes), not the full destination. To resolve to a full
// destination, use the Resolve method with a NetDB configured.
func (r *HostsTxtResolver) ResolveB32Address(address string) ([]byte, error) {
	return decodeB32Address(address)
}

// DestinationToB32 converts a raw Destination to its .b32.i2p address.
// The destination bytes are SHA-256 hashed and base32-encoded.
func (r *HostsTxtResolver) DestinationToB32(destBytes []byte) string {
	return DestinationToB32(destBytes)
}

// Resolve resolves an I2P address (either a hostname or .b32.i2p address).
// For regular hostnames, returns the full Destination bytes.
// For .b32.i2p addresses:
//   - If a NetDB is configured, performs a LeaseSet lookup and returns the full destination.
//   - If no NetDB is configured, returns the 32-byte hash with isHash=true.
func (r *HostsTxtResolver) Resolve(address string) ([]byte, bool, error) {
	address = strings.ToLower(strings.TrimSpace(address))

	// Handle .b32.i2p addresses
	if strings.HasSuffix(address, B32Suffix) {
		return r.resolveB32(address)
	}

	// Handle regular .i2p hostnames
	dest, err := r.ResolveHostname(address)
	if err != nil {
		return nil, false, err
	}
	return dest, false, nil
}

// resolveB32 handles resolution of .b32.i2p addresses.
func (r *HostsTxtResolver) resolveB32(address string) ([]byte, bool, error) {
	// Encrypted (b33) addresses carry a public key rather than a hash. The
	// spec requires clients to cache the public-key-to-destination mapping,
	// so we return the decoded public key and indicate that a lookup is
	// needed (isHash=true). The hash-based NetDB LeaseSet lookup does not
	// apply to b33 addresses.
	if i2pbase32.IsExtendedAddress(address) {
		ext, err := i2pbase32.DecodeExtendedAddress(address)
		if err != nil {
			return nil, false, oops.Wrapf(err, "invalid encrypted b32 (b33) address")
		}
		return ext.PublicKey, true, nil
	}

	hashBytes, err := r.ResolveB32Address(address)
	if err != nil {
		return nil, false, err
	}

	// If we have a NetDB, perform the LeaseSet lookup
	r.mu.RLock()
	netdb := r.netdb
	r.mu.RUnlock()

	if netdb == nil {
		// No NetDB configured - return hash and indicate lookup is needed
		return hashBytes, true, nil
	}

	dest, err := r.lookupDestinationFromNetDB(hashBytes, netdb)
	if err != nil {
		return nil, false, err
	}
	return dest, false, nil // Full destination resolved
}

// lookupDestinationFromNetDB performs a LeaseSet lookup and extracts the destination.
func (r *HostsTxtResolver) lookupDestinationFromNetDB(hashBytes []byte, netdb LeaseSetLookup) ([]byte, error) {
	var hash common.Hash
	copy(hash[:], hashBytes)

	lsChan := netdb.GetLeaseSet(hash)
	if lsChan == nil {
		return nil, oops.Errorf("b32 address %x not found in NetDB", hashBytes[:8])
	}

	// Use select with timeout to prevent goroutine leak if lookup never returns
	var ls lease_set.LeaseSet
	var ok bool
	select {
	case ls, ok = <-lsChan:
		if !ok {
			return nil, oops.Errorf("b32 address %x not found in NetDB", hashBytes[:8])
		}
	case <-time.After(leaseSetLookupTimeout):
		return nil, oops.Errorf("b32 address %x lookup timeout after %v", hashBytes[:8], leaseSetLookupTimeout)
	}

	// Extract the destination from the LeaseSet
	dest := ls.Destination()
	if !dest.IsValid() {
		return nil, oops.Errorf("LeaseSet for %x has invalid destination", hashBytes[:8])
	}

	destBytes, err := dest.Bytes()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to serialize destination for %x", hashBytes[:8])
	}

	log.WithFields(logger.Fields{
		"at":   "naming.lookupDestinationFromNetDB",
		"hash": logutil.BytePrefix(hashBytes),
	}).Debug("resolved b32 address from NetDB")

	return destBytes, nil
}
