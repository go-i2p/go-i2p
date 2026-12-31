package transport

import (
	"net"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"

	"github.com/go-i2p/go-i2p/lib/i2np"
)

// PeerConnNotifier receives transport-layer connection feedback so that
// higher-level routing components (e.g. PeerTracker) can update peer
// reputation without coupling the transport packages to netdb.
type PeerConnNotifier interface {
	// RecordTransportAttempt is called just before a dial attempt begins.
	RecordTransportAttempt(peerHash [32]byte, transportName string)
	// RecordTransportSuccess is called when a handshake completes successfully.
	// responseTimeMs is the round-trip to fully-established session in ms.
	RecordTransportSuccess(peerHash [32]byte, transportName string, responseTimeMs int64)
	// RecordTransportFailure is called when a dial or handshake fails.
	RecordTransportFailure(peerHash [32]byte, transportName, reason string)
	// RecordPermanentFailure is called when a peer is structurally unreachable
	// (e.g. IPv6-only peer with no local IPv6 connectivity, or a malformed
	// RouterInfo with no valid address).  It immediately advances the peer's
	// consecutive-failure counter to the staleness threshold so that
	// IsLikelyStale() returns true on the very next hop-selection pass,
	// preventing repeated wasted dial attempts.
	RecordPermanentFailureTransport(peerHash [32]byte, transportName, reason string)
}

// RouterInfoRefresher allows transport layers to request a stale RouterInfo
// be evicted from the local NetDB cache. Implementations should enforce a
// per-peer cooldown to prevent thundering-herd on popular peers.
type RouterInfoRefresher interface {
	// RequestRouterInfoRefresh marks a peer's RouterInfo as stale and removes
	// it from the in-memory cache. The implementation must honour a per-peer
	// cooldown (e.g. one eviction per 5 minutes).
	RequestRouterInfoRefresh(hash common.Hash)
}

// RouterInfoStorer persists a peer RouterInfo learned during an inbound
// NTCP2 handshake into the local network database. Implementations must
// be safe for concurrent use.
type RouterInfoStorer interface {
	// StoreRouterInfo inserts or replaces the RouterInfo record in the NetDB.
	StoreRouterInfo(ri router_info.RouterInfo)
}

// RouterInfoFlooder floods a RouterInfo received from a peer to this router's
// closest floodfill peers. NTCP2 and SSU2 RouterInfo blocks carry a flag bit
// meaning "flood request" (ntcp2.rst §"RouterInfo Block": bit 0 is "0 for local
// store, 1 for flood request"), and the spec requires a floodfill receiver to
// treat such a block as a DatabaseStore message with a nonzero reply token and
// flood it. Implemented by netdb.FloodfillServer.FloodDatabaseStore.
// Implementations must be safe for concurrent use.
type RouterInfoFlooder interface {
	// FloodDatabaseStore sends a DatabaseStore for the given key and payload to
	// the closest floodfill routers. dataType selects RouterInfo vs LeaseSet
	// storage on the receiving floodfills.
	FloodDatabaseStore(key common.Hash, data []byte, dataType byte)
}

// RouterInfoStorerWithErrors is an optional extension to RouterInfoStorer that
// exposes storage errors for observability and metrics. Transport layers should
// type-assert to this interface and, if available, use StoreRouterInfoWithError
// to log failures and surface metrics (E-5 remediation).
type RouterInfoStorerWithErrors interface {
	RouterInfoStorer
	// StoreRouterInfoWithError stores a RouterInfo and returns an error if storage fails.
	// Implementations should verify signatures, check expiry, and persist atomically.
	StoreRouterInfoWithError(ri router_info.RouterInfo) error
}

// TransportSession is a session between 2 routers for transmitting i2np messages securely.
// It is the transport-level connection established by a concrete transport
// (NTCP2 over TCP, SSU2 over UDP) after its Noise handshake completes. Higher
// layers use it to queue outbound I2NP messages and read inbound ones without
// knowing which transport carries them.
type TransportSession interface {
	// queue an i2np message to be sent over the session
	// returns an error if the session is closed or the send queue is full
	QueueSendI2NP(msg i2np.Message) error
	// queue an i2np message that is passed on for other routers, without waiting
	QueueRelayI2NP(msg i2np.Message) error
	// return how many i2np messages are not completely sent yet
	SendQueueSize() int
	// blocking read the next fully recv'd i2np message from this session
	ReadNextI2NP() (i2np.Message, error)
	// close the session cleanly
	// returns any errors that happen while closing the session
	Close() error
	// create a handshake message for the session
	// CreateHandshakeMessage() (i2np.Message, error)
}

// Transport defines the interface for an I2P transport layer capable of accepting connections,
// managing sessions, and binding to a router identity. Concrete implementations
// (NTCP2 over TCP, SSU2 over UDP) use Noise for key exchange and encryption, and
// expose established connections as TransportSession values.
type Transport interface {
	// Accept accepts an incoming session.
	Accept() (net.Conn, error)

	// Addr returns an
	Addr() net.Addr

	// SetIdentity updates the router identity this transport presents to peers.
	//
	// An already-bound transport updates its identity in place: the socket is
	// not rebound and established sessions are preserved. Rebinding is not
	// merely unnecessary (a responder's identity is consumed per connection,
	// not per socket) but impossible while the transport is live, because the
	// old socket has to stay open for any swap to be atomic and a second bind
	// to the same port fails with EADDRINUSE.
	//
	// Binding is the constructor's responsibility; a transport returned
	// successfully by its constructor is always bound. Implementations that are
	// not yet bound may skip the listener-level update rather than fail.
	//
	// Returns an error if the identity is unusable or the update cannot be
	// published, and must leave the transport unchanged in that case.
	SetIdentity(ident router_info.RouterInfo) error

	// Obtain a transport session with a router given its RouterInfo.
	// If a session with this router is NOT already made attempt to create one and block until made or until an error happens
	// returns an established TransportSession and nil on success
	// returns nil and an error on error
	GetSession(routerInfo router_info.RouterInfo) (TransportSession, error)

	// return true if a routerInfo is compatible with this transport
	Compatible(routerInfo router_info.RouterInfo) bool

	// HasSession returns true if an active session exists for the given peer hash.
	// This allows higher layers to check session availability without triggering a new dial.
	HasSession(peerHash common.Hash) bool

	// close the transport cleanly
	// blocks until done
	// returns an error if one happens
	Close() error

	// get the name of this tranport as a string
	Name() string
}
