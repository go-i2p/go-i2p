package router

import (
	"context"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/bootstrap"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/netdb"
	"github.com/go-i2p/go-i2p/lib/transport"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// publisherNetDBAdapter wraps StdNetDB to satisfy the netdb.NetworkDatabase interface.
// The key difference is that StdNetDB.StoreRouterInfo takes (hash, data, type) while
// NetworkDatabase.StoreRouterInfo takes a RouterInfo directly.
type publisherNetDBAdapter struct {
	db *netdb.StdNetDB
}

// GetRouterInfo returns a channel that yields the RouterInfo associated with the given hash from the underlying NetDB.
func (a *publisherNetDBAdapter) GetRouterInfo(hash common.Hash) chan router_info.RouterInfo {
	return a.db.GetRouterInfo(hash)
}

// GetAllRouterInfos returns all RouterInfo entries currently stored in the underlying NetDB.
func (a *publisherNetDBAdapter) GetAllRouterInfos() []router_info.RouterInfo {
	return a.db.GetAllRouterInfos()
}

// StoreRouterInfo adapts StdNetDB's signature to match NetworkDatabase interface.
// It serializes the RouterInfo, computes its identity hash, and stores it.
func (a *publisherNetDBAdapter) StoreRouterInfo(ri router_info.RouterInfo) {
	if err := storeRouterInfoViaSerialization(a.db, ri); err != nil {
		log.WithError(err).WithFields(logger.Fields{
			"at": "publisherNetDBAdapter.StoreRouterInfo",
		}).Warn("cannot store RouterInfo")
	}
}

// Reseed delegates to the underlying NetDB to reseed from the given bootstrap source until at least minRouters are known.
func (a *publisherNetDBAdapter) Reseed(b bootstrap.Bootstrap, minRouters int) error {
	return a.db.Reseed(b, minRouters)
}

// Size returns the number of RouterInfo entries stored in the underlying NetDB.
func (a *publisherNetDBAdapter) Size() int {
	return a.db.Size()
}

// RecalculateSize recalculates the cached size of the underlying NetDB by scanning stored entries.
func (a *publisherNetDBAdapter) RecalculateSize() error {
	return a.db.RecalculateSize()
}

// Ensure verifies that the underlying NetDB storage directory exists and is properly initialized.
func (a *publisherNetDBAdapter) Ensure() error {
	return a.db.Ensure()
}

// SelectFloodfillRouters returns up to count floodfill routers closest to the given target hash from the underlying NetDB.
func (a *publisherNetDBAdapter) SelectFloodfillRouters(targetHash common.Hash, count int) ([]router_info.RouterInfo, error) {
	return a.db.SelectFloodfillRouters(targetHash, count)
}

// GetLeaseSetCount returns the number of LeaseSets stored in the underlying NetDB.
func (a *publisherNetDBAdapter) GetLeaseSetCount() int {
	return a.db.GetLeaseSetCount()
}

// GetAllLeaseSets returns all LeaseSet entries currently stored in the underlying NetDB.
func (a *publisherNetDBAdapter) GetAllLeaseSets() []netdb.LeaseSetEntry {
	return a.db.GetAllLeaseSets()
}

// GetPublicLeaseSets returns only externally-published LeaseSets that can be served
// to other I2P clients from the underlying NetDB.
func (a *publisherNetDBAdapter) GetPublicLeaseSets() []netdb.LeaseSetEntry {
	return a.db.GetPublicLeaseSets()
}

// IsOwnLeaseSet checks if a LeaseSet was created locally by this router's I2CP session
// from the underlying NetDB.
func (a *publisherNetDBAdapter) IsOwnLeaseSet(hash common.Hash) bool {
	return a.db.IsOwnLeaseSet(hash)
}

// StoreLeaseSet stores a LeaseSet entry from the network in the underlying NetDB.
func (a *publisherNetDBAdapter) StoreLeaseSet(key common.Hash, data []byte, dataType byte) error {
	return a.db.StoreLeaseSet(key, data, dataType)
}

// StoreOwnLeaseSet stores a session-created LeaseSet for local use only in the underlying NetDB.
func (a *publisherNetDBAdapter) StoreOwnLeaseSet(key common.Hash, data []byte, dataType byte) error {
	return a.db.StoreOwnLeaseSet(key, data, dataType)
}

// Compile-time interface check
var _ netdb.NetworkDatabase = (*publisherNetDBAdapter)(nil)

// publisherTransportAdapter wraps transport.TransportMuxer to satisfy the
// netdb.TransportManager interface. The underlying GetSession returns a
// transport.TransportSession which already satisfies netdb.TransportSession
// (both have QueueSendI2NP).
type publisherTransportAdapter struct {
	muxer *transport.TransportMuxer
}

// GetSession returns an I2NP-capable session for the given router by delegating to the underlying transport muxer.
func (a *publisherTransportAdapter) GetSession(routerInfo router_info.RouterInfo) (netdb.I2NPSender, error) {
	session, err := a.muxer.GetSession(routerInfo)
	if err != nil {
		return nil, err
	}
	// transport.TransportSession has QueueSendI2NP which satisfies netdb.TransportSession
	return session, nil
}

// ReleaseSession implements netdb.SessionProvider to release the transport pool slot.
func (a *publisherTransportAdapter) ReleaseSession() {
	a.muxer.ReleaseSession()
}

// Compile-time interface check
var _ netdb.SessionProvider = (*publisherTransportAdapter)(nil)

// floodfillTransportAdapter implements netdb.FloodfillTransport by routing
// I2NP messages via the Router, resolving router addresses from StdNetDB.
type floodfillTransportAdapter struct {
	router *Router
	db     *netdb.StdNetDB
	source common.Hash // the peer that asked for the messages, zero if unknown
}

// SendI2NPMessage looks up the RouterInfo for routerHash in the local NetDB and
// sends msg to that router. It usually does not wait for a connection, so a nil
// error does not tell that msg was sent, see [Router.sendReply].
func (a *floodfillTransportAdapter) SendI2NPMessage(ctx context.Context, routerHash common.Hash, msg i2np.Message) error {
	if a.router == nil || a.db == nil {
		return oops.Errorf("floodfill transport not ready")
	}

	// Resolve RouterInfo from local NetDB (channel-based API)
	riChan := a.db.GetRouterInfo(routerHash)
	if riChan == nil {
		// Definitive not-found: fast-fail rather than waiting on ctx over a nil channel.
		return oops.Errorf("floodfill: router %x not found in netdb", routerHash[:8])
	}
	var ri router_info.RouterInfo
	select {
	case ri = <-riChan:
	case <-ctx.Done():
		return ctx.Err()
	}

	return a.router.sendReply(a.source, routerHash, ri, msg)
}

// Compile-time interface check
var _ netdb.FloodfillTransport = (*floodfillTransportAdapter)(nil)
