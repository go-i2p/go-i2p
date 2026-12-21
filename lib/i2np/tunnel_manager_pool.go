package i2np

import (
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/samber/oops"
)

// GetInboundPool returns the inbound tunnel pool.
func (tm *TunnelManager) GetInboundPool() *tunnel.Pool {
	return tm.inboundPool
}

// GetOutboundPool returns the outbound tunnel pool.
func (tm *TunnelManager) GetOutboundPool() *tunnel.Pool {
	return tm.outboundPool
}

// getPoolForTunnel returns the exploratory pool for the given direction.
func (tm *TunnelManager) getPoolForTunnel(isInbound bool) *tunnel.Pool {
	if isInbound {
		return tm.inboundPool
	}
	return tm.outboundPool
}

// resolvePool returns the owner pool, or the exploratory pool if there is none.
func (tm *TunnelManager) resolvePool(owner *tunnel.Pool, isInbound bool) *tunnel.Pool {
	if owner != nil {
		return owner
	}
	return tm.getPoolForTunnel(isInbound)
}

func (tm *TunnelManager) poolForMessage(messageID int, isInbound bool) *tunnel.Pool {
	tm.buildMutex.RLock()
	defer tm.buildMutex.RUnlock()
	if req, ok := tm.pendingBuilds[messageID]; ok {
		return tm.resolvePool(req.ownerPool, isInbound)
	}
	return tm.getPoolForTunnel(isInbound)
}

// retryTunnelBuild is the retry for builds without an owner pool.
func (tm *TunnelManager) retryTunnelBuild(tunnelID tunnel.TunnelID, isInbound bool, hopCount int) error {
	pool := tm.getPoolForTunnel(isInbound)
	if pool == nil {
		return oops.Errorf("pool not initialized for isInbound=%v", isInbound)
	}
	return pool.RetryTunnelBuild(tunnelID, isInbound, hopCount)
}
