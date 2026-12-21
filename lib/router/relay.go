package router

import (
	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// maxRelayDeliveries limits how many messages from tunnels ending here are
// delivered at once, since each may have to dial its target.
const maxRelayDeliveries = 256

// relayForwarder delivers the messages leaving other routers' outbound tunnels.
// It does so in the background, so that dialing a target does not hold up the
// peer the tunnel data came from.
type relayForwarder struct {
	handler   *InboundMessageHandler
	processor *i2np.MessageProcessor
	ourHash   common.Hash
	slots     chan struct{}
}

func newRelayForwarder(handler *InboundMessageHandler, processor *i2np.MessageProcessor, ourHash common.Hash) *relayForwarder {
	return &relayForwarder{
		handler:   handler,
		processor: processor,
		ourHash:   ourHash,
		slots:     make(chan struct{}, maxRelayDeliveries),
	}
}

// ForwardToTunnel implements tunnel.MessageForwarder.
func (f *relayForwarder) ForwardToTunnel(tunnelID uint32, gatewayHash [32]byte, msgBytes []byte) error {
	f.deliver(func() error {
		if gatewayHash == f.ourHash {
			return f.processor.ProcessMessage(i2np.NewTunnelGatewayMessage(tunnel.TunnelID(tunnelID), msgBytes))
		}
		return f.handler.ForwardToTunnel(tunnelID, gatewayHash, msgBytes)
	})
	return nil
}

// ForwardToRouter implements tunnel.MessageForwarder.
func (f *relayForwarder) ForwardToRouter(routerHash [32]byte, msgBytes []byte) error {
	f.deliver(func() error {
		if routerHash == f.ourHash {
			return f.handler.createControlPlaneHandler(0)(msgBytes)
		}
		return f.handler.ForwardToRouter(routerHash, msgBytes)
	})
	return nil
}

func (f *relayForwarder) deliver(send func() error) {
	select {
	case f.slots <- struct{}{}:
	default:
		log.WithFields(logger.Fields{"at": "relayForwarder.deliver"}).Warn("too many relay deliveries in progress, dropping message")
		return
	}
	go func() {
		defer func() { <-f.slots }()
		if err := send(); err != nil {
			log.WithError(err).WithFields(logger.Fields{"at": "relayForwarder.deliver"}).Debug("failed to deliver relayed message")
		}
	}()
}

// relayGatewayMessage sends a TunnelGateway payload into a tunnel that starts at
// this router. It reports false if there is no such tunnel.
func (h *InboundMessageHandler) relayGatewayMessage(tunnelID tunnel.TunnelID, payload []byte) (bool, error) {
	participant := h.getParticipant(tunnelID)
	if participant == nil || !participant.IsGateway() {
		return false, nil
	}
	if participant.IsFailed() {
		return true, nil
	}
	records, err := participant.Wrap(payload)
	if err != nil {
		return true, oops.Wrapf(err, "failed to wrap message for tunnel %d", tunnelID)
	}
	for _, record := range records {
		if err := h.relayToNextHop(tunnelID, participant, participant.NextHopTunnel(), record); err != nil {
			return true, err
		}
		if participant.IsFailed() {
			return true, nil
		}
	}
	return true, nil
}
