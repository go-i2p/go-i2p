package transport

import (
	"sync/atomic"
	"time"
)

const (
	// ownOutageSilence is how long nothing may arrive from any peer before
	// failed dials are put down to our own network.
	ownOutageSilence = 30 * time.Second

	// ownOutageRetry replaces the cooldown of a peer that could not be reached
	// while our own network was down.
	ownOutageRetry = 2 * time.Second
)

// lastReceived is when any session last received data, in Unix nanoseconds. Like
// the network it stands for, it is shared by the whole process.
var lastReceived atomic.Int64

// ownNetworkDown reports whether all peers went silent.
func ownNetworkDown() bool {
	last := lastReceived.Load()
	return last != 0 && time.Since(time.Unix(0, last)) > ownOutageSilence
}

// outageNotifier drops failures that happen while our own network is down.
type outageNotifier struct{ PeerConnNotifier }

// IgnoreOwnOutages returns a notifier that does not blame peers for failed dials
// while our own network is down.
func IgnoreOwnOutages(n PeerConnNotifier) PeerConnNotifier { return outageNotifier{n} }

func (o outageNotifier) RecordTransportAttempt(peerHash [32]byte, transportName string) {
	if !ownNetworkDown() {
		o.PeerConnNotifier.RecordTransportAttempt(peerHash, transportName)
	}
}

func (o outageNotifier) RecordTransportFailure(peerHash [32]byte, transportName, reason string) {
	if !ownNetworkDown() {
		o.PeerConnNotifier.RecordTransportFailure(peerHash, transportName, reason)
	}
}
