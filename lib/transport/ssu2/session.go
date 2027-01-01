package ssu2

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/transport"
	ssu2noise "github.com/go-i2p/go-noise/ssu2"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
	"golang.org/x/time/rate"
)

// retransmitTickInterval is how often the send worker checks for expired
// pending messages that need to be retransmitted.
const retransmitTickInterval = 50 * time.Millisecond

// ccPollInterval is the delay between congestion-window polling attempts
// when the window is full.
const ccPollInterval = 10 * time.Millisecond

// maxRetransmitBackoff caps the exponential back-off delay for retransmissions.
const maxRetransmitBackoff = 60 * time.Second

// maxRTTSample discards implausibly large RTT measurements from one-sided
// clock observations (e.g. when lastSendNano is stale).
const maxRTTSample = 30 * time.Second

// recentMessageAge is how long received message IDs are remembered, at least.
// Java I2P remembers them for 10 seconds.
const recentMessageAge = 30 * time.Second

// pendingI2NP tracks an I2NP message that has been written to the conn but
// has not yet been confirmed delivered (used for session-level retransmission).
type pendingI2NP struct {
	data   []byte
	blocks []*ssu2noise.SSU2Block
	// packetNums tracks all SSU2 packet numbers currently associated with this
	// pending message (initial send and any retransmits).
	packetNums map[uint32]struct{}
	sentAt     time.Time
	deadline   time.Time // sentAt + rto; extended on each retransmit with back-off
	attempts   int
}

// SSU2Session implements transport.TransportSession over an SSU2 connection.
// It is the transport-level connection between two routers: it wraps the
// Noise-encrypted SSU2 connection and adds retransmission, congestion
// control, and clock-skew validation on top of it.
// See [I2P Spec: SSU2](https://github.com/i2p/i2p.www/blob/master/i2p2www/spec/ssu2.rst) for the protocol.
// See also [SSU2Transport] and [transport.SessionCore].
type SSU2Session struct {
	*transport.SessionCore

	conn   *ssu2noise.SSU2Conn
	connMu sync.RWMutex // protects conn field (upgraded to RWMutex for read-heavy access)

	// Phase 5: Reliability & congestion control (SSU2-specific fields)
	rttEstimator    *ssu2noise.RTTEstimator
	congestionCtrl  *ssu2noise.CongestionController
	pendingMsgsMu   sync.Mutex
	pendingMsgs     map[uint64]*pendingI2NP
	packetToPending map[uint32]uint64 // SSU2 packet number -> pending sequence
	pendingSeqNext  uint64            // incremented atomically
	maxRetransmit   int
	lastSendNano    int64 // atomic unix-nano of most recent Write call
	lastUsedNano    int64 // atomic unix-nano of the last message sent or received
	lastHeardNano   int64 // atomic unix-nano of the last message from the peer or ACK of one of ours

	// peerTestLimiter enforces a per-session cap on PeerTest (Bob-role) relays.
	// Burst of 3 with a sustained rate of 1/s (I2P spec allows infrequent tests).
	peerTestLimiter *rate.Limiter

	// recentMessages and olderMessages hold the IDs of messages received lately.
	// Only the receive worker uses them.
	recentMessages, olderMessages map[int]struct{}
	recentSince                   time.Time

	// peerTerminated is set once the peer has ended the session.
	peerTerminated atomic.Bool

	// closing is set once CloseWithReason has started.
	closing atomic.Bool
}

// NewSSU2Session creates a new SSU2 session and starts background workers.
// Use NewSSU2SessionDeferred when the session may not be used, to avoid
// spawning workers for a connection that gets dropped.
// See also [SSU2Session] and [NewSSU2SessionDeferred].
func NewSSU2Session(conn *ssu2noise.SSU2Conn, ctx context.Context, logger *logger.Entry) *SSU2Session {
	session := NewSSU2SessionDeferred(conn, ctx, logger)
	session.StartWorkers()
	return session
}

// NewSSU2SessionDeferred creates a new SSU2 session without starting workers.
// Call StartWorkers() after confirming the session will be used.
// See also [NewSSU2Session].
func NewSSU2SessionDeferred(conn *ssu2noise.SSU2Conn, ctx context.Context, logger *logger.Entry) *SSU2Session {
	core, sessionLogger := transport.NewSessionCoreWithLogger(ctx, logger, "ssu2_session", conn.RemoteAddr().String())
	sessionLogger.Info("Creating new SSU2 session")

	rtt := ssu2noise.NewRTTEstimator()
	s := &SSU2Session{
		SessionCore:     core,
		conn:            conn,
		rttEstimator:    rtt,
		congestionCtrl:  ssu2noise.NewCongestionController(rtt),
		pendingMsgs:     make(map[uint64]*pendingI2NP),
		packetToPending: make(map[uint32]uint64),
		maxRetransmit:   DefaultMaxRetransmissions,
		lastUsedNano:    time.Now().UnixNano(),
		lastHeardNano:   time.Now().UnixNano(),
	}
	s.peerTestLimiter = rate.NewLimiter(rate.Limit(perSessionPeerTestRateLimit), perSessionPeerTestBurst)
	s.wireDataHandlerCallbacks()
	return s
}

// wireDataHandlerCallbacks wires protocol-level callbacks from the go-noise
// DataHandler into the SSU2Session. Called once during session construction,
// before StartWorkers(), so callbacks are active from the first data packet.
func (s *SSU2Session) wireDataHandlerCallbacks() {
	s.connMu.Lock()
	conn := s.conn
	s.connMu.Unlock()
	if conn != nil {
		conn.SetDataHandlerCallbacks(s.buildMergedCallbacks(nil))
	}
}

// buildMergedCallbacks constructs a DataHandlerCallbacks that combines
// session-local handlers (termination, clock validation) with any
// transport-level handlers supplied in extra. extra may be nil.
func (s *SSU2Session) buildMergedCallbacks(extra *BlockCallbackConfig) ssu2noise.DataHandlerCallbacks {
	cbs := ssu2noise.DataHandlerCallbacks{
		OnTermination: func(_ uint64, reason uint8, _ []byte) {
			if s.peerTerminated.Swap(true) {
				return
			}
			recordSSU2PeerTermination()
			s.Logger().WithField("termination_reason", reason).Info("SSU2 session terminated by peer")
			s.Cancel()
		},
		OnDateTime: func(timestamp uint32) error {
			now := time.Now().Unix()
			delta := int64(timestamp) - now
			if delta < 0 {
				delta = -delta
			}
			if delta > clockSkewToleranceSeconds {
				s.Logger().WithField("skew_seconds", delta).Warn("SSU2 clock skew out of tolerance, closing session")
				s.Cancel()
				return oops.Errorf("clock skew %ds exceeds %ds tolerance", delta, clockSkewToleranceSeconds)
			}
			return nil
		},
		// OnACK: when the peer sends an explicit ACK block, parse it and retire only
		// pending messages that have a correlated packet number in the ACKed range.
		OnACK: func(block *ssu2noise.SSU2Block) error {
			// Parse the explicit ACK block per spec
			ackInfo, err := ParseACKBlock(block)
			if err != nil {
				s.Logger().WithError(err).Warn("failed to parse ACK block")
				return nil
			}
			s.ackPendingByPackets(ackInfo.AckedRange)
			return nil
		},
	}
	if extra != nil {
		mergeBlockCallbacks(&cbs, extra)
	}
	return cbs
}

// SetTransportCallbacks merges transport-level block callbacks (relay,
// peer-test, router-info, etc.) into the session's DataHandler without
// overwriting the session-local termination and clock-validation handlers.
// Safe to call after construction and before or after StartWorkers().
func (s *SSU2Session) SetTransportCallbacks(cfg *BlockCallbackConfig) {
	if cfg == nil {
		return
	}
	s.connMu.Lock()
	conn := s.conn
	s.connMu.Unlock()
	if conn != nil {
		conn.SetDataHandlerCallbacks(s.buildMergedCallbacks(cfg))
	}
}

// mergeBlockCallbacks copies non-nil callbacks from cfg into cbs,
// leaving any already-set fields (e.g. OnTermination) untouched.
func mergeBlockCallbacks(cbs *ssu2noise.DataHandlerCallbacks, cfg *BlockCallbackConfig) {
	// Explicit nil checks for each callback field avoid generic type issues
	// with function types and interface{} nil checks.
	if cfg.OnRouterInfo != nil {
		cbs.OnRouterInfo = cfg.OnRouterInfo
	}
	if cfg.OnACK != nil {
		cbs.OnACK = cfg.OnACK
	}
	if cfg.OnDateTime != nil {
		cbs.OnDateTime = cfg.OnDateTime
	}
	if cfg.OnPeerTest != nil {
		cbs.OnPeerTest = cfg.OnPeerTest
	}
	if cfg.OnRelayRequest != nil {
		cbs.OnRelayRequest = cfg.OnRelayRequest
	}
	if cfg.OnRelayResponse != nil {
		cbs.OnRelayResponse = cfg.OnRelayResponse
	}
	if cfg.OnRelayIntro != nil {
		cbs.OnRelayIntro = cfg.OnRelayIntro
	}
	if cfg.OnNewToken != nil {
		cbs.OnNewToken = cfg.OnNewToken
	}
	if cfg.OnAddress != nil {
		cbs.OnAddress = cfg.OnAddress
	}
	if cfg.OnOptions != nil {
		cbs.OnOptions = cfg.OnOptions
	}
	if cfg.OnPathChallenge != nil {
		cbs.OnPathChallenge = cfg.OnPathChallenge
	}
	if cfg.OnPathResponse != nil {
		cbs.OnPathResponse = cfg.OnPathResponse
	}
	// H2 fix: Merge verification callbacks (VerifyRelayIntroSignature, etc.)
	if cfg.VerifyRelayIntroSignature != nil {
		cbs.VerifyRelayIntroSignature = cfg.VerifyRelayIntroSignature
	}
	// The per-session signature verifiers. Without these, go-noise's fail-closed
	// dispatch rejects every signed PeerTest (messages 1-4), RelayRequest and
	// RelayResponse block with VERIFIER_MISSING before the On* handler ever
	// runs, which makes peer testing and relaying non-functional.
	if cfg.VerifyPeerTestSignature != nil {
		cbs.VerifyPeerTestSignature = cfg.VerifyPeerTestSignature
	}
	if cfg.VerifyRelayRequestSignature != nil {
		cbs.VerifyRelayRequestSignature = cfg.VerifyRelayRequestSignature
	}
	if cfg.VerifyRelayResponseSignature != nil {
		cbs.VerifyRelayResponseSignature = cfg.VerifyRelayResponseSignature
	}
}

// StartWorkers launches the background send and receive goroutines.
// It must be called exactly once per session, after construction, before the
// session is used to send or receive I2NP messages.
func (s *SSU2Session) StartWorkers() {
	s.WaitGroup().Add(2)
	go s.sendWorker()
	go s.receiveWorker()
	s.Logger().Debug("SSU2 session workers started")
}

// Close closes the session cleanly with a normal-close termination reason.
func (s *SSU2Session) Close() error {
	return s.CloseWithReason(ssu2noise.TerminationNormalClose)
}

// IsAlive reports whether the session can still carry traffic. Closing can take
// seconds, and messages sent meanwhile would be lost.
func (s *SSU2Session) IsAlive() bool {
	return !s.closing.Load() && s.SessionCore.IsAlive()
}

// CloseWithReason closes the session with the specified termination reason code.
// A termination block is sent to the remote peer before closing the connection.
func (s *SSU2Session) CloseWithReason(reason ssu2noise.TerminationReason) error {
	var err error
	s.CloseOnce().Do(func() {
		s.closing.Store(true)
		s.Logger().WithField("reason", reason.String()).Info("Closing SSU2 session")
		// Reset pendingMsgs to free resources held by the retransmission tracker.
		// Any unconfirmed messages are dropped at this point since the session
		// is being torn down regardless.
		s.pendingMsgsMu.Lock()
		s.pendingMsgs = make(map[uint64]*pendingI2NP)
		s.packetToPending = make(map[uint32]uint64)
		s.pendingMsgsMu.Unlock()
		s.connMu.Lock()
		conn := s.conn
		s.connMu.Unlock()
		if s.peerTerminated.Load() {
			// The peer is gone: there is nothing to flush and no reply to wait for.
			if conn != nil {
				err = conn.CloseImmediate()
			}
		} else {
			s.drainSendQueue()
			if conn != nil {
				err = conn.CloseWithReason(reason, nil)
			}
		}
		s.Cancel()
		s.WaitGroup().Wait()
		s.CallCleanupCallback()
		s.Logger().Info("SSU2 session closed")
	})
	return err
}

// DetachConn clears the session's reference to the underlying connection,
// preventing Close() from closing the socket. This is used when a session
// loses a promotion race — the winner owns the socket, so the loser must
// not close it. Workers will still stop cleanly when Close() cancels the
// session context.
func (s *SSU2Session) DetachConn() {
	s.connMu.Lock()
	s.conn = nil
	s.connMu.Unlock()
}

// Conn returns the session's underlying connection, or nil if detached.
// Caller must not retain the pointer across context switches.
func (s *SSU2Session) Conn() *ssu2noise.SSU2Conn {
	s.connMu.RLock()
	defer s.connMu.RUnlock()
	return s.conn
}

// RemoteAddr returns the remote address of the session's underlying connection,
// or nil if the connection is detached.
func (s *SSU2Session) RemoteAddr() net.Addr {
	s.connMu.RLock()
	defer s.connMu.RUnlock()
	if s.conn == nil {
		return nil
	}
	return s.conn.RemoteAddr()
}

// WriteBlocks writes raw SSU2 blocks directly to the underlying connection,
// bypassing the I2NP send queue. Used for protocol-level blocks such as PeerTest
// and Relay that must not be fragmented or queued alongside I2NP traffic.
func (s *SSU2Session) WriteBlocks(blocks []*ssu2noise.SSU2Block) error {
	// Check if conn has been detached.
	s.connMu.Lock()
	conn := s.conn
	s.connMu.Unlock()
	if conn == nil {
		return ErrSessionClosed
	}
	s.markUsed()
	return conn.WriteBlocks(blocks)
}

func (s *SSU2Session) markUsed() {
	atomic.StoreInt64(&s.lastUsedNano, time.Now().UnixNano())
}

func (s *SSU2Session) markHeard() {
	atomic.StoreInt64(&s.lastHeardNano, time.Now().UnixNano())
}

// silenceDeadline returns when the session is closed if the peer stays silent.
// Keepalives don't count: they would keep an unused session open.
func (s *SSU2Session) silenceDeadline() time.Time {
	return time.Unix(0, atomic.LoadInt64(&s.lastHeardNano)).Add(ssu2ReadDeadline)
}

// idleFor returns the time since the session last sent or received a message.
// Keepalives don't count: they would keep an unused session open forever.
func (s *SSU2Session) idleFor(now time.Time) time.Duration {
	return now.Sub(time.Unix(0, atomic.LoadInt64(&s.lastUsedNano)))
}

func (s *SSU2Session) drainSendQueue() {
	s.SessionCore.DrainSendQueue(transport.DefaultSendQueueDrainTimeout)
}

func (s *SSU2Session) sendWorker() {
	defer func() {
		s.WaitGroup().Done()
		// Close now that the peer has. A closing peer answers whatever an open
		// connection sends it with another Termination, which can loop.
		if s.peerTerminated.Load() {
			safeGo("SSU2Session.peerTerminated", func() { _ = s.Close() })
		}
	}()
	ticker := time.NewTicker(retransmitTickInterval)
	defer ticker.Stop()

	for {
		if s.processSendWorkerEventsSafe(ticker) {
			return
		}
	}
}

// processSendWorkerEventsSafe runs one send-worker iteration with panic
// recovery. I2P-004: the send worker runs on its own goroutine with no
// upstream recover seam, and it serializes/fragments messages whose contents
// can be influenced by remote input, so a panic would otherwise kill the whole
// router process. On panic the iteration is abandoned and the worker survives
// (returns false to keep looping); this is a last-resort seam — the message in
// flight is lost, but the session and process stay alive.
func (s *SSU2Session) processSendWorkerEventsSafe(ticker *time.Ticker) (exit bool) {
	defer func() {
		if r := recover(); r != nil {
			s.Logger().WithField("panic", r).
				Error("recovered from panic in SSU2 send worker; continuing")
			exit = false
		}
	}()
	return s.processSendWorkerEvents(ticker)
}

// processSendWorkerEvents handles a single iteration of the send worker loop.
// Returns true if the worker should exit.
func (s *SSU2Session) processSendWorkerEvents(ticker *time.Ticker) bool {
	select {
	case msg := <-s.SendQueue():
		return s.handleQueuedMessage(msg)
	case <-ticker.C:
		return s.checkRetransmissions()
	case <-s.GetContext().Done():
		s.discardRemainingMessages()
		return true
	}
}

// handleQueuedMessage processes a message from the send queue.
// Returns true if the worker should exit due to an error.
func (s *SSU2Session) handleQueuedMessage(msg i2np.Message) bool {
	s.AddToSendQueueSize(-1)
	if err := s.sendWithCongestionControl(msg); err != nil {
		s.Logger().WithError(err).Error("Failed to send message")
		s.discardRemainingMessages()
		return true
	}
	return false
}

// checkRetransmissions handles the retransmission tick.
// Returns true if the worker should exit due to max retransmissions.
func (s *SSU2Session) checkRetransmissions() bool {
	if s.handleRetransmissions() {
		s.Logger().Warn("Max retransmissions exceeded, closing session")
		s.Cancel()
		return true
	}
	return false
}

// sendWithCongestionControl serializes msg as an SSU2 short-header I2NP
// message, fragments it into correctly-formatted SSU2 blocks, waits for
// congestion-window room, then writes the blocks to the conn.
func (s *SSU2Session) sendWithCongestionControl(msg i2np.Message) error {
	data, err := marshalI2NPShort(msg)
	if err != nil {
		return err
	}
	blocks, err := fragmentSSU2Short(data, maxSSU2PayloadIPv6)
	if err != nil {
		return err
	}
	if err := s.waitForCongestionWindow(len(data)); err != nil {
		return err
	}
	return s.sendTrackedBlocks(data, blocks)
}

// marshalI2NPShort converts an I2NP message to the 9-byte SSU2 short header
// format: Type(1) + MessageID(4) + ShortExpiration(4) + Body.
// SSU2 data-phase I2NP blocks use the same 9-byte short header as NTCP2
// (SSU2Session.cpp: "SSU2 has the same format as NTCP2"). Framing is delegated
// to i2np.MarshalMessageShort so both transports share one implementation and
// typed messages whose payload is computed lazily in MarshalBinary (e.g.
// *DatabaseStore) are serialized correctly rather than via stale GetData().
func marshalI2NPShort(msg i2np.Message) ([]byte, error) {
	return i2np.MarshalMessageShort(msg)
}

// fragmentSSU2Short splits SSU2 short-header data into correctly formatted
// FirstFragment (type 4) and FollowOnFragment (type 5) blocks matching
// the format expected by go-noise's DataHandler.
// For messages that fit in a single block, returns a type 3 I2NPMessage block.
// FirstFragment format: I2NPType(1) + MessageID(4) + ShortExpiry(4) + BodyChunk
// FollowOnFragment format: FragInfo(1) + MessageID(4) + BodyChunk
func fragmentSSU2Short(data []byte, maxPayload int) ([]*ssu2noise.SSU2Block, error) {
	const blockTLVOverhead = 3 // type(1) + length(2)

	if len(data)+blockTLVOverhead <= maxPayload {
		return []*ssu2noise.SSU2Block{
			ssu2noise.NewSSU2Block(ssu2noise.BlockTypeI2NPMessage, data),
		}, nil
	}

	if len(data) < i2np.ShortI2NPHeaderSize {
		return nil, oops.Errorf("SSU2 short data too short: %d bytes", len(data))
	}

	// Extract header fields from SSU2 short format
	i2npType := data[0]
	messageID := binary.BigEndian.Uint32(data[1:5])
	shortExpiry := binary.BigEndian.Uint32(data[5:9])
	body := data[i2np.ShortI2NPHeaderSize:]

	firstBlock, firstBodySize, err := buildShortFirstFragment(i2npType, messageID, shortExpiry, body, maxPayload, blockTLVOverhead)
	if err != nil {
		return nil, err
	}

	blocks := []*ssu2noise.SSU2Block{firstBlock}

	followOns, err := buildShortFollowOnFragments(messageID, body, firstBodySize, maxPayload, blockTLVOverhead)
	if err != nil {
		return nil, err
	}
	blocks = append(blocks, followOns...)

	return blocks, nil
}

// buildShortFirstFragment creates the first fragment block for a fragmented SSU2 short message.
// Returns the block, the number of body bytes included, and any error.
func buildShortFirstFragment(i2npType byte, messageID, shortExpiry uint32, body []byte, maxPayload, tlvOverhead int) (*ssu2noise.SSU2Block, int, error) {
	const firstFragHeaderSize = 9 // type(1) + msgID(4) + shortExpiry(4)
	maxFirstBody := maxPayload - tlvOverhead - firstFragHeaderSize
	if maxFirstBody <= 0 {
		return nil, 0, oops.Errorf("max payload %d too small for first fragment", maxPayload)
	}

	firstBodySize := maxFirstBody
	if firstBodySize > len(body) {
		firstBodySize = len(body)
	}

	firstData := make([]byte, firstFragHeaderSize+firstBodySize)
	firstData[0] = i2npType
	binary.BigEndian.PutUint32(firstData[1:5], messageID)
	binary.BigEndian.PutUint32(firstData[5:9], shortExpiry)
	copy(firstData[9:], body[:firstBodySize])

	return ssu2noise.NewSSU2Block(ssu2noise.BlockTypeFirstFragment, firstData), firstBodySize, nil
}

// buildShortFollowOnFragments creates follow-on fragment blocks for the remaining body data.
func buildShortFollowOnFragments(messageID uint32, body []byte, offset, maxPayload, tlvOverhead int) ([]*ssu2noise.SSU2Block, error) {
	const followOnHeaderSize = 5 // fragInfo(1) + msgID(4)
	maxFollowBody := maxPayload - tlvOverhead - followOnHeaderSize
	if maxFollowBody <= 0 {
		return nil, oops.Errorf("max payload %d too small for follow-on fragment", maxPayload)
	}

	var blocks []*ssu2noise.SSU2Block
	fragNum := uint8(firstFollowOnFragmentNumber)
	for offset < len(body) {
		end := offset + maxFollowBody
		if end > len(body) {
			end = len(body)
		}
		isLast := end == len(body)
		fragInfo := fragNum << 1
		if isLast {
			fragInfo |= 0x01
		}

		followData := make([]byte, followOnHeaderSize+(end-offset))
		followData[0] = fragInfo
		binary.BigEndian.PutUint32(followData[1:5], messageID)
		copy(followData[5:], body[offset:end])

		blocks = append(blocks, ssu2noise.NewSSU2Block(ssu2noise.BlockTypeFollowOnFragment, followData))
		offset = end
		fragNum++
		if fragNum > maxFollowOnFragments {
			return nil, oops.Errorf("message too large: exceeds %d follow-on fragments", maxFollowOnFragments)
		}
	}

	return blocks, nil
}

// waitForCongestionWindow blocks until the congestion window allows sending size bytes.
func (s *SSU2Session) waitForCongestionWindow(size int) error {
	timer := time.NewTimer(ccPollInterval)
	defer timer.Stop()
	for !s.congestionCtrl.CanSend(size) {
		select {
		case <-s.GetContext().Done():
			return ErrSessionClosed
		case <-timer.C:
			timer.Reset(ccPollInterval)
		}
	}
	return nil
}

// sendTrackedBlocks writes blocks to the connection and tracks for retransmission.
func (s *SSU2Session) sendTrackedBlocks(data []byte, blocks []*ssu2noise.SSU2Block) error {
	if s.GetContext().Err() != nil {
		return ErrSessionClosed
	}
	// Check if conn has been detached.
	s.connMu.Lock()
	conn := s.conn
	s.connMu.Unlock()
	if conn == nil {
		return ErrSessionClosed
	}
	seq := s.trackPendingBlocks(data, blocks)
	packetNums, err := conn.WriteBlocksWithNumbers(blocks)
	if len(packetNums) > 0 {
		s.assignPendingPacketNumbers(seq, packetNums)
	}
	if err != nil {
		if len(packetNums) == 0 {
			s.removePending(seq)
		}
		s.congestionCtrl.OnPacketLoss()
		return err
	}
	s.updateSendStats(len(data))
	return nil
}

// updateSendStats updates bandwidth and congestion control stats after a successful send.
func (s *SSU2Session) updateSendStats(n int) {
	atomic.StoreInt64(&s.lastSendNano, time.Now().UnixNano())
	s.markUsed()
	s.AddToBytesSent(uint64(n))
	s.congestionCtrl.OnPacketSent(n)
}

// trackPending stores an I2NP payload in the pending retransmission map and
// returns its sequence number.
func (s *SSU2Session) trackPending(data []byte) uint64 {
	return s.trackPendingBlocks(data, nil)
}

// trackPendingBlocks stores an I2NP payload and its pre-built blocks in the
// pending retransmission map and returns its sequence number.
func (s *SSU2Session) trackPendingBlocks(data []byte, blocks []*ssu2noise.SSU2Block) uint64 {
	seq := atomic.AddUint64(&s.pendingSeqNext, 1)
	rto := s.rttEstimator.GetRTO()
	now := time.Now()
	s.pendingMsgsMu.Lock()
	s.pendingMsgs[seq] = &pendingI2NP{
		data:       data,
		blocks:     blocks,
		packetNums: make(map[uint32]struct{}),
		sentAt:     now,
		deadline:   now.Add(rto),
	}
	s.pendingMsgsMu.Unlock()
	return seq
}

// assignPendingPacketNumbers associates SSU2 packet numbers with a pending
// message sequence for deterministic ACK correlation.
func (s *SSU2Session) assignPendingPacketNumbers(seq uint64, packetNums []uint32) {
	if len(packetNums) == 0 {
		return
	}
	s.pendingMsgsMu.Lock()
	defer s.pendingMsgsMu.Unlock()
	p, ok := s.pendingMsgs[seq]
	if !ok {
		return
	}
	for _, pn := range packetNums {
		if _, exists := p.packetNums[pn]; exists {
			continue
		}
		p.packetNums[pn] = struct{}{}
		s.packetToPending[pn] = seq
	}
}

// removePendingLocked removes a pending message and clears all reverse packet
// mappings. Caller must hold pendingMsgsMu.
func (s *SSU2Session) removePendingLocked(seq uint64) {
	p, exists := s.pendingMsgs[seq]
	if !exists {
		return
	}
	delete(s.pendingMsgs, seq)
	for pn := range p.packetNums {
		delete(s.packetToPending, pn)
	}
}

// removePending deletes a pending message from the map.
func (s *SSU2Session) removePending(seq uint64) {
	s.pendingMsgsMu.Lock()
	s.removePendingLocked(seq)
	s.pendingMsgsMu.Unlock()
}

// retransmitCandidate holds a pending message that needs retransmission,
// collected under lock and processed after the lock is released.
type retransmitCandidate struct {
	seq     uint64
	pending *pendingI2NP
}

// handleRetransmissions checks all pending I2NP messages and retransmits any
// that have exceeded their RTO deadline. Returns true if the session should
// be closed (max retransmissions exceeded for at least one message).
// collectExpiredPendingMessages returns all pending messages whose deadline has
// passed and a flag indicating whether any expired messages were found.
func (s *SSU2Session) collectExpiredPendingMessages(now time.Time) ([]retransmitCandidate, bool) {
	var candidates []retransmitCandidate
	var hadLoss bool
	s.pendingMsgsMu.Lock()
	for seq, p := range s.pendingMsgs {
		if now.Before(p.deadline) {
			continue
		}
		hadLoss = true
		candidates = append(candidates, retransmitCandidate{seq: seq, pending: p})
	}
	s.pendingMsgsMu.Unlock()
	return candidates, hadLoss
}

// processRetransmitCandidates iterates candidates and returns sequence numbers
// to delete. shouldClose is always false: max-retransmit no longer triggers
// session teardown (see processRetransmission for rationale).
func (s *SSU2Session) processRetransmitCandidates(candidates []retransmitCandidate, now time.Time) (toDelete []uint64, shouldClose bool) {
	for _, c := range candidates {
		action := s.processRetransmission(c.seq, c.pending, now)
		if action == retransmitDelete {
			toDelete = append(toDelete, c.seq)
		}
	}
	return toDelete, false
}

// deleteExpiredMessages removes completed retransmit entries from pendingMsgs
// under lock.
func (s *SSU2Session) deleteExpiredMessages(toDelete []uint64) {
	if len(toDelete) == 0 {
		return
	}
	s.pendingMsgsMu.Lock()
	for _, seq := range toDelete {
		s.removePendingLocked(seq)
	}
	s.pendingMsgsMu.Unlock()
}

func (s *SSU2Session) handleRetransmissions() (shouldClose bool) {
	now := time.Now()
	candidates, hadLoss := s.collectExpiredPendingMessages(now)
	toDelete, shouldClose := s.processRetransmitCandidates(candidates, now)
	s.deleteExpiredMessages(toDelete)
	if hadLoss {
		s.congestionCtrl.OnRetransmissionTimeout()
	}
	return shouldClose
}

// retransmitAction indicates the result of processing a pending message for retransmission.
type retransmitAction int

const (
	retransmitOK     retransmitAction = iota // successfully retransmitted
	retransmitDelete                         // should delete due to error or max attempts
)

// processRetransmission handles a single pending message that has exceeded its deadline.
// Called without holding pendingMsgsMu to avoid blocking other goroutines during network I/O.
func (s *SSU2Session) processRetransmission(seq uint64, p *pendingI2NP, now time.Time) retransmitAction {
	if p.attempts >= s.maxRetransmit {
		// A message that has used up its attempts is evidence about the peer, not
		// just about the message — but only when the peer has never given us
		// anything back. Tearing down on max-retransmit alone closed every session
		// after its first message aged out (reverted in 7c03218bc), because at that
		// point nothing correlated an ACK to a pending message. That correlation
		// exists now (packetToPending / ackPendingByPackets), so an entry that
		// survives to the cap while the peer is actively delivering to us is an
		// old message, and dropping it is right.
		//
		// A peer that has never sent us a single authenticated data-phase packet
		// is a different thing: the handshake was never bilateral, and keeping the
		// session means never redialling. Close it (finding 012).
		if s.peerSilent() {
			s.Logger().WithField("attempts", p.attempts).Warn(
				"I2NP message exceeded max retransmissions and the peer has never sent a data packet; closing session",
			)
			s.requestClose()
			return retransmitDelete
		}
		s.Logger().WithField("attempts", p.attempts).Warn(
			"I2NP message exceeded max retransmissions; dropping (delivery unconfirmed, SSU2 ACK not correlated)",
		)
		return retransmitDelete
	}
	// Check if conn has been detached.
	s.connMu.Lock()
	conn := s.conn
	s.connMu.Unlock()
	if conn == nil {
		return retransmitDelete
	}
	var err error
	var n int
	if len(p.blocks) > 0 {
		packetNums, writeErr := conn.WriteBlocksWithNumbers(p.blocks)
		if len(packetNums) > 0 {
			s.assignPendingPacketNumbers(seq, packetNums)
		}
		err = writeErr
		if err == nil {
			n = len(p.data)
		}
	} else {
		n, err = conn.Write(p.data)
	}
	if err != nil {
		return retransmitDelete
	}
	s.AddToBytesSent(uint64(n))
	p.attempts++
	backoff := s.rttEstimator.GetRTO() * (1 << uint(p.attempts))
	if backoff > maxRetransmitBackoff {
		backoff = maxRetransmitBackoff
	}
	p.deadline = now.Add(backoff)
	return retransmitOK
}

// peerSilent reports whether this is a session we dialled whose peer has never
// sent a data-phase packet we authenticated.
//
// A true SSU2 handshake is bilateral: ssu2.md §"Handshake Retransmission" ->
// §"Session Confirmed" makes the peer's first data message the event that ends
// Session Confirmed retransmission, so until one arrives the peer has not
// acknowledged the handshake at all. A session in that state is a hole — it
// reports itself live, occupies a slot, is preferred by peer selection so the
// router never redialls, and absorbs every message queued into it.
//
// Scoped to the initiator on purpose. A responder session is one a peer dialled
// us on and already proved itself by completing the handshake, and it may simply
// not have sent data yet; treating that silence as a dead peer would close
// healthy inbound sessions on a race. go-noise arms its own data-phase deadline
// for dialled sessions only, and this is the same rule one layer up.
//
// Returns false when the connection has been detached, so a session already
// tearing down is never read as a silent peer.
func (s *SSU2Session) peerSilent() bool {
	conn := s.Conn()
	if conn == nil || !conn.IsInitiator() {
		return false
	}
	return !conn.PeerDataReceived()
}

// requestClose closes the session from inside a worker goroutine. Close() waits
// on the worker WaitGroup, so calling it inline here would deadlock against the
// caller's own goroutine; the same indirection NTCP2 uses for a received
// Termination block.
func (s *SSU2Session) requestClose() {
	safeGo("SSU2Session.requestClose", func() { _ = s.Close() })
}

// ackPendingByPackets retires pending messages that have at least one ACKed
// SSU2 packet number and credits congestion control once per retired message.
func (s *SSU2Session) ackPendingByPackets(packetNums []uint32) {
	if len(packetNums) == 0 {
		return
	}
	seqs := make(map[uint64]struct{}, len(packetNums))
	var ackedBytes int
	s.pendingMsgsMu.Lock()
	for _, pn := range packetNums {
		seq, ok := s.packetToPending[pn]
		if !ok {
			continue
		}
		seqs[seq] = struct{}{}
	}
	for seq := range seqs {
		p, exists := s.pendingMsgs[seq]
		if !exists {
			continue
		}
		ackedBytes += len(p.data)
		s.removePendingLocked(seq)
	}
	s.pendingMsgsMu.Unlock()
	if ackedBytes > 0 {
		s.markHeard()
		s.congestionCtrl.OnAck(ackedBytes)
	}
}

func (s *SSU2Session) discardRemainingMessages() {
	s.SessionCore.DiscardRemaining()
}

// ssu2ReadDeadline is how long a session stays open without a message from the peer
// or an ACK of one of ours.
const ssu2ReadDeadline = 5 * time.Minute

// maxI2NPMessageSize is the maximum reassembled I2NP message size (I2NP spec
// uses a 16-bit length field, ceiling is 65535 bytes).
const maxI2NPMessageSize = 65536

// receiveAction classifies the outcome of a read error for the receive loop.
type receiveAction int

const (
	receiveRetry receiveAction = iota // transient timeout / deadline, retry
	receiveFatal                      // permanent error, close session
)

// classifyReceiveError returns receiveRetry for network timeouts and
// receiveFatal for all other errors.
func classifyReceiveError(err error) receiveAction {
	if isTimeout(err) {
		return receiveRetry
	}
	return receiveFatal
}

// dispatchReceived processes a freshly-read frame: updates RTT, ACKs pending
// messages, parses the payload as an I2NP message, and delivers it to recvChan.
// Returns a non-nil error only for fatal session-ending conditions (context done).
// Parse failures are logged and silently dropped (non-fatal).
// Frames arrive in SSU2 short-header format (9-byte header + body) from
// conn.Read(), whether the original message was fragmented or not.
func (s *SSU2Session) dispatchReceived(frame []byte) error {
	recvAt := time.Now()
	s.markUsed()
	s.AddToBytesReceived(uint64(len(frame)))

	s.updateRTTEstimate(recvAt)
	// Pending-message retirement is handled only by explicit ACK processing in
	// OnACK using packet-number correlation.

	msg, err := i2np.ParseInboundShortI2NP(frame)
	if err != nil {
		s.Logger().WithError(err).Debug("Failed to parse I2NP message")
		return nil // non-fatal: skip malformed frame
	}
	if s.isDuplicate(msg.MessageID(), time.Now()) {
		s.Logger().WithField("message_id", msg.MessageID()).Debug("Dropping duplicate I2NP message")
		return nil
	}
	if err := s.checkInboundRateLimit(msg); err != nil {
		return err
	}
	return s.deliverMessage(msg)
}

// isDuplicate reports whether a message was received before, and remembers it. The
// peer sends a message again, in a new packet, when our ACK got lost.
func (s *SSU2Session) isDuplicate(messageID int, now time.Time) bool {
	if now.Sub(s.recentSince) > recentMessageAge {
		s.olderMessages, s.recentMessages = s.recentMessages, make(map[int]struct{})
		s.recentSince = now
	}
	_, recent := s.recentMessages[messageID]
	_, older := s.olderMessages[messageID]
	s.recentMessages[messageID] = struct{}{}
	return recent || older
}

func (s *SSU2Session) checkInboundRateLimit(msg i2np.Message) error {
	if s.InboundLimiter().Allow() {
		return nil
	}
	s.Logger().WithField("message_type", msg.Type()).Warn("Inbound I2NP rate limit exceeded, closing session")
	safeGo("SSU2Session.inboundRateLimit", func() { _ = s.Close() })
	return oops.Errorf("inbound I2NP rate limit exceeded")
}

// updateRTTEstimate updates the RTT estimate using time since last send as a rough proxy.
func (s *SSU2Session) updateRTTEstimate(recvAt time.Time) {
	lastSendNano := atomic.LoadInt64(&s.lastSendNano)
	if lastSendNano <= 0 {
		return
	}
	rtt := recvAt.Sub(time.Unix(0, lastSendNano))
	if rtt > 0 && rtt < maxRTTSample {
		s.rttEstimator.Update(rtt)
	}
}

// deliverMessage sends the message to the receive channel with timeout handling.
func (s *SSU2Session) deliverMessage(msg i2np.Message) error {
	timer := time.NewTimer(recvBackpressureTimeout)
	defer timer.Stop()
	select {
	case s.RecvChan() <- msg:
		return nil
	case <-s.GetContext().Done():
		return s.GetContext().Err()
	case <-timer.C:
		recordSSU2RecvBackpressureDrop()
		s.RecordDroppedMessage()
		s.Logger().Warn("Receive channel full, dropping message")
		return nil
	}
}

func (s *SSU2Session) receiveWorker() {
	defer s.WaitGroup().Done()
	buf := make([]byte, maxI2NPMessageSize)

	for {
		if s.isContextCanceled() {
			return
		}
		if s.receiveOneFrameSafe(buf) {
			return
		}
	}
}

// receiveOneFrameSafe reads and dispatches one frame with panic recovery.
// I2P-004: the receive worker parses untrusted remote bytes (readFrame +
// dispatchReceived) on its own goroutine with no upstream recover seam, so a
// panic in the framing/dispatch path would otherwise kill the whole router
// process. On panic the frame is dropped and the worker survives (returns
// false to keep looping); this is a last-resort seam — the frame is lost, but
// the session and process stay alive. Returns true only when the loop should
// exit (fatal read error or dispatch error).
func (s *SSU2Session) receiveOneFrameSafe(buf []byte) (exit bool) {
	defer func() {
		if r := recover(); r != nil {
			s.Logger().WithField("panic", r).
				Error("recovered from panic in SSU2 receive worker; dropping frame")
			exit = false
		}
	}()

	n, action := s.readFrame(buf)
	if action == receiveFatal {
		// Returning here without closing left the session in the transport's
		// registry: the entry kept answering HasSession, so peer selection kept
		// choosing a peer whose socket was already dead and the router never
		// redialled. The conn is gone; say so, and let the cleanup callback drop
		// the registry entry.
		s.requestClose()
		return true
	}
	if action == receiveRetry {
		return false
	}
	// H8 FIX: Copy the buffer slice before dispatching to prevent silent data
	// corruption if UnmarshalShortI2NP retains a reference to the slice.
	// The next readFrame call will overwrite the original buffer, so we must
	// pass a copy to dispatchReceived.
	frameCopy := make([]byte, n)
	copy(frameCopy, buf[:n])
	if err := s.dispatchReceived(frameCopy); err != nil {
		return true
	}
	return false
}

// isContextCanceled checks if the session context has been canceled.
func (s *SSU2Session) isContextCanceled() bool {
	select {
	case <-s.GetContext().Done():
		return true
	default:
		return false
	}
}

// readFrame reads a single frame from the connection with deadline handling.
// Returns the number of bytes read and an action indicating how to proceed.
// On success, action is -1 (proceed to dispatch). On error, action is receiveRetry or receiveFatal.
func (s *SSU2Session) readFrame(buf []byte) (int, receiveAction) {
	// Check if conn has been detached.
	s.connMu.Lock()
	conn := s.conn
	s.connMu.Unlock()
	if conn == nil {
		return 0, receiveFatal
	}
	deadline := s.silenceDeadline()
	if err := conn.SetReadDeadline(deadline); err != nil {
		s.Logger().WithError(err).Error("Failed to set read deadline")
		return 0, receiveFatal
	}
	n, err := conn.Read(buf)
	if err != nil {
		// The peer had no message for us but acknowledged ours.
		if !time.Now().Before(deadline) && s.silenceDeadline().After(deadline) {
			recordSSU2ReadTimeoutRetry()
			return 0, receiveRetry
		}
		return 0, s.handleReadError(err)
	}
	s.markHeard()
	return n, -1 // proceed to dispatch
}

// handleReadError classifies a read error and returns the appropriate action.
func (s *SSU2Session) handleReadError(err error) receiveAction {
	action := classifyReceiveError(err)
	if action == receiveRetry {
		recordSSU2ReadTimeoutRetry()
	}
	if action == receiveFatal {
		s.Logger().WithError(err).Debug("Read error on SSU2 session")
	}
	return action
}

func isTimeout(err error) bool {
	type netError interface {
		Timeout() bool
	}
	if ne, ok := err.(netError); ok {
		return ne.Timeout()
	}
	return false
}
