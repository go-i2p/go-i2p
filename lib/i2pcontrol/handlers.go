package i2pcontrol

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/go-i2p/go-i2p/lib/i2pcontrol/netstatus"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
	"github.com/spf13/viper"
)

// decodeParams unmarshals JSON parameters into the target value, logging and returning
// an RPC error if unmarshaling fails. This eliminates boilerplate across all RPC handlers.
// The method parameter is used in logging ("method params unmarshal failed") and in the
// error message ("malformed method parameters").
func decodeParams(method string, params json.RawMessage, v interface{}) error {
	if err := json.Unmarshal(params, v); err != nil {
		log.WithField("reason", err.Error()).Debug("i2pcontrol: " + method + " params unmarshal failed")
		return NewRPCError(ErrCodeInvalidParams, "malformed "+method+" parameters")
	}
	return nil
}

// EchoHandler implements the Echo RPC method.
// Simply returns whatever value is sent in the "Echo" parameter.
// This is useful for testing RPC connectivity.
// Request params:
//
//	{
//	 "Echo": "any_value"
//	}
//
// Response:
//
//	{
//	 "Echo": "any_value"
//	}
type EchoHandler struct{}

// MaxEchoPayloadSize limits the size of echoed values to prevent amplification DoS.
// Echo is for testing connectivity, not for bulk data transfer; 4KB is more than
// sufficient for legitimate test payloads while preventing large reflection loops.
const MaxEchoPayloadSize = 4096

// NewEchoHandler creates a new Echo handler.
func NewEchoHandler() *EchoHandler {
	return &EchoHandler{}
}

// Handle processes the Echo request.
// Extracts the "Echo" parameter and returns it unchanged.
// Note: Java I2P returns {"Result": value} not {"Echo": value}
func (h *EchoHandler) Handle(ctx context.Context, params json.RawMessage) (interface{}, error) {
	var req struct {
		Echo interface{} `json:"Echo"`
	}

	if err := decodeParams("Echo", params, &req); err != nil {
		return nil, err
	}

	// Enforce size limit on the echo value to prevent amplification DoS
	echoJSON, err := json.Marshal(req.Echo)
	if err != nil {
		return nil, NewRPCError(ErrCodeInternalError, "failed to serialize Echo value")
	}
	if len(echoJSON) > MaxEchoPayloadSize {
		return nil, NewRPCError(ErrCodeInvalidParams, fmt.Sprintf("Echo payload exceeds %d bytes", MaxEchoPayloadSize))
	}

	return map[string]interface{}{
		"Result": req.Echo,
	}, nil
}

// GetRateHandler implements the GetRate RPC method.
// Java I2P spec style (used by go-i2pcontrol / go-i2p TUI):
//
//	{"Stat": "bw.sendBps", "Period": 300000}
//	→ {"Result": 12345.0}
//
// The Stat/Period style MUST return {"Result": float64} or clients like
// go-i2pcontrol will panic when they type-assert retpre["Result"].(float64).
type GetRateHandler struct {
	stats RouterStatsProvider
}

// NewGetRateHandler creates a new GetRate handler.
// Parameters:
// - stats: Statistics provider for bandwidth data
func NewGetRateHandler(stats RouterStatsProvider) *GetRateHandler {
	return &GetRateHandler{
		stats: stats,
	}
}

// Handle processes the GetRate request using the Stat/Period format.
func (h *GetRateHandler) Handle(ctx context.Context, params json.RawMessage) (interface{}, error) {
	var req map[string]interface{}
	if err := decodeParams("GetRate", params, &req); err != nil {
		return nil, err
	}

	statName, ok := req["Stat"]
	if !ok {
		return nil, NewRPCError(ErrCodeInvalidParams, "GetRate requires a Stat parameter")
	}

	return h.handleStatPeriodStyle(req, statName)
}

// handleStatPeriodStyle processes Stat/Period style requests: {"Stat": "statName", "Period": ms}.
func (h *GetRateHandler) handleStatPeriodStyle(req map[string]interface{}, statName interface{}) (interface{}, error) {
	periodMs := h.extractPeriodMs(req)
	val := h.resolveStatName(statName, periodMs)

	log.WithFields(map[string]interface{}{
		"stat":   statName,
		"period": periodMs,
		"result": val,
	}).Debug("i2pcontrol: GetRate Stat/Period style")

	return map[string]interface{}{"Result": val}, nil
}

// extractPeriodMs extracts the Period parameter or returns default 60s.
func (h *GetRateHandler) extractPeriodMs(req map[string]interface{}) int64 {
	const defaultPeriodMs = 60000 // 60s
	raw, ok := req["Period"]
	if !ok {
		return defaultPeriodMs
	}

	v, ok := raw.(float64)
	if !ok {
		return defaultPeriodMs
	}

	return int64(v)
}

// resolveStatName maps a Java I2P stat name to a float64 value for the given
// period window (in milliseconds). Delegates to GetRateForPeriod so that all
// stat/period logic lives in one place.
func (h *GetRateHandler) resolveStatName(statName interface{}, periodMs int64) float64 {
	name, ok := statName.(string)
	if !ok {
		return 0
	}
	return h.stats.GetRateForPeriod(name, periodMs)
}

// RouterInfoHandler implements the RouterInfo RPC method.
// Returns general router status and statistics.
// Request params:
//
//	{
//	 "i2p.router.uptime": null,
//	 "i2p.router.version": null,
//	 "i2p.router.net.tunnels.participating": null,
//	 "i2p.router.netdb.knownpeers": null
//	}
//
// Response:
//
//	{
//	 "i2p.router.uptime": 3600000,
//	 "i2p.router.version": "0.1.0-go",
//	 "i2p.router.net.tunnels.participating": 10,
//	 "i2p.router.netdb.knownpeers": 150,
//	 "i2p.router.net.tunnels.inbound": 5,
//	 "i2p.router.net.tunnels.outbound": 5
//	}
//
// The request specifies which statistics are desired.
// Any field with a null value will be populated in the response.
type RouterInfoHandler struct {
	stats RouterStatsProvider
}

// NewRouterInfoHandler creates a new RouterInfo handler.
// Parameters:
// - stats: Statistics provider for router information
func NewRouterInfoHandler(stats RouterStatsProvider) *RouterInfoHandler {
	return &RouterInfoHandler{
		stats: stats,
	}
}

// Handle processes the RouterInfo request.
// Returns router statistics for requested fields.
// buildAvailableFields constructs a map of all available RouterInfo fields and their current values.
func (h *RouterInfoHandler) buildAvailableFields() map[string]interface{} {
	routerStats := h.stats.GetRouterInfo()
	bandwidthStats := h.stats.GetBandwidthStats()

	fields := map[string]interface{}{
		"i2p.router.uptime":                               routerStats.Uptime,
		"i2p.router.version":                              routerStats.Version,
		"i2p.router.status":                               routerStats.Status,
		"i2p.router.net.tunnels.participating":            routerStats.ParticipatingTunnels,
		"i2p.router.netdb.knownpeers":                     routerStats.KnownPeers,
		"i2p.router.netdb.activepeers":                    routerStats.ActivePeersCount,
		"i2p.router.netdb.fastpeers":                      routerStats.FastPeersCount,
		"i2p.router.netdb.highcapacitypeers":              routerStats.HighCapacityPeersCount,
		"i2p.router.netdb.routerinfo.accepted":            routerStats.RouterInfoAcceptCount,
		"i2p.router.netdb.routerinfo.rejected":            routerStats.RouterInfoRejectCount,
		"i2p.router.netdb.routerinfo.rejected.datatype":   routerStats.RouterInfoRejectDataTypeCount,
		"i2p.router.netdb.routerinfo.rejected.parse":      routerStats.RouterInfoRejectParseCount,
		"i2p.router.netdb.routerinfo.rejected.validation": routerStats.RouterInfoRejectValidationCount,
		"i2p.router.netdb.routerinfo.rejected.admission":  routerStats.RouterInfoRejectAdmissionCount,
		"i2p.router.netdb.routerinfo.persist_deferred":    routerStats.RouterInfoPersistDeferredCount,
		"i2p.router.netdb.routerinfo.persist_pending":     routerStats.RouterInfoPersistPendingCount,
		"i2p.router.netdb.isreseeding":                    routerStats.IsReseeding,
		"i2p.router.net.tunnels.inbound":                  routerStats.InboundTunnels,
		"i2p.router.net.tunnels.outbound":                 routerStats.OutboundTunnels,
		"i2p.router.net.status":                           h.stats.GetNetworkStatus(),
		"i2p.router.net.bw.inbound.1s":                    bandwidthStats.InboundRate1s,
		"i2p.router.net.bw.inbound.15s":                   bandwidthStats.InboundRate,
		"i2p.router.net.bw.outbound.1s":                   bandwidthStats.OutboundRate1s,
		"i2p.router.net.bw.outbound.15s":                  bandwidthStats.OutboundRate,
	}

	// Add local router identity hash (non-standard I2PControl extension for i2ptui)
	// Returns the base64-encoded router hash for self-identification
	if localHash, err := h.stats.GetLocalRouterIdentityHash(); err == nil {
		fields["i2p.router.hash"] = localHash
	} else {
		log.WithField("reason", err.Error()).Debug("i2pcontrol: failed to get local router identity hash")
	}

	return fields
}

// selectRequestedOrDefaultFields returns the requested fields from available fields,
// or a set of default fields if no specific fields were requested or none matched.
func selectRequestedOrDefaultFields(req, availableFields map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{})

	if len(req) > 0 {
		for field := range req {
			if value, exists := availableFields[field]; exists {
				result[field] = value
			}
		}
	}

	if len(result) == 0 {
		result["i2p.router.uptime"] = availableFields["i2p.router.uptime"]
		result["i2p.router.version"] = availableFields["i2p.router.version"]
		result["i2p.router.net.tunnels.participating"] = availableFields["i2p.router.net.tunnels.participating"]
		result["i2p.router.netdb.knownpeers"] = availableFields["i2p.router.netdb.knownpeers"]
		result["i2p.router.netdb.routerinfo.accepted"] = availableFields["i2p.router.netdb.routerinfo.accepted"]
		result["i2p.router.netdb.routerinfo.rejected"] = availableFields["i2p.router.netdb.routerinfo.rejected"]
		result["i2p.router.netdb.routerinfo.persist_pending"] = availableFields["i2p.router.netdb.routerinfo.persist_pending"]
		result["i2p.router.net.status"] = availableFields["i2p.router.net.status"]
	}

	return result
}

// Handle processes an I2PControl RouterInfo RPC request, returning the requested or default router information fields.
func (h *RouterInfoHandler) Handle(ctx context.Context, params json.RawMessage) (interface{}, error) {
	var req map[string]interface{}
	if err := decodeParams("RouterInfo", params, &req); err != nil {
		return nil, err
	}

	availableFields := h.buildAvailableFields()
	result := selectRequestedOrDefaultFields(req, availableFields)

	return result, nil
}

// networkStatusString maps an I2PControl numeric status code to the human-readable
// status name used in the i2p.router.status RouterInfo field. The codes and their
// names are owned by lib/i2pcontrol/netstatus, so this is a thin delegation
// rather than a second mapping to keep in step.
func networkStatusString(code int) string {
	return netstatus.Name(code)
}

// RouterManagerHandler implements the RouterManager RPC method.
// Provides router control operations (shutdown, restart, reseed).
// Request params:
//
//	{
//	 "Shutdown": null,
//	 "Reseed": null
//	}
//
// Response:
//
//	{
//	 "Shutdown": null,
//	 "Reseed": null
//	}
//
// Note: Restart performs a stop; the process supervisor is expected to restart the process.
// Shutdown will stop the router gracefully.
type RouterManagerHandler struct {
	// RouterControl provides control operations
	RouterControl interface {
		// Stop initiates graceful router shutdown
		Stop()
		// ReseedWithContext triggers a manual NetDB reseed operation with
		// cancellation support
		ReseedWithContext(context.Context) error
	}
	// ctx is the server context used to signal cancellation to handler goroutines.
	ctx context.Context
	// wg tracks handler goroutines so the server can wait for them on shutdown.
	//
	// Router-stop goroutines must NEVER be registered on this WaitGroup: they
	// call RouterControl.Stop(), which re-enters Server.Stop() through the
	// router's subsystem teardown. A goroutine counted by s.wg waiting for
	// s.wg.Wait() is a self-join deadlock, and Server.Stop()'s sync.Once then
	// strands every later Stop() call. Those goroutines are tracked by
	// routerStopWg instead, which the server deliberately does not join.
	wg *sync.WaitGroup
	// routerStopWg tracks the goroutines that drive RouterControl.Stop().
	// It exists so the handler can observe its own in-flight stop operations
	// (tests, and idempotency accounting) without participating in the
	// server's shutdown barrier.
	routerStopWg sync.WaitGroup

	reseedMu        sync.Mutex
	reseedRunning   bool
	reseedStatus    string
	reseedLastError string
	reseedStartedAt time.Time
	reseedEndedAt   time.Time
}

// NewRouterManagerHandler creates a new RouterManager handler.
// Parameters:
// - ctx: server context for cancellation propagation to handler goroutines
// - wg: WaitGroup to track handler goroutines for clean shutdown
// - control: Router control interface (typically the Router itself)
func NewRouterManagerHandler(ctx context.Context, wg *sync.WaitGroup, control interface {
	Stop()
	ReseedWithContext(context.Context) error
},
) *RouterManagerHandler {
	return &RouterManagerHandler{
		RouterControl: control,
		ctx:           ctx,
		wg:            wg,
		reseedStatus:  "idle",
	}
}

// Handle processes the RouterManager request.
// Executes requested control operations.
func (h *RouterManagerHandler) Handle(ctx context.Context, params json.RawMessage) (interface{}, error) {
	var req map[string]interface{}
	if err := decodeParams("RouterManager", params, &req); err != nil {
		return nil, err
	}

	result := make(map[string]interface{})
	h.handleShutdown(req, result)
	h.handleShutdownGraceful(req, result)
	h.handleRestart(req, result)
	h.handleRestartGraceful(req, result)
	h.handleReseed(req, result)
	h.handleReseedStatus(req, result)
	h.handleFindUpdates(req, result)
	h.handleUpdate(req, result)

	if len(result) == 0 {
		return nil, NewRPCErrorWithData(ErrCodeInvalidParams, "no operations specified", "specify at least one operation")
	}

	return result, nil
}

// handleShutdown initiates a graceful router shutdown if requested.
// The shutdown runs asynchronously — the response confirms the request was accepted,
// not that shutdown completed. The client connection may be closed before Stop() finishes.
// The shutdown observes server context cancellation.
func (h *RouterManagerHandler) handleShutdown(req, result map[string]interface{}) {
	h.handleStopOperation(
		req,
		result,
		"Shutdown",
		"Shutdown requested via I2PControl",
		"Router shutdown completed via I2PControl",
	)
}

// handleRestart performs a graceful shutdown for supervisor-managed restart if requested.
// Like handleShutdown, the response confirms the request was accepted, not completion.
// The restart observes server context cancellation.
func (h *RouterManagerHandler) handleRestart(req, result map[string]interface{}) {
	h.handleStopOperation(
		req,
		result,
		"Restart",
		"Restart requested via I2PControl (performing shutdown for supervisor restart)",
		"Router restart/stop completed via I2PControl",
	)
}

// handleStopOperation is a generic handler for shutdown and restart operations.
// Both Shutdown and Restart call RouterControl.Stop() with different logging.
// Merged handleShutdown and handleRestart into single operation.
func (h *RouterManagerHandler) handleStopOperation(req, result map[string]interface{}, opKey, startMsg, completeMsg string) {
	if _, ok := req[opKey]; !ok {
		return
	}

	if h.RouterControl == nil {
		log.WithFields(logger.Fields{"at": opKey}).Warnf("%s requested but RouterControl is nil", opKey)
		result[opKey] = "error: router control not available"
		return
	}

	// Tracked on routerStopWg, NOT on h.wg: RouterControl.Stop() shuts the
	// I2PControl server down as part of the router's subsystem teardown, and
	// Server.Stop() waits for everything registered on the server WaitGroup.
	// Registering here would make this goroutine wait for itself.
	h.routerStopWg.Add(1)
	safeGo(opKey, func() {
		defer h.routerStopWg.Done()
		select {
		case <-h.ctx.Done():
			log.WithFields(logger.Fields{"at": opKey}).Infof("%s cancelled before execution", opKey)
			return
		default:
		}
		log.WithFields(logger.Fields{"at": opKey}).Info(startMsg)
		h.RouterControl.Stop()
		log.WithFields(logger.Fields{"at": opKey}).Info(completeMsg)
	})
	result[opKey] = nil
}

// handleReseed triggers a manual NetDB reseed operation if requested.
// Reseed is bounded by a 2-minute timeout to prevent hung network operations
// from blocking server shutdown.
func (h *RouterManagerHandler) handleReseed(req, result map[string]interface{}) {
	if _, ok := req["Reseed"]; !ok {
		return
	}

	if !h.validateRouterControlForReseed(result) {
		result["Reseed"] = map[string]interface{}{"status": "rejected", "error": "router control not available"}
		return
	}

	if !h.tryBeginReseed() {
		result["Reseed"] = map[string]interface{}{"status": "running"}
		return
	}

	h.executeReseedAsync()
	result["Reseed"] = map[string]interface{}{"status": "accepted"}
}

func (h *RouterManagerHandler) handleReseedStatus(req, result map[string]interface{}) {
	if _, ok := req["ReseedStatus"]; !ok {
		return
	}
	result["ReseedStatus"] = h.snapshotReseedState()
}

// validateRouterControlForReseed checks if RouterControl is available for reseed.
func (h *RouterManagerHandler) validateRouterControlForReseed(result map[string]interface{}) bool {
	if h.RouterControl != nil {
		return true
	}
	log.WithFields(logger.Fields{"at": "handleReseed"}).Warn("Reseed requested but RouterControl is nil")
	return false
}

func (h *RouterManagerHandler) tryBeginReseed() bool {
	h.reseedMu.Lock()
	defer h.reseedMu.Unlock()
	if h.reseedRunning {
		return false
	}
	h.reseedRunning = true
	h.reseedStatus = "running"
	h.reseedLastError = ""
	h.reseedStartedAt = time.Now().UTC()
	h.reseedEndedAt = time.Time{}
	return true
}

func (h *RouterManagerHandler) finishReseed(status string, err error) {
	h.reseedMu.Lock()
	defer h.reseedMu.Unlock()
	h.reseedRunning = false
	h.reseedStatus = status
	h.reseedEndedAt = time.Now().UTC()
	if err != nil {
		h.reseedLastError = err.Error()
	}
}

func (h *RouterManagerHandler) snapshotReseedState() map[string]interface{} {
	h.reseedMu.Lock()
	defer h.reseedMu.Unlock()

	state := map[string]interface{}{
		"status":  h.reseedStatus,
		"running": h.reseedRunning,
	}
	if !h.reseedStartedAt.IsZero() {
		state["started_at"] = h.reseedStartedAt.Format(time.RFC3339)
	}
	if !h.reseedEndedAt.IsZero() {
		state["ended_at"] = h.reseedEndedAt.Format(time.RFC3339)
	}
	if h.reseedLastError != "" {
		state["error"] = h.reseedLastError
	}
	return state
}

// executeReseedAsync executes a reseed operation asynchronously with timeout.
func (h *RouterManagerHandler) executeReseedAsync() {
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		// A panic in the reseed must still clear reseedRunning, or the handler
		// would report a reseed as perpetually in flight. Recover, record the
		// failure, and let the goroutine end.
		defer func() {
			if r := recover(); r != nil {
				log.WithFields(logger.Fields{"at": "handleReseed"}).WithField("panic", r).
					Error("recovered from panic in I2PControl reseed goroutine")
				h.finishReseed("failed", fmt.Errorf("panic during reseed: %v", r))
			}
		}()

		reseedCtx, cancel := context.WithTimeout(h.ctx, 2*time.Minute)
		defer cancel()

		log.WithFields(logger.Fields{"at": "handleReseed"}).Info("Reseed requested via I2PControl")

		status, err := h.runReseedWithTimeout(reseedCtx)
		h.finishReseed(status, err)
	}()
}

// runReseedWithTimeout runs the reseed operation with timeout handling.
func (h *RouterManagerHandler) runReseedWithTimeout(reseedCtx context.Context) (string, error) {
	err := h.invokeReseed(reseedCtx)
	if err != nil {
		if reseedCtx.Err() == context.DeadlineExceeded {
			h.logReseedTimeout(reseedCtx)
			return "failed", err
		}
		h.logReseedCompletion(err)
		return "failed", err
	}
	h.logReseedCompletion(nil)
	return "completed", nil
}

// invokeReseed executes reseed using the context-aware control path.
func (h *RouterManagerHandler) invokeReseed(reseedCtx context.Context) error {
	return h.RouterControl.ReseedWithContext(reseedCtx)
}

// logReseedCompletion logs the result of a completed reseed operation.
func (h *RouterManagerHandler) logReseedCompletion(err error) {
	if err != nil {
		log.WithError(err).Error("Reseed via I2PControl failed")
	}
}

// logReseedTimeout logs reseed timeout or cancellation.
func (h *RouterManagerHandler) logReseedTimeout(reseedCtx context.Context) {
	if reseedCtx.Err() == context.DeadlineExceeded {
		log.WithFields(logger.Fields{"at": "handleReseed"}).Warn("Reseed via I2PControl timed out after 2 minutes")
	} else {
		log.WithFields(logger.Fields{"at": "handleReseed"}).Info("Reseed via I2PControl cancelled")
	}
}

// handleShutdownGraceful is the spec-compliant alias for a graceful shutdown.
// Java I2P delays the shutdown by ~11 minutes; go-i2p uses a configurable
// drain delay (i2pcontrol.graceful_stop_delay, default 0) and then calls Stop().
// Set i2pcontrol.graceful_stop_delay to e.g. "11m" to approximate Java I2P behaviour.
// The shutdown observes server context cancellation.
func (h *RouterManagerHandler) handleShutdownGraceful(req, result map[string]interface{}) {
	h.handleGracefulStop(req, result, "ShutdownGraceful")
}

// handleGracefulStop provides common logic for ShutdownGraceful and RestartGraceful operations.
// It checks for the requested operation, validates RouterControl, waits for the configured drain delay,
// and then initiates the router stop. All operations respect context cancellation.
func (h *RouterManagerHandler) handleGracefulStop(req, result map[string]interface{}, operation string) {
	if _, ok := req[operation]; !ok {
		return
	}

	if !h.validateRouterControl(result, operation) {
		return
	}

	// Read the drain delay here, on the request goroutine, rather than inside
	// the dispatch goroutine below. The goroutine outlives Server.Stop() by
	// design (it must not be joined or we re-create the I2P-003 self-join), so
	// any global-config read it performed could race a concurrent settings
	// write long after this request finished.
	delay := h.drainDelay(operation)

	// Same self-join hazard as handleStopOperation: executeGracefulStop calls
	// RouterControl.Stop(), so it must not be counted on the server WaitGroup.
	h.routerStopWg.Add(1)
	safeGo("handleGracefulStop", func() {
		defer h.routerStopWg.Done()
		h.executeGracefulStop(operation, delay)
	})
	result[operation] = nil
}

// validateRouterControl checks if RouterControl is available and sets error result if not.
// Returns true if validation passes, false otherwise.
func (h *RouterManagerHandler) validateRouterControl(result map[string]interface{}, operation string) bool {
	if h.RouterControl != nil {
		return true
	}
	log.WithFields(logger.Fields{"at": fmt.Sprintf("handle%s", operation)}).Warn(fmt.Sprintf("%s requested but RouterControl is nil", operation))
	result[operation] = "error: router control not available"
	return false
}

// executeGracefulStop performs the actual graceful stop sequence:
// 1. Check for context cancellation
// 2. Wait for the drain delay captured at dispatch time (if > 0)
// 3. Call RouterControl.Stop()
func (h *RouterManagerHandler) executeGracefulStop(operation string, delay time.Duration) {
	if h.contextCancelled(operation, "before execution") {
		return
	}

	log.WithFields(logger.Fields{"at": fmt.Sprintf("handle%s", operation)}).Info(fmt.Sprintf("%s requested via I2PControl", operation))

	if !h.waitForDrainDelay(operation, delay) {
		return
	}

	h.RouterControl.Stop()
}

// contextCancelled checks if the handler context is cancelled and logs if so.
// Returns true if context is cancelled, false otherwise.
func (h *RouterManagerHandler) contextCancelled(operation, stage string) bool {
	select {
	case <-h.ctx.Done():
		log.WithFields(logger.Fields{"at": fmt.Sprintf("handle%s", operation)}).Info(fmt.Sprintf("%s cancelled %s", operation, stage))
		return true
	default:
		return false
	}
}

// drainDelay reads the configured graceful stop delay. Call it from the request
// goroutine, not from the dispatched stop goroutine: viper's global instance is
// not safe for concurrent read/write and the stop goroutine intentionally
// outlives Server.Stop().
func (h *RouterManagerHandler) drainDelay(operation string) time.Duration {
	delay := viper.GetDuration("i2pcontrol.graceful_stop_delay")
	if delay < 0 {
		log.WithFields(logger.Fields{"at": fmt.Sprintf("handle%s", operation), "delay": delay}).
			Warn("negative graceful stop delay configured, ignoring")
		return 0
	}
	return delay
}

// waitForDrainDelay waits for the graceful stop delay captured at dispatch time.
// Returns true if delay completed normally, false if context was cancelled.
func (h *RouterManagerHandler) waitForDrainDelay(operation string, delay time.Duration) bool {
	if delay <= 0 {
		return true
	}

	log.WithFields(logger.Fields{"delay": delay}).Info(fmt.Sprintf("%s: waiting for participating tunnels to drain", operation))
	select {
	case <-time.After(delay):
		return true
	case <-h.ctx.Done():
		log.WithFields(logger.Fields{"at": fmt.Sprintf("handle%s", operation)}).Info(fmt.Sprintf("%s cancelled during drain delay", operation))
		return false
	}
}

// handleRestartGraceful is the spec-compliant alias for a graceful restart.
// Like handleShutdownGraceful, go-i2p waits for the configurable drain delay
// (i2pcontrol.graceful_stop_delay, default 0) and then calls Stop().
// The external process supervisor is responsible for restarting the process.
// The restart observes server context cancellation.
func (h *RouterManagerHandler) handleRestartGraceful(req, result map[string]interface{}) {
	h.handleGracefulStop(req, result, "RestartGraceful")
}

// handleFindUpdates responds to the FindUpdates RouterManager operation.
// go-i2p does not have an auto-update mechanism, so this always returns false.
// Returning a valid bool prevents clients (go-i2pcontrol) from panicking on
// the type assertion retpre["FindUpdates"].(bool).
func (h *RouterManagerHandler) handleFindUpdates(req, result map[string]interface{}) {
	if _, ok := req["FindUpdates"]; ok {
		// No update mechanism in go-i2p; return false (no updates available).
		result["FindUpdates"] = false
	}
}

// handleUpdate responds to the Update RouterManager operation.
// go-i2p does not support in-process updates; the operation is acknowledged
// per the spec (null result) but no action is taken.
func (h *RouterManagerHandler) handleUpdate(req, result map[string]interface{}) {
	if _, ok := req["Update"]; ok {
		result["Update"] = nil
	}
}

// NetworkSettingHandler implements the NetworkSetting RPC method.
// Supports both reading and writing router network configuration.
// Writable settings (pass a non-null value to change):
// - "i2p.router.net.ntcp.port" → transport.ntcp2_port (restart required)
// - "i2p.router.net.ntcp.hostname" → transport.ntcp2_hostname (restart required)
// - "i2p.router.bandwidth.in" → router.max_bandwidth (live update)
// - "i2p.router.bandwidth.out" → router.max_bandwidth (live update)
// Pass null as the value to read the current setting without changing it.
type NetworkSettingHandler struct {
	stats RouterStatsProvider
}

// ClientServicesInfoHandler implements the ClientServicesInfo RPC method.
// It reports client-service availability using i2pd-compatible keys.
type ClientServicesInfoHandler struct{}

// NewClientServicesInfoHandler creates a new ClientServicesInfo handler.
func NewClientServicesInfoHandler() *ClientServicesInfoHandler {
	return &ClientServicesInfoHandler{}
}

// Handle processes ClientServicesInfo requests.
// Request params are field selectors; response includes matching fields only.
func (h *ClientServicesInfoHandler) Handle(ctx context.Context, params json.RawMessage) (interface{}, error) {
	var req map[string]interface{}
	if err := decodeParams("ClientServicesInfo", params, &req); err != nil {
		return nil, err
	}

	available := map[string]interface{}{
		"I2PTunnel": map[string]interface{}{
			"client": map[string]interface{}{},
			"server": map[string]interface{}{},
		},
		"HTTPProxy": map[string]interface{}{"enabled": false},
		"SOCKS":     map[string]interface{}{"enabled": false},
		"SAM":       map[string]interface{}{"enabled": false},
		"BOB":       map[string]interface{}{"enabled": false},
		"I2CP":      map[string]interface{}{"enabled": viper.GetBool("i2cp.enabled")},
	}

	result := make(map[string]interface{})
	if len(req) == 0 {
		for k, v := range available {
			result[k] = v
		}
		return result, nil
	}

	for key := range req {
		if value, ok := available[key]; ok {
			result[key] = value
		}
	}

	return result, nil
}

// NewNetworkSettingHandler creates a new NetworkSetting handler.
// Parameters:
// - stats: Router statistics provider for accessing network configuration
func NewNetworkSettingHandler(stats RouterStatsProvider) *NetworkSettingHandler {
	return &NetworkSettingHandler{
		stats: stats,
	}
}

// Handle processes the NetworkSetting request.
// Returns requested configuration values.
// Handle processes a NetworkSetting request and returns the requested configuration values.
// Returns network settings from the router configuration, or an error if parsing fails.
func (h *NetworkSettingHandler) Handle(ctx context.Context, params json.RawMessage) (interface{}, error) {
	var req map[string]interface{}
	if err := decodeParams("NetworkSetting", params, &req); err != nil {
		return nil, err
	}

	netConfig := h.stats.GetNetworkConfig()
	availableSettings := h.buildAvailableSettings(netConfig)

	// If specific settings requested, return only those
	if len(req) > 0 {
		return h.processRequestedSettings(req, availableSettings)
	}

	// If no settings requested, return common settings
	return h.buildDefaultSettings(netConfig), nil
}

// buildAvailableSettings creates a map of all available network settings with their current values.
// Includes both the go-i2p native keys and the Java I2P spec aliases so that
// the go-i2pcontrol client library (and i2ptui) can read them without panicking.
// NC-4: all values are returned as strings per the I2PControl spec.
// NC-7: i2p.router.net.ntcp.autoip is read from transport.ntcp2_autoip config (default true).
func (h *NetworkSettingHandler) buildAvailableSettings(netConfig NetworkConfig) map[string]interface{} {
	// NC-7: read autoip from config; default true (auto-detect external IP address).
	ntcpAutoIP := true
	if viper.IsSet("transport.ntcp2_autoip") {
		ntcpAutoIP = viper.GetBool("transport.ntcp2_autoip")
	}
	upnpEnabled := viper.GetBool("router.upnp_enabled")

	return map[string]interface{}{
		// NTCP2 transport settings — NC-4: all values as strings per spec.
		"i2p.router.net.ntcp.port":     fmt.Sprintf("%d", netConfig.NTCP2Port),
		"i2p.router.net.ntcp.hostname": netConfig.NTCP2Hostname,
		"i2p.router.net.ntcp.autoip":   fmt.Sprintf("%t", ntcpAutoIP),

		// SSU2 (UDP) transport settings
		"i2p.router.net.ssu2.port":     fmt.Sprintf("%d", netConfig.SSU2Port),
		"i2p.router.net.ssu2.hostname": netConfig.SSU2Hostname,
		// Alias: some clients use "i2p.router.net.ssu.port" for SSU2
		"i2p.router.net.ssu.port": fmt.Sprintf("%d", netConfig.SSU2Port),

		// Bandwidth limits — NC-4: returned as strings per spec.
		"i2p.router.bandwidth.in":  fmt.Sprintf("%d", netConfig.BandwidthLimitIn),
		"i2p.router.bandwidth.out": fmt.Sprintf("%d", netConfig.BandwidthLimitOut),
		"i2p.router.net.bw.in":     fmt.Sprintf("%d", netConfig.BandwidthLimitIn),
		"i2p.router.net.bw.out":    fmt.Sprintf("%d", netConfig.BandwidthLimitOut),

		// Bandwidth share percentage (0–100).
		"i2p.router.net.bw.share": fmt.Sprintf("%d", netConfig.SharePercentage),

		// UPnP — NC-4: returned as string "true"/"false" per spec.
		"i2p.router.net.upnp":     fmt.Sprintf("%t", upnpEnabled),
		"i2p.router.upnp.enabled": fmt.Sprintf("%t", upnpEnabled),
	}
}

// processRequestedSettings processes a map of requested settings and returns their values.
// Read operations (null value) return the current setting value.
// Write operations (non-null value) persist the change via Viper and return the new value.
// Settings that require a restart are flagged with "RestartNeeded".
func (h *NetworkSettingHandler) processRequestedSettings(req, availableSettings map[string]interface{}) (map[string]interface{}, error) {
	result := make(map[string]interface{})

	for setting := range req {
		if _, exists := availableSettings[setting]; !exists {
			result[setting] = nil
			continue
		}
		if req[setting] == nil {
			result[setting] = availableSettings[setting]
			continue
		}
		if err := h.applySettingChange(setting, req[setting], result); err != nil {
			return nil, err
		}
	}

	return result, nil
}

// settingViperKey maps an I2PControl setting name to its Viper config key.
// Returns empty string if the setting is not writable.
var settingViperKey = map[string]string{
	"i2p.router.net.ntcp.port":     "transport.ntcp2_port",
	"i2p.router.net.ntcp.hostname": "transport.ntcp2_hostname",
	"i2p.router.bandwidth.in":      "router.max_bandwidth_in",
	"i2p.router.bandwidth.out":     "router.max_bandwidth_out",
	"i2p.router.net.bw.in":         "router.max_bandwidth_in",
	"i2p.router.net.bw.out":        "router.max_bandwidth_out",
	"i2p.router.net.bw.share":      "router.share_percentage",
	"i2p.router.net.ssu2.port":     "transport.ssu2_port",
	"i2p.router.net.ssu.port":      "transport.ssu2_port",
	"i2p.router.net.upnp":          "router.upnp_enabled",
	"i2p.router.upnp.enabled":      "router.upnp_enabled",
}

// restartRequiredSettings is the set of settings whose changes require a router restart.
var restartRequiredSettings = map[string]bool{
	"i2p.router.net.ntcp.port":     true,
	"i2p.router.net.ntcp.hostname": true,
	"i2p.router.net.ssu2.port":     true,
	"i2p.router.net.ssu.port":      true,
}

// applySettingChange persists a single setting change via Viper.
// Returns an error if the setting is not writable or the value type is invalid.
func (h *NetworkSettingHandler) applySettingChange(setting string, value interface{}, result map[string]interface{}) error {
	viperKey, ok := settingViperKey[setting]
	if !ok {
		return NewRPCErrorWithData(ErrCodeNotImpl, "setting is read-only", fmt.Sprintf("cannot modify %s", setting))
	}

	normalized, err := normalizeSettingValue(setting, value)
	if err != nil {
		return NewRPCErrorWithData(ErrCodeInvalidParams, "invalid setting value", err.Error())
	}

	viper.Set(viperKey, normalized)
	if err := viper.WriteConfig(); err != nil {
		log.WithFields(map[string]interface{}{
			"at":      "applySettingChange",
			"setting": setting,
			"error":   err.Error(),
		}).Warn("setting changed in memory but failed to persist to config file")
	}

	// NC-4: return value as string per spec.
	result[setting] = fmt.Sprintf("%v", normalized)
	if restartRequiredSettings[setting] {
		result["RestartNeeded"] = true
	}
	result["SettingsSaved"] = true
	return nil
}

// normalizeSettingValue validates the type and range of a setting value before
// coerceAndValidateInt coerces value to an integer and validates it is within [min, max].
// Returns the validated integer or an error with the given setting name for context.
func coerceAndValidateInt(setting string, value interface{}, min, max int) (interface{}, error) {
	v, err := coerceInt(value)
	if err != nil {
		return nil, oops.Errorf("%s must be an integer: %w", setting, err)
	}
	if v < min || v > max {
		return nil, oops.Errorf("%s must be in [%d,%d], got %d", setting, min, max, v)
	}
	return v, nil
}

// validatePortSetting coerces value to an integer and validates it as a valid
// TCP/UDP port number in the range [1, 65535].
func validatePortSetting(setting string, value interface{}) (interface{}, error) {
	return coerceAndValidateInt(setting, value, 1, 65535)
}

// validateHostnameSetting checks that value is a string containing a valid
// hostname.
func validateHostnameSetting(setting string, value interface{}) (interface{}, error) {
	host, ok := value.(string)
	if !ok {
		return nil, oops.Errorf("%s must be a string, got %T", setting, value)
	}
	if err := validateHostname(host); err != nil {
		return nil, err
	}
	return host, nil
}

// validateBandwidthSetting coerces value to a non-negative integer bandwidth.
func validateBandwidthSetting(setting string, value interface{}) (interface{}, error) {
	return coerceAndValidateInt(setting, value, 0, 2147483647) // max int32
}

// validateSharePercentage validates the bandwidth share percentage (0–100).
func validateSharePercentage(setting string, value interface{}) (interface{}, error) {
	return coerceAndValidateInt(setting, value, 0, 100)
}

// validateBoolSetting coerces value to a boolean.
func validateBoolSetting(setting string, value interface{}) (interface{}, error) {
	switch v := value.(type) {
	case bool:
		return v, nil
	case string:
		switch v {
		case "true", "1", "yes":
			return true, nil
		case "false", "0", "no":
			return false, nil
		}
		return nil, oops.Errorf("%s must be a boolean, got %q", setting, v)
	case float64:
		return v != 0, nil
	default:
		return nil, oops.Errorf("%s must be a boolean, got %T", setting, value)
	}
}

// it is written through viper. JSON numbers decode as float64; integers are
// rounded-trip validated to catch non-integer payloads ("3.5", "abc").
// Returns the canonical Go value (e.g. int for ports) on success.
func normalizeSettingValue(setting string, value interface{}) (interface{}, error) {
	switch setting {
	case "i2p.router.net.ntcp.port", "i2p.router.net.ssu2.port", "i2p.router.net.ssu.port":
		return validatePortSetting(setting, value)
	case "i2p.router.net.ntcp.hostname":
		return validateHostnameSetting(setting, value)
	case "i2p.router.bandwidth.in", "i2p.router.bandwidth.out",
		"i2p.router.net.bw.in", "i2p.router.net.bw.out":
		return validateBandwidthSetting(setting, value)
	case "i2p.router.net.bw.share":
		return validateSharePercentage(setting, value)
	case "i2p.router.net.upnp", "i2p.router.upnp.enabled":
		return validateBoolSetting(setting, value)
	default:
		// Future-proof: unknown keys fall through unchanged.
		return value, nil
	}
}

// coerceInt converts a JSON-decoded value into a Go int. JSON numbers decode
// as float64 by default; this helper rejects non-integer floats.
func coerceInt(value interface{}) (int, error) {
	switch v := value.(type) {
	case int:
		return v, nil
	case int64:
		return int(v), nil
	case float64:
		if v != float64(int(v)) {
			return 0, oops.Errorf("value %v is not an integer", v)
		}
		return int(v), nil
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, err
		}
		return int(n), nil
	default:
		return 0, oops.Errorf("unsupported type %T", value)
	}
}

// validateHostname accepts IP literals, DNS hostnames, and the empty string
// (interpreted by the transport as "bind-all"). It rejects overly long inputs
// and characters that are invalid in DNS labels.
func validateHostname(host string) error {
	if host == "" {
		return nil
	}
	if len(host) > maxHostnameLength {
		return oops.Errorf("hostname exceeds %d bytes", maxHostnameLength)
	}
	if ip := net.ParseIP(host); ip != nil {
		return nil
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '.':
		default:
			return oops.Errorf("hostname contains invalid character %q", r)
		}
	}
	return nil
}

// buildDefaultSettings returns a map containing the most commonly requested network settings.
// Includes the Java I2P spec keys (i2p.router.net.bw.*) alongside the go-i2p
// native keys so that the TUI and go-i2pcontrol library see populated values.
// NC-4: all values are returned as strings per the I2PControl spec.
func (h *NetworkSettingHandler) buildDefaultSettings(netConfig NetworkConfig) map[string]interface{} {
	return map[string]interface{}{
		"i2p.router.net.ntcp.port":     fmt.Sprintf("%d", netConfig.NTCP2Port),
		"i2p.router.net.ntcp.hostname": netConfig.NTCP2Hostname,
		"i2p.router.bandwidth.in":      fmt.Sprintf("%d", netConfig.BandwidthLimitIn),
		"i2p.router.bandwidth.out":     fmt.Sprintf("%d", netConfig.BandwidthLimitOut),
		"i2p.router.net.bw.in":         fmt.Sprintf("%d", netConfig.BandwidthLimitIn),
		"i2p.router.net.bw.out":        fmt.Sprintf("%d", netConfig.BandwidthLimitOut),
		"i2p.router.net.bw.share":      fmt.Sprintf("%d", netConfig.SharePercentage),
		"i2p.router.net.ssu2.port":     fmt.Sprintf("%d", netConfig.SSU2Port),
		"i2p.router.net.upnp":          fmt.Sprintf("%t", viper.GetBool("router.upnp_enabled")),
	}
}

// I2PControlHandler implements the I2PControl RPC method.
// Manages I2PControl server settings (password, port, address).
// Request params:
//
//	{
//	 "i2pcontrol.password": "new_password"
//	}
//
// Response:
//
//	{
//	 "i2pcontrol.password": null,
//	 "SettingsSaved": true
//	}
//
// Note: Only password changes are implemented initially.
// Port and address changes would require server restart and are deferred.
type I2PControlHandler struct {
	authManager interface {
		// ChangePassword updates password and revokes all tokens
		ChangePassword(newPassword string) int
	}
	// config holds a reference to the I2PControl configuration so that
	// password changes are persisted to the config struct (not just in-memory auth state).
	config *config.I2PControlConfig
}

// NewI2PControlHandler creates a new I2PControl handler.
// Parameters:
// - authManager: Authentication manager for password changes
// - cfg: I2PControl config for persisting password changes
func NewI2PControlHandler(authManager interface{ ChangePassword(string) int }, cfg *config.I2PControlConfig) *I2PControlHandler {
	return &I2PControlHandler{
		authManager: authManager,
		config:      cfg,
	}
}

// Handle processes the I2PControl request.
// Handles password, port, and address changes. Port and address changes are
// persisted but require a restart to take effect.
func (h *I2PControlHandler) Handle(ctx context.Context, params json.RawMessage) (interface{}, error) {
	var req map[string]interface{}
	if err := json.Unmarshal(params, &req); err != nil {
		return nil, NewRPCErrorWithData(ErrCodeInvalidParams, "invalid I2PControl parameters", err.Error())
	}

	result := make(map[string]interface{})
	settingsSaved := false

	if err := handlePasswordChange(h.authManager, h.config, req, result, &settingsSaved); err != nil {
		return nil, err
	}

	h.handlePortSetting(req, result, &settingsSaved)
	h.handleAddressSetting(req, result, &settingsSaved)

	if err := persistRestartRequiredSettings(req); err != nil {
		return nil, err
	}

	return buildResultWithSettingsSaved(result, settingsSaved)
}

// handlePortSetting processes i2pcontrol.port: null = read current, non-null = write (restart required).
func (h *I2PControlHandler) handlePortSetting(req, result map[string]interface{}, settingsSaved *bool) {
	val, ok := req["i2pcontrol.port"]
	if !ok {
		return
	}

	if val == nil {
		result["i2pcontrol.port"] = viper.GetInt("i2pcontrol.port")
	} else {
		*settingsSaved = true
		result["RestartNeeded"] = true
		result["i2pcontrol.port"] = val
	}
}

// handleAddressSetting processes i2pcontrol.address: null = read current, non-null = write (restart required).
func (h *I2PControlHandler) handleAddressSetting(req, result map[string]interface{}, settingsSaved *bool) {
	val, ok := req["i2pcontrol.address"]
	if !ok {
		return
	}

	if val == nil {
		result["i2pcontrol.address"] = viper.GetString("i2pcontrol.address")
	} else {
		*settingsSaved = true
		result["RestartNeeded"] = true
		result["i2pcontrol.address"] = val
	}
}

// handlePasswordChange processes password change requests from the I2PControl API.
// Updates the auth manager, persists the new password to the config struct,
// and sets the settingsSaved flag on success.
func handlePasswordChange(authManager interface{ ChangePassword(string) int }, cfg *config.I2PControlConfig, req, result map[string]interface{}, settingsSaved *bool) error {
	newPassword, ok := req["i2pcontrol.password"]
	if !ok || newPassword == nil {
		return nil
	}

	passwordStr, ok := newPassword.(string)
	if !ok {
		return NewRPCErrorWithData(ErrCodeInvalidParams, "password must be a string", fmt.Sprintf("got %T", newPassword))
	}

	if passwordStr == "" {
		return NewRPCError(ErrCodeInvalidParams, "password cannot be empty")
	}

	revokedCount := authManager.ChangePassword(passwordStr)

	// Persist password change to both the in-memory config struct and to disk
	// via viper so the new password survives router restarts.
	if cfg != nil {
		cfg.Password = passwordStr
	}
	viper.Set("i2pcontrol.password", passwordStr)
	if err := viper.WriteConfig(); err != nil {
		// Non-fatal: the in-memory password is already updated for this session.
		// Log a warning so the operator knows the change won't survive a restart.
		log.WithFields(map[string]interface{}{
			"at":    "handlePasswordChange",
			"error": err.Error(),
		}).Warn("password changed in memory but failed to persist to config file")
	}

	log.WithFields(map[string]interface{}{
		"at":      "handlePasswordChange",
		"revoked": revokedCount,
	}).Info("password changed via RPC")

	result["i2pcontrol.password"] = nil
	*settingsSaved = true

	return nil
}

// persistRestartRequiredSettings persists settings whose effect requires a router restart.
// Port and address changes are persisted but require a server restart to take effect.
func persistRestartRequiredSettings(req map[string]interface{}) error {
	if val, ok := req["i2pcontrol.port"]; ok && val != nil {
		viper.Set("i2pcontrol.port", val)
		if err := viper.WriteConfig(); err != nil {
			log.WithFields(map[string]interface{}{
				"at":    "persistRestartRequiredSettings",
				"error": err.Error(),
			}).Warn("i2pcontrol.port changed in memory but failed to persist")
		}
		// Port change is persisted but requires restart to take effect
	}

	if val, ok := req["i2pcontrol.address"]; ok && val != nil {
		viper.Set("i2pcontrol.address", val)
		if err := viper.WriteConfig(); err != nil {
			log.WithFields(map[string]interface{}{
				"at":    "persistRestartRequiredSettings",
				"error": err.Error(),
			}).Warn("i2pcontrol.address changed in memory but failed to persist")
		}
		// Address change is persisted but requires restart to take effect
	}

	return nil
}

// buildResultWithSettingsSaved finalizes the result map with the SettingsSaved flag.
// Returns an error if no settings were specified in the request.
func buildResultWithSettingsSaved(result map[string]interface{}, settingsSaved bool) (interface{}, error) {
	if len(result) == 0 {
		return nil, NewRPCErrorWithData(ErrCodeInvalidParams, "no settings specified", "specify at least one setting to change")
	}

	result["SettingsSaved"] = settingsSaved
	return result, nil
}

// AdvancedSettingsHandler implements the AdvancedSettings RPC method.
// Provides bulk get/set access to arbitrary router configuration keys via Viper.
// Request params (read):
//
//	{"i2p.router.some.key": null, ...}
//
// Request params (write):
//
//	{"Set": {"i2p.router.some.key": "value", ...}}
//
// Responses return current values, except for passwords and their parent
// objects. Password writes are returned as null.
//
//	{"i2p.router.some.key": "current_value", ...}
//
// Keys use the Java I2P dotted format. They are mapped to Viper config keys
// by replacing "i2p.router." with "" and dots with underscores as needed,
// or by exact key lookup.
type AdvancedSettingsHandler struct{}

// NewAdvancedSettingsHandler creates a new AdvancedSettings handler.
func NewAdvancedSettingsHandler() *AdvancedSettingsHandler {
	return &AdvancedSettingsHandler{}
}

// Handle processes the AdvancedSettings request.
// Reads or writes arbitrary Viper config keys.
func (h *AdvancedSettingsHandler) Handle(ctx context.Context, params json.RawMessage) (interface{}, error) {
	var req map[string]interface{}
	if err := decodeParams("AdvancedSettings", params, &req); err != nil {
		return nil, err
	}

	// Check if this is a write operation (has "Set" sub-object)
	if setObj, ok := req["Set"]; ok {
		return h.handleSettingsWrite(setObj)
	}

	// Read operation: return current values for all requested keys
	return h.handleSettingsRead(req), nil
}

// handleSettingsWrite processes a write operation for AdvancedSettings.
func (h *AdvancedSettingsHandler) handleSettingsWrite(setObj interface{}) (interface{}, error) {
	setMap, ok := setObj.(map[string]interface{})
	if !ok {
		return map[string]interface{}{"Set": make(map[string]interface{})}, nil
	}

	result := h.applySettingChanges(setMap)

	if len(setMap) > 0 {
		h.writeConfigFile()
	}

	// NC-5: spec requires write responses to be wrapped in a "Set" key.
	return map[string]interface{}{"Set": result}, nil
}

// applySettingChanges applies all settings from the map and returns the results.
func (h *AdvancedSettingsHandler) applySettingChanges(setMap map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{})
	for key, val := range setMap {
		viperKey := advancedSettingViperKey(key)
		viper.Set(viperKey, val)
		if isRedactedAdvancedSettingKey(viperKey) {
			result[key] = nil
		} else {
			result[key] = viper.Get(viperKey)
		}
	}
	return result
}

// writeConfigFile writes the config file and logs any errors.
func (h *AdvancedSettingsHandler) writeConfigFile() {
	if err := viper.WriteConfig(); err != nil {
		log.WithField("error", err.Error()).Warn("AdvancedSettings: changes applied but config file write failed")
	}
}

// Viper keys are case-insensitive, and parent keys may contain passwords.
func isRedactedAdvancedSettingKey(key string) bool {
	key = strings.ToLower(key)
	return key == "i2pcontrol" || key == "i2cp" ||
		key == "i2pcontrol.password" || strings.HasPrefix(key, "i2pcontrol.password.") ||
		key == "i2cp.password" || strings.HasPrefix(key, "i2cp.password.")
}

// handleSettingsRead processes a read operation for AdvancedSettings.
func (h *AdvancedSettingsHandler) handleSettingsRead(req map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{})
	for key := range req {
		viperKey := advancedSettingViperKey(key)
		if isRedactedAdvancedSettingKey(viperKey) {
			continue
		}
		result[key] = viper.Get(viperKey)
	}
	return result
}

// advancedSettingViperKey maps an I2PControl dotted key to the corresponding
// Viper config key. Keys that have explicit mappings in settingViperKey use
// those; all others are returned as-is so callers can use raw Viper keys.
func advancedSettingViperKey(i2pKey string) string {
	if viperKey, ok := settingViperKey[i2pKey]; ok {
		return viperKey
	}
	return i2pKey
}
