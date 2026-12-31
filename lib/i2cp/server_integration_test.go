package i2cp

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestE2E_SessionCreation tests the complete session creation flow
func TestE2E_SessionCreation(t *testing.T) {
	server, session, _, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	// Verify session was created
	assert.NotEqual(t, SessionIDReservedControl, session.ID())
	assert.NotEqual(t, SessionIDReservedBroadcast, session.ID())
	assert.True(t, session.IsActive())

	// Verify session is registered with server
	retrievedSession, exists := server.manager.GetSession(session.ID())
	assert.True(t, exists)
	assert.Equal(t, session, retrievedSession)

	// Verify session has a destination
	dest := session.Destination()
	assert.NotNil(t, dest)

	// Verify session has tunnel pools
	assert.NotNil(t, session.InboundPool())
	assert.NotNil(t, session.OutboundPool())
}

// TestE2E_LeaseSetCreation tests LeaseSet generation with active tunnels
func TestE2E_LeaseSetCreation(t *testing.T) {
	_, session, inboundPool, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	// Verify we have active tunnels
	activeTunnels := inboundPool.GetActiveTunnels()
	require.Greater(t, len(activeTunnels), 0, "should have at least one active tunnel")

	// Generate LeaseSet
	leaseSetBytes, err := session.CreateLeaseSet()
	require.NoError(t, err)
	require.NotNil(t, leaseSetBytes)
	require.Greater(t, len(leaseSetBytes), 0, "LeaseSet should not be empty")

	// Verify LeaseSet is cached
	cachedLS := session.CurrentLeaseSet()
	assert.Equal(t, leaseSetBytes, cachedLS)

	// Verify LeaseSet age
	age := session.LeaseSetAge()
	assert.Greater(t, age, time.Duration(0))
	assert.Less(t, age, 1*time.Second, "LeaseSet should be freshly created")
}

// TestE2E_LeaseSetMaintenance tests automatic LeaseSet maintenance
func TestE2E_LeaseSetMaintenance(t *testing.T) {
	_, session, _, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	// Start LeaseSet maintenance
	err := session.StartLeaseSetMaintenance()
	require.NoError(t, err)

	// Wait a short time for maintenance to run
	time.Sleep(200 * time.Millisecond)

	// Verify LeaseSet was created
	leaseSet := session.CurrentLeaseSet()
	assert.NotNil(t, leaseSet)
	assert.Greater(t, len(leaseSet), 0)

	// Verify age is recent
	age := session.LeaseSetAge()
	assert.Less(t, age, 1*time.Second)
}

// TestE2E_MessageQueueing tests message queueing and delivery
func TestE2E_MessageQueueing(t *testing.T) {
	_, session, _, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	// Test message payloads
	messages := [][]byte{
		[]byte("Hello, I2P!"),
		[]byte("Test message 2"),
		[]byte("Another message"),
	}

	// Queue messages
	for i, msg := range messages {
		err := session.QueueIncomingMessage(msg)
		require.NoError(t, err, "failed to queue message %d", i)
	}

	// Receive messages in order
	for i, expected := range messages {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()

		received, err := receiveMessageWithContext(ctx, session)
		require.NoError(t, err, "failed to receive message %d", i)
		require.NotNil(t, received)
		assert.Equal(t, expected, received.Payload)
	}
}

// TestE2E_ClientProtocolFlow tests the complete I2CP protocol flow from client perspective
func TestE2E_ClientProtocolFlow(t *testing.T) {
	// Start server with random port (port 0 = let OS choose)
	config := &ServerConfig{
		ListenAddr:   "localhost:0",
		Network:      "tcp",
		MaxSessions:  100,
		ReadTimeout:  60 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	server, err := NewServer(config)
	require.NoError(t, err)

	err = server.Start()
	require.NoError(t, err)
	defer func() {
		if stopErr := server.Stop(); stopErr != nil {
			t.Logf("Error stopping server: %v", stopErr)
		}
	}()

	// Get the actual address the server is listening on
	serverAddr := server.listener.Addr().String()
	t.Logf("Server listening on %s", serverAddr)

	// Wait for server to be ready with retry logic
	// Use exponential backoff to handle goroutine scheduling delays
	var conn net.Conn
	maxRetries := 10
	for i := 0; i < maxRetries; i++ {
		conn, err = net.Dial("tcp", serverAddr)
		if err == nil {
			break
		}
		// Exponential backoff: 1ms, 2ms, 4ms, 8ms, 16ms, 32ms, 64ms, 128ms, 256ms, 512ms
		backoff := time.Duration(1<<uint(i)) * time.Millisecond
		time.Sleep(backoff)
	}
	require.NoError(t, err, "failed to connect to server after %d retries", maxRetries)
	defer conn.Close()

	// Send protocol byte (0x2a) as required by I2CP spec
	protocolByte := []byte{0x2a}
	_, err = conn.Write(protocolByte)
	require.NoError(t, err)
	t.Log("✓ Protocol byte sent successfully")

	// Step 1: Create session
	createMsg := &Message{
		Type:      MessageTypeCreateSession,
		SessionID: SessionIDReservedControl,
		Payload:   []byte{},
	}

	err = WriteMessage(conn, createMsg)
	require.NoError(t, err)
	t.Log("✓ CreateSession message sent successfully")

	// Read SessionStatus response
	t.Log("→ Attempting to read SessionStatus response...")
	statusMsg, err := ReadMessage(context.Background(), conn, 0) // No timeout for test
	require.NoError(t, err)
	t.Log("✓ SessionStatus response received successfully")
	require.Equal(t, uint8(MessageTypeSessionStatus), uint8(statusMsg.Type))
	require.Equal(t, uint16(SessionIDReservedControl), statusMsg.SessionID)
	require.Equal(t, SessionStatusInvalid, statusMsg.Payload[2])

	// Empty create-session payloads are currently refused, so no server-side session should exist.
	_, exists := server.manager.GetSession(statusMsg.SessionID)
	assert.False(t, exists)
}

// TestE2E_MessageDeliveryToClient tests message delivery from server to client
func TestE2E_MessageDeliveryToClient(t *testing.T) {
	// Create in-memory pipe for bidirectional communication
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	// Create server and session
	server, err := NewServer(nil)
	require.NoError(t, err)

	session, err := server.manager.CreateSession(nil, nil)
	require.NoError(t, err)

	// Start message delivery goroutine
	server.wg.Add(1)
	go server.deliverMessagesToClient(session, serverConn)

	// Queue messages to the session
	testMessages := [][]byte{
		[]byte("Message 1"),
		[]byte("Message 2"),
		[]byte("Message 3"),
	}

	for _, msg := range testMessages {
		err := session.QueueIncomingMessage(msg)
		require.NoError(t, err)
	}

	// Read messages from client connection
	for i, expectedPayload := range testMessages {
		msg, err := ReadMessage(context.Background(), clientConn, 0) // No timeout for test
		require.NoError(t, err, "failed to read message %d", i)
		require.Equal(t, uint8(MessageTypeMessagePayload), uint8(msg.Type))
		require.Equal(t, session.ID(), msg.SessionID)

		// Parse MessagePayload
		payload, err := ParseMessagePayloadPayload(msg.Payload)
		require.NoError(t, err)
		assert.Equal(t, expectedPayload, payload.Payload)
	}

	// Stop session and wait for goroutine
	session.Stop()
	server.wg.Wait()
}

// TestE2E_SessionLifecycleWithTunnels tests complete session lifecycle with tunnel integration
func TestE2E_SessionLifecycleWithTunnels(t *testing.T) {
	server, session, inboundPool, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	// Verify initial state
	assert.True(t, session.IsActive())
	assert.NotNil(t, session.InboundPool())
	assert.NotNil(t, session.OutboundPool())

	// Generate LeaseSet
	leaseSet, err := session.CreateLeaseSet()
	require.NoError(t, err)
	require.NotNil(t, leaseSet)

	// Queue and receive a message
	testPayload := []byte("Test message through tunnels")
	err = session.QueueIncomingMessage(testPayload)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	received, err := receiveMessageWithContext(ctx, session)
	require.NoError(t, err)
	require.NotNil(t, received)
	assert.Equal(t, testPayload, received.Payload)

	// Verify pools are still active
	assert.Greater(t, len(inboundPool.GetActiveTunnels()), 0)

	// Destroy session
	err = server.manager.DestroySession(session.ID())
	require.NoError(t, err)

	// Verify session is inactive
	assert.False(t, session.IsActive())

	// Verify session is removed from manager
	_, exists := server.manager.GetSession(session.ID())
	assert.False(t, exists)
}

// TestE2E_MultipleSessionsConcurrent tests multiple concurrent sessions
func TestE2E_MultipleSessionsConcurrent(t *testing.T) {
	config := &ServerConfig{
		ListenAddr:  "127.0.0.1:17661",
		Network:     "tcp",
		MaxSessions: 10,
	}

	server, err := NewServer(config)
	require.NoError(t, err)

	err = server.Start()
	require.NoError(t, err)
	defer func() {
		if stopErr := server.Stop(); stopErr != nil {
			t.Logf("Error stopping server: %v", stopErr)
		}
	}()

	time.Sleep(10 * time.Millisecond)

	// Create multiple concurrent sessions
	numSessions := 5
	sessionIDs := make([]uint16, numSessions)
	conns := make([]net.Conn, numSessions)

	for i := 0; i < numSessions; i++ {
		conn, err := net.Dial("tcp", "127.0.0.1:17661")
		require.NoError(t, err)
		defer conn.Close()
		conns[i] = conn

		// Send protocol byte (0x2a)
		protocolByte := []byte{0x2a}
		_, err = conn.Write(protocolByte)
		require.NoError(t, err)

		// Create session
		createMsg := &Message{
			Type:      MessageTypeCreateSession,
			SessionID: SessionIDReservedControl,
			Payload:   []byte{},
		}

		err = WriteMessage(conn, createMsg)
		require.NoError(t, err)

		statusMsg, err := ReadMessage(context.Background(), conn, 0) // No timeout for test
		require.NoError(t, err)
		require.Equal(t, uint8(MessageTypeSessionStatus), uint8(statusMsg.Type))

		sessionIDs[i] = statusMsg.SessionID
	}

	// Verify all sessions are refused with the current empty create-session payload
	uniqueIDs := make(map[uint16]bool)
	for _, id := range sessionIDs {
		uniqueIDs[id] = true
		assert.Equal(t, uint16(SessionIDReservedControl), id)
	}
	assert.Equal(t, 1, len(uniqueIDs), "all session IDs should be the reserved control value when creation is refused")

	// Destroy all sessions
	for i, id := range sessionIDs {
		destroyMsg := &Message{
			Type:      MessageTypeDestroySession,
			SessionID: id,
			Payload:   []byte{},
		}

		err = WriteMessage(conns[i], destroyMsg)
		require.NoError(t, err)
	}

	time.Sleep(50 * time.Millisecond)

	// Verify all sessions are destroyed
	assert.Equal(t, 0, server.manager.SessionCount())
}

// TestE2E_LeaseSetRegenerationOnExpiry tests LeaseSet regeneration before expiry
func TestE2E_LeaseSetRegenerationOnExpiry(t *testing.T) {
	_, session, _, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	// Use very short lifetime for testing
	session.mu.Lock()
	session.config.TunnelLifetime = 500 * time.Millisecond
	session.mu.Unlock()

	// Start maintenance with shorter interval
	err := session.StartLeaseSetMaintenance()
	require.NoError(t, err)

	// Wait for initial LeaseSet
	time.Sleep(200 * time.Millisecond)
	initialLS := session.CurrentLeaseSet()
	require.NotNil(t, initialLS)

	// Wait past regeneration threshold (half of lifetime = 250ms)
	// Add maintenance check interval (125ms) + buffer
	time.Sleep(400 * time.Millisecond)

	// Verify LeaseSet was regenerated
	newLS := session.CurrentLeaseSet()
	require.NotNil(t, newLS)

	newAge := session.LeaseSetAge()
	// New age should be less than total elapsed time since initial creation
	// (it was regenerated sometime during the 400ms wait)
	assert.Less(t, newAge, 400*time.Millisecond, "LeaseSet should have been regenerated recently")
}

// TestE2E_SessionStopCleansUpResources tests that Stop() properly cleans up all resources
func TestE2E_SessionStopCleansUpResources(t *testing.T) {
	_, session, _, _, cleanup := setupTestEnvironment(t)
	// Don't defer cleanup since we're testing Stop explicitly

	// Start maintenance
	err := session.StartLeaseSetMaintenance()
	require.NoError(t, err)

	// Queue some messages
	for i := 0; i < 5; i++ {
		err := session.QueueIncomingMessage([]byte("test message"))
		require.NoError(t, err)
	}

	// Stop session
	session.Stop()

	// Verify session is inactive
	assert.False(t, session.IsActive())

	// Verify queueing new messages fails
	err = session.QueueIncomingMessage([]byte("should fail"))
	assert.Error(t, err)

	// Verify ReceiveMessage returns nil after stop
	msg, err := session.ReceiveMessage()
	assert.Nil(t, msg)
	assert.Nil(t, err)

	cleanup()
}

// BenchmarkE2E_MessageThroughput benchmarks message queuing and delivery throughput
func BenchmarkE2E_MessageThroughput(b *testing.B) {
	// Setup environment
	config := &ServerConfig{
		ListenAddr:  "localhost:27661",
		Network:     "tcp",
		MaxSessions: 100,
	}

	server, err := NewServer(config)
	if err != nil {
		b.Fatalf("Failed to create server: %v", err)
	}

	if err := server.Start(); err != nil {
		b.Fatalf("Failed to start server: %v", err)
	}
	defer func() {
		if stopErr := server.Stop(); stopErr != nil {
			b.Logf("Error stopping server: %v", stopErr)
		}
	}()

	session, err := server.manager.CreateSession(nil, nil)
	if err != nil {
		b.Fatalf("Failed to create session: %v", err)
	}
	defer session.Stop()

	testPayload := []byte("benchmark message payload")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = session.QueueIncomingMessage(testPayload)
		_, _ = session.ReceiveMessage()
	}
}

// BenchmarkE2E_SessionCreation benchmarks complete session creation and destruction
func BenchmarkE2E_SessionCreation(b *testing.B) {
	config := &ServerConfig{
		ListenAddr:  "localhost:27662",
		Network:     "tcp",
		MaxSessions: 10000,
	}

	server, err := NewServer(config)
	if err != nil {
		b.Fatalf("Failed to create server: %v", err)
	}

	if err := server.Start(); err != nil {
		b.Fatalf("Failed to start server: %v", err)
	}
	defer server.Stop()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		session, err := server.manager.CreateSession(nil, nil)
		if err != nil {
			b.Fatalf("Failed to create session: %v", err)
		}
		_ = server.manager.DestroySession(session.ID())
	}
}

// TestE2E_OutboundMessageRouting tests the complete outbound message routing flow
func TestE2E_OutboundMessageRouting(t *testing.T) {
	server, session, _, outboundPool, cleanup := setupTestEnvironment(t)
	defer cleanup()

	// Add outbound tunnels for routing
	for i := 0; i < 2; i++ {
		tunnelID := tunnel.TunnelID(3000 + i)
		var gateway data.Hash
		copy(gateway[:], []byte("test-outbound-gateway-hash-12345678901234567890"))
		gateway[31] = byte(i)

		tunnelState := &tunnel.TunnelState{
			ID:        tunnelID,
			Hops:      []data.Hash{gateway},
			State:     tunnel.TunnelReady,
			CreatedAt: time.Now(),
		}
		addRetainedLayers(t, tunnelState, tunnelID*10)
		outboundPool.AddTunnel(tunnelState)
	}

	// Create garlic session manager
	var privKey [32]byte
	copy(privKey[:], "test-private-key-for-integration-test-32-bytes")
	garlicMgr, err := i2np.NewGarlicSessionManager(privKey)
	require.NoError(t, err)

	// Track sent messages
	sentMessages := make(map[string]i2np.Message)
	var sentMutex sync.Mutex

	// Create transport send function
	transportSend := func(peerHash data.Hash, msg i2np.Message) error {
		sentMutex.Lock()
		defer sentMutex.Unlock()
		sentMessages[string(peerHash[:])] = msg
		return nil
	}

	// Create and set message router on server, with a lease resolver so the
	// outbound path can address the tunnel message to the destination.
	router := NewMessageRouter(garlicMgr, transportSend)
	resolver := newFakeLeaseResolver()
	router.SetLeaseResolver(resolver)
	server.SetMessageRouter(router)

	// Create destination for routing
	var destHash data.Hash
	copy(destHash[:], "test-destination-hash-32-bytes-1234567890")

	var destPubKey [32]byte
	// Use a valid X25519 public key (generated once for testing)
	// This is a base point which is valid but obviously not secure
	copy(destPubKey[:], []byte{
		0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	})

	// Give the destination a lease before routing.
	destGateway := createTestHash()
	const destTunnelID uint32 = 0x5EED0001
	resolver.add(destHash, destGateway, destTunnelID)

	// Test payload
	payload := []byte("Hello from I2CP integration test!")

	// Route the message (messageID=0, no status callback for test)
	err = router.RouteOutboundMessage(RouteRequest{
		Session: session, MessageID: 0, DestinationHash: destHash, DestinationPubKey: destPubKey,
		Payload: payload, ExpirationMs: 0, StatusCallback: nil,
	})
	require.NoError(t, err)

	// Verify the message left as encapsulated tunnel traffic. A bare garlic
	// message handed to a hop is the I2P-002 defect: the network cannot read
	// it and the hop learns this router is the sender.
	sentMutex.Lock()
	defer sentMutex.Unlock()
	require.Len(t, sentMessages, 1, "should send one tunnel record to hop 0")

	for _, msg := range sentMessages {
		assert.Equal(t, i2np.I2NPMessageTypeTunnelData, msg.Type(),
			"outbound traffic must be tunnel-encapsulated, not bare garlic")
		carrier, ok := msg.(i2np.TunnelCarrier)
		require.True(t, ok)
		assert.Len(t, carrier.GetTunnelData(), i2np.TunnelDataPayloadSize)
	}
}

// TestE2E_SendMessageIngressToTunnelEgress verifies the full I2CP send path.
// It exercises the server ingress handler, destination resolution, message
// routing, and tunnel gateway dispatch in one flow.
func TestE2E_SendMessageIngressToTunnelEgress(t *testing.T) {
	server, session, _, outboundPool, cleanup := setupTestEnvironment(t)
	defer cleanup()

	addTestTunnelsToPool(t, outboundPool, 4000, "ingress-egress-gateway-hash-1234567890", 1)
	leaseSet, err := session.CreateLeaseSet()
	require.NoError(t, err)
	session.SetCurrentLeaseSet(leaseSet)

	var gatewayHash data.Hash
	copy(gatewayHash[:], []byte("ingress-egress-gateway-hash-1234567890"))
	gatewayHash[31] = 0

	transportSent := make(chan struct{}, 1)
	var sentGateway data.Hash
	var sentMsg i2np.Message
	transportSend := func(peerHash data.Hash, msg i2np.Message) error {
		sentGateway = peerHash
		sentMsg = msg
		transportSent <- struct{}{}
		return nil
	}

	server.SetDestinationResolver(&mockDestinationResolver{})

	router := NewMessageRouter(newMockGarlicEncryptor(), transportSend)
	resolver := newFakeLeaseResolver()
	router.SetLeaseResolver(resolver)
	server.SetMessageRouter(router)

	dest, err := createTestDestination()
	require.NoError(t, err)

	rawHash, err := dest.Hash()
	require.NoError(t, err)
	destHash := data.Hash(rawHash)
	destGateway := createTestHash()
	const destTunnelID uint32 = 0x5EED0002
	resolver.add(destHash, destGateway, destTunnelID)

	payload := []byte("Hello from I2CP ingress")
	sendPayload := &SendMessagePayload{
		Destination: *dest,
		Payload:     payload,
		Nonce:       0x10203040,
	}
	wirePayload, err := sendPayload.MarshalBinary()
	require.NoError(t, err)

	msg := &Message{
		Type:      MessageTypeSendMessage,
		SessionID: session.ID(),
		Payload:   prependSessionID(session.ID(), wirePayload),
	}

	sessionPtr := session
	response, err := server.handleSendMessage(msg, &sessionPtr)
	require.NoError(t, err)
	require.NotNil(t, response)
	assert.Equal(t, session.ID(), response.SessionID)
	assert.Equal(t, MessageTypeMessageStatus, response.Type)
	require.Len(t, response.Payload, 15)
	assert.Equal(t, MessageStatusAccepted, response.Payload[6])

	select {
	case <-transportSent:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for tunnel egress dispatch")
	}

	// Egress must be encapsulated tunnel traffic addressed at hop 0, never the
	// bare garlic message the pre-I2P-002 path handed to the transport.
	assert.Equal(t, gatewayHash, sentGateway)
	assert.Equal(t, i2np.I2NPMessageTypeTunnelData, sentMsg.Type())
	carrier, ok := sentMsg.(i2np.TunnelCarrier)
	require.True(t, ok)
	assert.Len(t, carrier.GetTunnelData(), i2np.TunnelDataPayloadSize)
	assert.NotEqual(t, destTunnelID, uint32(carrier.GetTunnelID()),
		"envelope addresses our hop 0, not the destination tunnel")
	assert.Len(t, outboundPool.GetActiveTunnels(), 1)
}

// =============================================================================
// ERROR FLOW INTEGRATION TESTS
// =============================================================================

// TestErrorFlowIntegration_SessionCreationWithErrorHandling tests that session creation
// properly handles all error returns from IdentHash(), Bytes(), PublicKey(), SigningPublicKey()
// This is an integration test for Phase 2: Proper Error Handling
func TestErrorFlowIntegration_SessionCreationWithErrorHandling(t *testing.T) {
	// Create server
	serverConfig := &ServerConfig{
		ListenAddr:  "localhost:0",
		Network:     "tcp",
		MaxSessions: 10,
	}

	server, err := NewServer(serverConfig)
	require.NoError(t, err)

	err = server.Start()
	require.NoError(t, err)
	defer func() {
		if stopErr := server.Stop(); stopErr != nil {
			t.Logf("Error stopping server: %v", stopErr)
		}
	}()

	// Create session - exercises error handling in destination/keys creation
	session, err := server.manager.CreateSession(nil, nil)
	require.NoError(t, err, "session creation should handle all error paths properly")
	require.NotNil(t, session)
	defer session.Stop()

	// Verify destination is valid and error handling works
	assertDestinationMethodsWork(t, session.Destination(), "error handling")
}

// TestErrorFlowIntegration_LeaseSetCreationWithErrorHandling tests that LeaseSet creation
// properly handles errors from destination methods
func TestErrorFlowIntegration_LeaseSetCreationWithErrorHandling(t *testing.T) {
	_, session, inboundPool, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	// Verify we have active tunnels
	activeTunnels := inboundPool.GetActiveTunnels()
	require.Greater(t, len(activeTunnels), 0, "should have at least one active tunnel")

	// Create LeaseSet - exercises Bytes() and other error-returning methods
	leaseSetBytes, err := session.CreateLeaseSet()
	require.NoError(t, err, "LeaseSet creation should handle all error paths")
	require.NotNil(t, leaseSetBytes)
	require.Greater(t, len(leaseSetBytes), 0)

	// Verify LeaseSet is cached
	cachedLS := session.CurrentLeaseSet()
	assert.Equal(t, leaseSetBytes, cachedLS)

	// Verify destination can be serialized repeatedly without errors
	dest := session.Destination()
	for i := 0; i < 5; i++ {
		bytes, err := dest.Bytes()
		assert.NoError(t, err, "iteration %d: Bytes() should not fail", i)
		assert.NotEmpty(t, bytes)
	}
}

// TestErrorFlowIntegration_ConcurrentSessionsWithErrorHandling tests that error handling
// is thread-safe under concurrent session operations
func TestErrorFlowIntegration_ConcurrentSessionsWithErrorHandling(t *testing.T) {
	serverConfig := &ServerConfig{
		ListenAddr:  "localhost:0",
		Network:     "tcp",
		MaxSessions: 50,
	}

	server, err := NewServer(serverConfig)
	require.NoError(t, err)

	err = server.Start()
	require.NoError(t, err)
	defer func() {
		if stopErr := server.Stop(); stopErr != nil {
			t.Logf("Error stopping server: %v", stopErr)
		}
	}()

	// Create multiple concurrent sessions
	numSessions := 10
	var wg sync.WaitGroup
	errors := make(chan error, numSessions*4) // 4 error checks per session
	successCount := make(chan int, numSessions)

	for i := 0; i < numSessions; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()

			// Create session
			session, err := server.manager.CreateSession(nil, nil)
			if err != nil {
				errors <- err
				return
			}
			defer session.Stop()

			dest := session.Destination()
			if dest == nil {
				errors <- assert.AnError
				return
			}

			checks := 0

			// Test Bytes() error handling
			if bytes, err := dest.Bytes(); err == nil && len(bytes) > 0 {
				checks++
			} else if err != nil {
				errors <- err
			}

			// Test Validate() error handling
			if err := dest.Validate(); err == nil {
				checks++
			} else {
				errors <- err
			}

			// Test Base64() error handling
			if base64, err := dest.Base64(); err == nil && len(base64) > 0 {
				checks++
			} else if err != nil {
				errors <- err
			}

			// Test Base32Address() error handling
			if addr, err := dest.Base32Address(); err == nil && len(addr) > 0 {
				checks++
			} else if err != nil {
				errors <- err
			}

			successCount <- checks
		}(i)
	}

	wg.Wait()
	close(errors)
	close(successCount)

	// Verify no errors occurred
	errorList := make([]error, 0)
	for err := range errors {
		errorList = append(errorList, err)
	}
	assert.Empty(t, errorList, "all concurrent operations should succeed without errors")

	// Verify all checks passed
	totalSuccesses := 0
	for count := range successCount {
		totalSuccesses += count
	}
	assert.Equal(t, numSessions*4, totalSuccesses,
		"all concurrent sessions should pass all error handling checks")
}

// TestErrorFlowIntegration_MessageQueueingWithErrorHandling tests that message
// operations handle errors properly
func TestErrorFlowIntegration_MessageQueueingWithErrorHandling(t *testing.T) {
	_, session, _, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	// Queue multiple messages and verify no errors
	messages := [][]byte{
		[]byte("Message 1"),
		[]byte("Message 2"),
		[]byte("Message 3"),
		[]byte("Message 4"),
		[]byte("Message 5"),
	}

	// Queue messages - should not fail
	for i, msg := range messages {
		err := session.QueueIncomingMessage(msg)
		assert.NoError(t, err, "queueing message %d should not fail", i)
	}

	// Receive messages - should not fail
	for i := range messages {
		msg, err := session.ReceiveMessage()
		assert.NoError(t, err, "receiving message %d should not fail", i)
		assert.NotNil(t, msg)
	}

	// Verify session can still create LeaseSet after message operations
	leaseSet, err := session.CreateLeaseSet()
	assert.NoError(t, err, "LeaseSet creation after messages should not fail")
	assert.NotNil(t, leaseSet)

	// Verify destination methods still work
	dest := session.Destination()
	bytes, err := dest.Bytes()
	assert.NoError(t, err, "Bytes() after messages should not fail")
	assert.NotEmpty(t, bytes)
}

// TestErrorFlowIntegration_SessionLifecycleErrorRecovery tests that sessions
// can recover from and handle errors throughout their lifecycle
func TestErrorFlowIntegration_SessionLifecycleErrorRecovery(t *testing.T) {
	_, session, _, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	// Perform multiple operations in sequence, verifying error handling works
	// throughout the session lifecycle

	// 1-2. Create LeaseSet, queue and receive messages
	doLeaseSetAndMessage(t, session, "test 1", "initial")

	// 3-4. Repeat lifecycle step
	doLeaseSetAndMessage(t, session, "test 2", "second")

	// 5. Verify destination methods still work correctly
	assertDestinationMethodsWork(t, session.Destination(), "after lifecycle operations")

	// 6. Verify we can still create LeaseSet at the end
	leaseSet3, err := session.CreateLeaseSet()
	assert.NoError(t, err, "final LeaseSet creation should succeed")
	assert.NotNil(t, leaseSet3)

	// All operations should have succeeded without any error handling issues
}
