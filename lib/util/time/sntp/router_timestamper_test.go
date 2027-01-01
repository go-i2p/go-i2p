package sntp

import (
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/beevik/ntp"
)

type MockNTPClient struct {
	ClockOffset time.Duration
	Error       error
}

func (c *MockNTPClient) QueryWithOptions(host string, options ntp.QueryOptions) (*ntp.Response, error) {
	if c.Error != nil {
		return nil, c.Error
	}
	return &ntp.Response{
		ClockOffset:    c.ClockOffset,
		RTT:            100 * time.Millisecond,
		Time:           time.Now(),
		Stratum:        2,
		Leap:           ntp.LeapNoWarning,
		RootDelay:      50 * time.Millisecond,
		RootDispersion: 50 * time.Millisecond,
	}, nil
}

type MockListener struct {
	mu       sync.Mutex
	updates  []time.Time
	stratums []uint8
}

func (ml *MockListener) SetNow(now time.Time, stratum uint8) {
	ml.mu.Lock()
	defer ml.mu.Unlock()
	ml.updates = append(ml.updates, now)
	ml.stratums = append(ml.stratums, stratum)
}

func TestAddAndRemoveListener(t *testing.T) {
	defaultClient := &DefaultNTPClient{}
	timestamper := NewRouterTimestamper(defaultClient)
	listener := &MockListener{}

	timestamper.AddListener(listener)
	if len(timestamper.listeners) != 1 {
		t.Errorf("Expected 1 listener, got %d", len(timestamper.listeners))
	}

	timestamper.RemoveListener(listener)
	if len(timestamper.listeners) != 0 {
		t.Errorf("Expected 0 listeners, got %d", len(timestamper.listeners))
	}
}

type updateSignal chan struct{}

func (ch updateSignal) SetNow(time.Time, uint8) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func TestTimestampNow(t *testing.T) {
	rt := NewRouterTimestamper(&MockNTPClient{ClockOffset: time.Second})
	rt.Start()
	defer rt.Stop()
	rt.WaitForInitialization()

	// Only count updates delivered after the startup query.
	updates := make(updateSignal, 1)
	rt.AddListener(updates)
	rt.TimestampNow()
	select {
	case <-updates:
	case <-time.After(5 * time.Second):
		t.Fatal("TimestampNow did not deliver a fresh update")
	}
}

func TestTimestampNowWithRealNTP(t *testing.T) {
	rt := NewRouterTimestamper(&DefaultNTPClient{})
	updates := make(updateSignal, 1)
	rt.AddListener(updates)
	rt.Start()
	defer rt.Stop()
	rt.WaitForInitialization()
	rt.TimestampNow()
	select {
	case <-updates:
	case <-time.After(30 * time.Second):
		t.Fatal("timed out waiting for an NTP update")
	}
}

func TestWaitForInitialization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt := NewRouterTimestamper(&MockNTPClient{})
		done := make(chan struct{})
		go func() {
			rt.WaitForInitialization()
			close(done)
		}()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("returned before initialization")
		default:
		}

		rt.markInitialized()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("initialization did not release the waiter")
		}
	})
}

func TestQueryTime(t *testing.T) {
	timestamper, listener := setupTimestamperWithMock(t, 1*time.Second)

	queryTimeAndAssertSuccess(t, timestamper)

	// Ensure that the listener received an update
	assertListenerGotUpdates(t, listener)
}

func TestUpdateConfig(t *testing.T) {
	defaultClient := &DefaultNTPClient{}
	timestamper := NewRouterTimestamper(defaultClient)

	// Modify the default configuration
	timestamper.queryFrequency = 1 * time.Minute
	timestamper.concurringServers = 5

	timestamper.updateConfig()

	if timestamper.queryFrequency < minQueryFrequency {
		t.Errorf("Expected queryFrequency >= %v, got %v", minQueryFrequency, timestamper.queryFrequency)
	}
	if timestamper.concurringServers > 4 {
		t.Errorf("Expected concurringServers <= 4, got %d", timestamper.concurringServers)
	}
}

// TestStratumPropagation verifies that the actual NTP stratum from the server
// response is propagated to listeners (BUG #2 fix).
func TestStratumPropagation(t *testing.T) {
	timestamper, listener := setupTimestamperWithMock(t, 100*time.Millisecond)
	queryTimeAndAssertSuccess(t, timestamper)

	listener.mu.Lock()
	defer listener.mu.Unlock()
	if len(listener.stratums) == 0 {
		t.Fatal("Expected listener to receive stratum update")
	}
	// MockNTPClient returns Stratum: 2
	if listener.stratums[0] != 2 {
		t.Errorf("Expected stratum 2, got %d", listener.stratums[0])
	}
}

// TestLargeClockOffsetAccepted verifies that the SNTP subsystem can correct
// clock offsets larger than 10 seconds (BUG #1 fix).
func TestLargeClockOffsetAccepted(t *testing.T) {
	timestamper, listener := setupTimestamperWithMock(t, 30*time.Second)

	queryTimeAndAssertSuccess(t, timestamper)

	assertListenerGotUpdates(t, listener)
}

// TestRetryExcludesFailedServer verifies that retry logic does not re-query
// the same failed server (BUG #6 fix).
func TestRetryExcludesFailedServer(t *testing.T) {
	client := &trackingNTPClient{}
	rt := NewRouterTimestamper(client)
	servers := []string{"a.ntp.org", "b.ntp.org"}
	if _, ok := rt.queryWithRetry(servers, time.Second, false); !ok {
		t.Fatal("retry did not reach the working server")
	}
	if len(client.hosts) != 2 || client.hosts[0] == client.hosts[1] {
		t.Fatalf("expected two distinct servers, queried %v", client.hosts)
	}
}

// trackingNTPClient fails the first request and records the retry.
type trackingNTPClient struct {
	MockNTPClient
	hosts []string
}

func (c *trackingNTPClient) QueryWithOptions(host string, options ntp.QueryOptions) (*ntp.Response, error) {
	c.hosts = append(c.hosts, host)
	if len(c.hosts) == 1 {
		return nil, fmt.Errorf("simulated failure")
	}
	return c.MockNTPClient.QueryWithOptions(host, options)
}
