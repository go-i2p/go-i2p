package bootstrap

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestNetworkChecks_StopWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	checks := map[string]func(context.Context) error{
		"all": TestNetworkConnectivityContext,
		"dns": testDNSResolution,
		"tcp": testTCPConnectivity,
	}
	for name, check := range checks {
		if err := check(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: got %v, want context.Canceled", name, err)
		}
	}
}

// silentConn is a connection to a DNS server that never answers. It ignores
// deadlines, so only a cancelled context can end the lookup.
type silentConn struct{ net.Conn }

func (silentConn) SetDeadline(time.Time) error { return nil }

func TestDNSResolution_StopsWhileServerIsSilent(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	original := preflightResolver
	defer func() { preflightResolver = original }()
	preflightResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		cancel()
		return silentConn{client}, nil
	}}

	result := make(chan error, 1)
	go func() { result <- testDNSResolution(ctx) }()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("got %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("lookup still waiting for the server after the context was cancelled")
	}
}
