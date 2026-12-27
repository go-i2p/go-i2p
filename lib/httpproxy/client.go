package httpproxy

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	go_i2cp "github.com/go-i2p/go-i2cp"
	streaming "github.com/go-i2p/go-streaming"
	"github.com/samber/oops"
)

var (
	// ErrHostNotFound is returned for hosts that are not known or not online.
	ErrHostNotFound = errors.New("host not found")
	// ErrNotReady is returned while there is no connection to the router.
	ErrNotReady = errors.New("no I2CP session")
)

const (
	sessionStartTimeout = 30 * time.Second
	reconnectDelay      = 5 * time.Second
	sessionWaitTimeout  = 30 * time.Second
	lookupTimeout       = 15 * time.Second
	lookupTries         = 3
	tunnelQuantity      = "3"
	maxKnownHosts       = 1000
	firstLocalPort      = 1024
)

// ClientConfig says how to reach the router's I2CP server.
type ClientConfig struct {
	Address  string
	Username string
	Password string
}

// Client opens streams through an I2CP session of its own, and starts a new
// session when it is lost.
type Client struct {
	cfg    ClientConfig
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	port   atomic.Uint32

	mu      sync.Mutex
	manager *streaming.StreamManager
	ready   chan struct{} // closed while manager is set
	hosts   map[string]*go_i2cp.Destination
}

// NewClient creates a client. Start has to be called before it can be used.
func NewClient(cfg ClientConfig) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{
		cfg:    cfg,
		ctx:    ctx,
		cancel: cancel,
		done:   make(chan struct{}),
		ready:  make(chan struct{}),
		hosts:  make(map[string]*go_i2cp.Destination),
	}
}

// Start connects to the router in the background.
func (c *Client) Start() {
	go func() {
		defer close(c.done)
		for {
			err := c.runSession()
			if c.ctx.Err() != nil {
				return
			}
			log.WithError(err).Warn("HTTP proxy lost its I2CP session, starting a new one")
			select {
			case <-time.After(reconnectDelay):
			case <-c.ctx.Done():
				return
			}
		}
	}()
}

// Stop closes the session and all streams. It must follow Start.
func (c *Client) Stop() {
	c.cancel()
	<-c.done
}

// runSession opens a session and keeps it until it fails.
func (c *Client) runSession() error {
	host, port, err := net.SplitHostPort(c.cfg.Address)
	if err != nil {
		return oops.Wrapf(err, "invalid I2CP address")
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "localhost"
	}

	client := go_i2cp.NewClient(&go_i2cp.ClientCallBacks{})
	client.SetProperty("i2cp.tcp.host", host)
	client.SetProperty("i2cp.tcp.port", port)
	client.SetProperty("i2cp.username", c.cfg.Username)
	client.SetProperty("i2cp.password", c.cfg.Password)

	startCtx, cancel := context.WithTimeout(c.ctx, sessionStartTimeout)
	defer cancel()
	if err := client.Connect(startCtx); err != nil {
		return oops.Wrapf(err, "failed to connect")
	}
	defer func() { _ = client.Close() }()

	manager, err := streaming.NewStreamManager(client)
	if err != nil {
		return oops.Wrapf(err, "failed to create stream manager")
	}
	defer func() { _ = manager.Close() }()
	configureSession(manager.Session().Config())

	failed := make(chan error, 1)
	go func() {
		for {
			if err := client.ProcessIO(c.ctx); err != nil {
				failed <- err
				return
			}
		}
	}()
	if err := manager.StartSession(startCtx); err != nil {
		return oops.Wrapf(err, "failed to start session")
	}

	c.setManager(manager)
	defer c.setManager(nil)
	log.Info("HTTP proxy is connected to the router")
	return <-failed
}

func configureSession(cfg *go_i2cp.SessionConfig) {
	cfg.SetProperty(go_i2cp.SESSION_CONFIG_PROP_I2CP_FAST_RECEIVE, "true")
	cfg.SetProperty(go_i2cp.SESSION_CONFIG_PROP_I2CP_DONT_PUBLISH_LEASE_SET, "true")
	cfg.SetProperty(go_i2cp.SESSION_CONFIG_PROP_INBOUND_QUANTITY, tunnelQuantity)
	cfg.SetProperty(go_i2cp.SESSION_CONFIG_PROP_OUTBOUND_QUANTITY, tunnelQuantity)
	cfg.SetProperty(go_i2cp.SESSION_CONFIG_PROP_INBOUND_NICKNAME, "HTTP Proxy")
	cfg.SetProperty(go_i2cp.SESSION_CONFIG_PROP_OUTBOUND_NICKNAME, "HTTP Proxy")
}

func (c *Client) setManager(manager *streaming.StreamManager) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.manager = manager
	if manager != nil {
		close(c.ready)
	} else {
		c.ready = make(chan struct{})
	}
}

// currentManager returns the stream manager, and waits a while if there is none.
func (c *Client) currentManager(ctx context.Context) (*streaming.StreamManager, error) {
	timeout := time.After(sessionWaitTimeout)
	for {
		c.mu.Lock()
		manager, ready := c.manager, c.ready
		c.mu.Unlock()
		if manager != nil {
			return manager, nil
		}
		select {
		case <-ready:
		case <-timeout:
			return nil, ErrNotReady
		case <-c.ctx.Done():
			return nil, ErrNotReady
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Lookup returns the .b32.i2p name of a .i2p host.
func (c *Client) Lookup(ctx context.Context, host string) (string, error) {
	dest, err := c.lookup(ctx, host)
	if err != nil {
		return "", err
	}
	return dest.Base32(), nil
}

func (c *Client) lookup(ctx context.Context, host string) (*go_i2cp.Destination, error) {
	c.mu.Lock()
	dest := c.hosts[host]
	c.mu.Unlock()
	if dest != nil {
		return dest, nil
	}
	manager, err := c.currentManager(ctx)
	if err != nil {
		return nil, err
	}

	for range lookupTries {
		tryCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
		dest, err = manager.LookupDestination(tryCtx, host)
		timedOut := tryCtx.Err() != nil
		cancel()
		if err == nil {
			c.remember(host, dest)
			return dest, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// The router answers other names from its own list, where trying again
		// makes no difference.
		if !timedOut && !strings.HasSuffix(host, ".b32.i2p") {
			break
		}
	}
	return nil, oops.Wrapf(ErrHostNotFound, "%s", host)
}

func (c *Client) remember(host string, dest *go_i2cp.Destination) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.hosts) >= maxKnownHosts {
		clear(c.hosts)
	}
	c.hosts[host] = dest
	c.hosts[dest.Base32()] = dest
}

// Dial opens a stream to a port of a .i2p host.
func (c *Client) Dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	dest, err := c.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	manager, err := c.currentManager(ctx)
	if err != nil {
		return nil, err
	}

	type result struct {
		conn *streaming.StreamConn
		err  error
	}
	dialed := make(chan result, 1)
	go func() {
		conn, err := streaming.DialWithManager(manager, dest, c.nextLocalPort(), port)
		dialed <- result{conn, err}
	}()
	select {
	case r := <-dialed:
		if r.err != nil {
			return nil, oops.Wrapf(r.err, "failed to connect to %s", host)
		}
		return r.conn, nil
	case <-ctx.Done():
		go func() {
			if r := <-dialed; r.err == nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func (c *Client) nextLocalPort() uint16 {
	return uint16(firstLocalPort + c.port.Add(1)%(1<<16-firstLocalPort))
}
