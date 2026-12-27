package httpproxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/samber/oops"
)

const (
	readHeaderTimeout = time.Minute
	browserIdleTime   = 2 * time.Minute
	streamIdleTime    = 30 * time.Second
	answerTimeout     = 5 * time.Minute
	defaultPort       = 80
)

// Network opens connections to .i2p hosts. Client implements it.
type Network interface {
	// Lookup returns the .b32.i2p name of a .i2p host.
	Lookup(ctx context.Context, host string) (string, error)
	// Dial opens a stream to a port of a .i2p host.
	Dial(ctx context.Context, host string, port uint16) (net.Conn, error)
}

// Server is the HTTP proxy that browsers connect to.
type Server struct {
	address  string
	outproxy string
	network  Network

	ctx       context.Context
	cancel    context.CancelFunc
	listener  net.Listener
	server    *http.Server
	transport *http.Transport
	forwarder *httputil.ReverseProxy
}

// NewServer creates a proxy that listens on address. outproxy is the .i2p host
// for requests to other than .i2p hosts, or empty to refuse them.
func NewServer(address, outproxy string, network Network) *Server {
	s := &Server{address: address, outproxy: outproxy, network: network}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	quiet := stdlog.New(io.Discard, "", 0)
	s.server = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       browserIdleTime,
		BaseContext:       func(net.Listener) context.Context { return s.ctx },
		ErrorLog:          quiet,
	}
	s.transport = &http.Transport{
		Proxy:                 s.outproxyFor,
		DialContext:           s.dial,
		DisableCompression:    true,
		IdleConnTimeout:       streamIdleTime,
		ResponseHeaderTimeout: answerTimeout,
	}
	s.forwarder = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.RawQuery = r.In.URL.RawQuery
		},
		Transport:     s.transport,
		FlushInterval: -1,
		ErrorLog:      quiet,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if isI2P(r.URL.Hostname()) {
				writeFailure(w, "The site", err)
			} else {
				writeFailure(w, "The outproxy", err)
			}
		},
	}
	return s
}

// Start opens the port and handles requests in the background.
func (s *Server) Start() error {
	listener, err := net.Listen("tcp", s.address)
	if err != nil {
		return oops.Wrapf(err, "failed to open the HTTP proxy port")
	}
	s.listener = listener
	go func() {
		if err := s.server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			log.WithError(err).Error("HTTP proxy stopped")
		}
	}()
	return nil
}

// Stop closes the port and all connections.
func (s *Server) Stop() {
	s.cancel()
	_ = s.server.Close()
	s.transport.CloseIdleConnections()
}

// Addr returns the address the proxy listens on. Start has to be called before.
func (s *Server) Addr() net.Addr {
	return s.listener.Addr()
}

// ServeHTTP handles a request from the browser.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.serveConnect(w, r)
		return
	}
	if r.URL.Scheme != "http" {
		writeError(w, http.StatusBadRequest, "Not a proxy request", "This is an HTTP proxy. Set it up as the proxy of your browser.")
		return
	}
	host, ok := s.checkHost(w, r.URL.Hostname())
	if !ok {
		return
	}

	out := r.Clone(r.Context())
	cleanHeaders(out.Header, r.URL)
	if isI2P(host) {
		b32, err := s.network.Lookup(r.Context(), host)
		if err != nil {
			writeFailure(w, host, err)
			return
		}
		hideHostname(out.Header, r.URL, b32)
		out.Header.Set("User-Agent", userAgentI2P)
		out.Host = b32
		out.URL.Host = b32
		if port := r.URL.Port(); port != "" {
			out.URL.Host = net.JoinHostPort(b32, port)
		}
	} else {
		out.Header.Set("User-Agent", userAgentOutproxy)
	}
	s.forwarder.ServeHTTP(w, out)
}

// checkHost returns the host in its normal form, or sends an error page and
// returns false if requests to it are not allowed.
func (s *Server) checkHost(w http.ResponseWriter, host string) (string, bool) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	switch {
	case strings.ContainsFunc(host, func(c rune) bool { return c <= ' ' || c > '~' }):
		writeError(w, http.StatusBadRequest, "Invalid address", "The host name contains characters that are not allowed.")
	case isI2P(host):
		return host, true
	case isLocal(host):
		writeError(w, http.StatusForbidden, "Request denied", "Local addresses can't be opened through the I2P proxy. Exclude them in the proxy settings of your browser.")
	case s.outproxy == "":
		writeError(w, http.StatusServiceUnavailable, "No outproxy", host+" is not inside I2P, and no outproxy is configured.")
	default:
		return host, true
	}
	return "", false
}

func isI2P(host string) bool {
	return strings.HasSuffix(host, ".i2p")
}

// isLocal reports whether host is on this machine or in the local network.
func isLocal(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
	}
	return !strings.Contains(host, ".") || strings.HasSuffix(host, ".localhost")
}

// outproxyFor tells the transport which requests go to the outproxy.
func (s *Server) outproxyFor(r *http.Request) (*url.URL, error) {
	if isI2P(r.URL.Hostname()) {
		return nil, nil
	}
	return &url.URL{Scheme: "http", Host: s.outproxy}, nil
}

// dial opens the transport's connections, to an I2P site or the outproxy.
func (s *Server) dial(ctx context.Context, _, address string) (net.Conn, error) {
	host, port, err := splitHostPort(address)
	if err != nil {
		return nil, err
	}
	return s.network.Dial(ctx, host, port)
}

func splitHostPort(address string) (string, uint16, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, err
	}
	number, err := strconv.ParseUint(port, 10, 16)
	return host, uint16(number), err
}

// writeFailure sends the error page for a request that did not get an answer
// from host.
func writeFailure(w http.ResponseWriter, host string, err error) {
	log.WithError(err).Debug("HTTP proxy request failed")
	switch {
	case errors.Is(err, ErrNotReady):
		writeError(w, http.StatusServiceUnavailable, "Router not ready", "The router is still starting. Try again in a minute.")
	case errors.Is(err, ErrHostNotFound):
		writeError(w, http.StatusServiceUnavailable, "Host not found", host+" is not in the address book, or not online.")
	default:
		writeError(w, http.StatusGatewayTimeout, "Host not reachable", host+" did not answer. It may be offline or busy, try again later.")
	}
}

// serveConnect connects the browser with an I2P site or, by way of the
// outproxy, with another site. Browsers use this for HTTPS.
func (s *Server) serveConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitHostPort(r.Host)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Invalid address", "The request has no valid host and port.")
		return
	}
	host, ok := s.checkHost(w, host)
	if !ok {
		return
	}

	next, nextPort := host, port
	if !isI2P(host) {
		next, nextPort = s.outproxy, defaultPort
	}
	conn, err := s.network.Dial(r.Context(), next, nextPort)
	if err != nil {
		writeFailure(w, next, err)
		return
	}
	defer conn.Close()
	defer context.AfterFunc(s.ctx, func() { conn.Close() })()

	fromSite := bufio.NewReader(conn)
	if !isI2P(host) {
		if err := askOutproxy(conn, fromSite, net.JoinHostPort(host, strconv.Itoa(int(port)))); err != nil {
			writeFailure(w, next, err)
			return
		}
	}
	joinBrowser(w, conn, fromSite)
}

// askOutproxy has the outproxy connect to target.
func askOutproxy(conn net.Conn, reader *bufio.Reader, target string) error {
	_ = conn.SetDeadline(time.Now().Add(answerTimeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		return oops.Wrapf(err, "failed to send request to outproxy")
	}
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return oops.Wrapf(err, "no answer from outproxy")
	}
	if resp.StatusCode != http.StatusOK {
		return oops.Errorf("outproxy refused the connection: %s", resp.Status)
	}
	return nil
}

// joinBrowser copies between the browser and the site until one of them closes.
func joinBrowser(w http.ResponseWriter, site net.Conn, fromSite io.Reader) {
	browser, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		log.WithError(err).Error("failed to take over the browser connection")
		return
	}
	defer browser.Close()
	if _, err := io.WriteString(browser, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(site, buffered)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(browser, fromSite)
		done <- struct{}{}
	}()
	<-done
}
