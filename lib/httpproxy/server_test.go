package httpproxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/samber/oops"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const siteB32 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p"

// fakeNetwork connects "host:port" to the local servers in sites, and has the
// name site.i2p for siteB32.
type fakeNetwork struct {
	sites map[string]string
	err   error
}

func (n *fakeNetwork) Lookup(_ context.Context, host string) (string, error) {
	switch {
	case n.err != nil:
		return "", n.err
	case host == "site.i2p" || host == siteB32:
		return siteB32, nil
	default:
		return "", oops.Wrapf(ErrHostNotFound, "%s", host)
	}
}

func (n *fakeNetwork) Dial(_ context.Context, host string, port uint16) (net.Conn, error) {
	if n.err != nil {
		return nil, n.err
	}
	address, ok := n.sites[fmt.Sprintf("%s:%d", host, port)]
	if !ok {
		return nil, fmt.Errorf("unexpected connection to %s:%d", host, port)
	}
	return net.Dial("tcp", address)
}

// startProxy starts a proxy and returns its URL.
func startProxy(t *testing.T, outproxy string, network Network) *url.URL {
	t.Helper()
	s := NewServer("127.0.0.1:0", outproxy, network)
	require.NoError(t, s.Start())
	t.Cleanup(s.Stop)
	return &url.URL{Scheme: "http", Host: s.Addr().String()}
}

func browser(proxy *url.URL) *http.Client {
	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableCompression: true},
		Timeout:   10 * time.Second,
	}
}

// startSite starts a web server and returns its address and the last request.
func startSite(t *testing.T, handler http.HandlerFunc) (string, *http.Request) {
	t.Helper()
	last := new(http.Request)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*last = *r.Clone(context.Background())
		handler(w, r)
	}))
	t.Cleanup(site.Close)
	return site.Listener.Addr().String(), last
}

func hello(w http.ResponseWriter, _ *http.Request) {
	io.WriteString(w, "hello")
}

func get(t *testing.T, client *http.Client, address string, header http.Header) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, address, nil)
	require.NoError(t, err)
	if header != nil {
		req.Header = header
	}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

func TestI2PSiteGetsCleanRequest(t *testing.T) {
	address, last := startSite(t, hello)
	proxy := startProxy(t, "", &fakeNetwork{sites: map[string]string{siteB32 + ":80": address}})

	status, body := get(t, browser(proxy), "http://Site.i2p/path?a=1;b=2", http.Header{
		"User-Agent":          {"My Browser"},
		"Accept":              {"text/html"},
		"Accept-Encoding":     {"gzip"},
		"Accept-Language":     {"tlh"},
		"Referer":             {"http://site.i2p/from?x"},
		"Origin":              {"http://site.i2p"},
		"Via":                 {"something"},
		"X-Forwarded-For":     {"192.0.2.1"},
		"Proxy-Authorization": {"Basic abc"},
		"Cookie":              {"a=b"},
	})

	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "hello", body)
	assert.Equal(t, "/path?a=1;b=2", last.RequestURI)
	assert.Equal(t, siteB32, last.Host)
	assert.Equal(t, http.Header{
		"User-Agent":      {userAgentI2P},
		"Accept":          {"text/html"},
		"Accept-Encoding": {"gzip"},
		"Referer":         {"/from?x"},
		"Origin":          {"http://" + siteB32},
		"Cookie":          {"a=b"},
	}, last.Header)
}

func TestRefererOfOtherSiteIsRemoved(t *testing.T) {
	address, last := startSite(t, hello)
	proxy := startProxy(t, "", &fakeNetwork{sites: map[string]string{siteB32 + ":8080": address}})

	get(t, browser(proxy), "http://site.i2p:8080/", http.Header{"Referer": {"http://other.i2p/secret"}})

	assert.Empty(t, last.Header.Get("Referer"))
	assert.Equal(t, siteB32, last.Host)
}

func TestOtherSiteGoesToOutproxy(t *testing.T) {
	address, last := startSite(t, hello)
	proxy := startProxy(t, "outproxy.i2p", &fakeNetwork{sites: map[string]string{"outproxy.i2p:80": address}})

	status, body := get(t, browser(proxy), "http://example.com/path", http.Header{"User-Agent": {"My Browser"}})

	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "hello", body)
	assert.Equal(t, "http://example.com/path", last.RequestURI)
	assert.Equal(t, "example.com", last.Host)
	assert.Equal(t, userAgentOutproxy, last.UserAgent())
}

func TestRefusedRequests(t *testing.T) {
	tests := []struct {
		name     string
		outproxy string
		err      error
		address  string
		status   int
	}{
		{"no outproxy", "", nil, "http://example.com/", http.StatusServiceUnavailable},
		{"localhost", "outproxy.i2p", nil, "http://localhost:7650/", http.StatusForbidden},
		{"loopback", "outproxy.i2p", nil, "http://127.0.0.1/", http.StatusForbidden},
		{"loopback IPv6", "outproxy.i2p", nil, "http://[::1]/", http.StatusForbidden},
		{"local network", "outproxy.i2p", nil, "http://192.168.1.1/", http.StatusForbidden},
		{"no domain", "outproxy.i2p", nil, "http://router/", http.StatusForbidden},
		{"unknown I2P host", "outproxy.i2p", nil, "http://unknown.i2p/", http.StatusServiceUnavailable},
		{"I2P host with final dot", "outproxy.i2p", nil, "http://unknown.i2p./", http.StatusServiceUnavailable},
		{"no session", "", ErrNotReady, "http://site.i2p/", http.StatusServiceUnavailable},
		{"site offline", "", nil, "http://site.i2p/", http.StatusGatewayTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxy := startProxy(t, tt.outproxy, &fakeNetwork{err: tt.err})
			status, _ := get(t, browser(proxy), tt.address, nil)
			assert.Equal(t, tt.status, status)
		})
	}
}

func TestNotAProxyRequest(t *testing.T) {
	proxy := startProxy(t, "", &fakeNetwork{})
	status, _ := get(t, &http.Client{}, proxy.String(), nil)
	assert.Equal(t, http.StatusBadRequest, status)
}

func TestErrorPageEscapesHost(t *testing.T) {
	w := httptest.NewRecorder()
	writeFailure(w, "<script>.i2p", ErrHostNotFound)
	assert.NotContains(t, w.Body.String(), "<script>")
}

func TestConnectToI2PSite(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(hello))
	defer site.Close()
	proxy := startProxy(t, "", &fakeNetwork{sites: map[string]string{"site.i2p:443": site.Listener.Addr().String()}})

	client := site.Client()
	transport := client.Transport.(*http.Transport)
	transport.Proxy = http.ProxyURL(proxy)
	transport.TLSClientConfig.ServerName = "example.com"
	status, body := get(t, client, "https://site.i2p/", nil)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "hello", body)
}

func TestConnectThroughOutproxy(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(hello))
	defer site.Close()
	address, last := startSite(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com:443" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		conn, err := net.Dial("tcp", site.Listener.Addr().String())
		if err != nil {
			return
		}
		defer conn.Close()
		joinBrowser(w, conn, conn)
	})
	proxy := startProxy(t, "outproxy.i2p", &fakeNetwork{sites: map[string]string{"outproxy.i2p:80": address}})

	client := site.Client()
	client.Transport.(*http.Transport).Proxy = http.ProxyURL(proxy)
	status, body := get(t, client, "https://example.com/", nil)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "hello", body)
	assert.Empty(t, last.UserAgent())

	_, err := client.Get("https://refused.example.com/")
	assert.ErrorContains(t, err, http.StatusText(http.StatusGatewayTimeout))
}

func TestStopClosesConnections(t *testing.T) {
	site, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer site.Close()
	s := NewServer("127.0.0.1:0", "", &fakeNetwork{sites: map[string]string{"site.i2p:443": site.Addr().String()}})
	require.NoError(t, s.Start())
	conn, err := net.Dial("tcp", s.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	io.WriteString(conn, "CONNECT site.i2p:443 HTTP/1.1\r\nHost: site.i2p:443\r\n\r\n")
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(line, "HTTP/1.1 200 "), line)

	s.Stop()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.Copy(io.Discard, reader)
	assert.NoError(t, err)
}
