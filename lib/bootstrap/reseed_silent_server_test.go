package bootstrap

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/go-i2p/go-i2p/lib/netdb/reseed"
	"github.com/go-i2p/su3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testReseedSigner = "reseed-test@mail.i2p"

// testReseedKey is shared because the reseed package loads its certificates once.
var testReseedKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
})

// fakeReseed is a set of local HTTPS reseed servers that share one signing key.
type fakeReseed struct {
	t       *testing.T
	key     *rsa.PrivateKey
	servers []*config.ReseedConfig
	asked   []*atomic.Int32
}

func newFakeReseed(t *testing.T) *fakeReseed {
	t.Helper()
	key, err := testReseedKey()
	require.NoError(t, err)
	signer, err := su3.NewSigningCertificate(testReseedSigner, key)
	require.NoError(t, err)

	tlsServer := httptest.NewTLSServer(http.NotFoundHandler())
	tlsCert := tlsServer.Certificate().Raw
	tlsServer.Close()

	certFS := func(der []byte) reseed.CertificateFSProvider {
		data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		return func() (fs.FS, error) { return fstest.MapFS{"test.crt": {Data: data}}, nil }
	}
	reseed.SetCertificateProvider(certFS(signer))
	reseed.SetSSLCertificateProvider(certFS(tlsCert))
	t.Cleanup(func() {
		reseed.SetCertificateProvider(nil)
		reseed.SetSSLCertificateProvider(nil)
	})
	return &fakeReseed{t: t, key: key}
}

func (f *fakeReseed) add(handler http.HandlerFunc) {
	asked := &atomic.Int32{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		handler(w, r)
	}))
	f.t.Cleanup(server.Close)
	f.asked = append(f.asked, asked)
	f.servers = append(f.servers, &config.ReseedConfig{URL: server.URL + "/"})
}

// addGood adds a server that answers with a signed bundle of n RouterInfos.
func (f *fakeReseed) addGood(n int) {
	bundle := f.bundle(n)
	f.add(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(bundle) })
}

// addTrickling adds a server that spreads its bundle over the given time.
func (f *fakeReseed) addTrickling(n int, over time.Duration) {
	const parts = 20
	bundle := f.bundle(n)
	f.add(func(w http.ResponseWriter, _ *http.Request) {
		for i := range parts {
			_, _ = w.Write(bundle[len(bundle)*i/parts : len(bundle)*(i+1)/parts])
			_ = http.NewResponseController(w).Flush()
			time.Sleep(over / parts)
		}
	})
}

func (f *fakeReseed) addFailing() {
	f.add(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
}

func (f *fakeReseed) addSilent() {
	f.add(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
}

func (f *fakeReseed) bundle(n int) []byte {
	var content bytes.Buffer
	archive := zip.NewWriter(&content)
	for i := range n {
		raw, err := createSignedTestRouterInfo(f.t, nil).Bytes()
		require.NoError(f.t, err)
		entry, err := archive.Create(fmt.Sprintf("routerInfo-%d.dat", i))
		require.NoError(f.t, err)
		_, err = entry.Write(raw)
		require.NoError(f.t, err)
	}
	require.NoError(f.t, archive.Close())

	file := su3.New()
	file.SetContent(content.Bytes())
	file.SetSignerID(testReseedSigner)
	require.NoError(f.t, file.SetVersion(strconv.FormatInt(time.Now().Unix(), 10)))
	file.SetFileType(su3.ZIP)
	file.SetContentType(su3.RESEED)
	file.SetSignatureType(su3.RSA_SHA256_2048)
	require.NoError(f.t, file.Sign(f.key))
	data, err := file.MarshalBinary()
	require.NoError(f.t, err)
	return data
}

func (f *fakeReseed) bootstrap() *ReseedBootstrap {
	return NewReseedBootstrap(&config.BootstrapConfig{
		ReseedServers:        f.servers,
		MinReseedServers:     config.DefaultMinReseedServers,
		ReseedStrategy:       config.ReseedStrategyUnion,
		EmergencyReseedFloor: 2,
	})
}

// TestGetPeers_SilentReseedServers verifies that servers which never answer do not
// keep the working ones from being asked.
func TestGetPeers_SilentReseedServers(t *testing.T) {
	f := newFakeReseed(t)
	for range maxConcurrentReseedServers {
		f.addSilent()
	}
	f.addGood(2)
	f.addGood(2)
	rb := f.bootstrap()
	for _, server := range f.servers[:maxConcurrentReseedServers] {
		rb.health.recordSuccess(server.URL, time.Second) // ask the silent ones first
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	peers, err := rb.GetPeers(ctx, 0)
	require.NoError(t, err)
	assert.Len(t, peers, 4, "both working servers should be used")
}

// TestMultiServerReseed_SlowDownload verifies that a slow download counts as a sign
// of life: no more servers are asked while it runs.
func TestMultiServerReseed_SlowDownload(t *testing.T) {
	f := newFakeReseed(t)
	for range maxConcurrentReseedServers {
		f.addTrickling(2, 2*reseedHedgeDelay)
	}
	f.addFailing()
	rb := f.bootstrap()
	for _, server := range f.servers[:maxConcurrentReseedServers] {
		rb.health.recordSuccess(server.URL, time.Second) // ask the slow ones first
	}
	rb.config.MinReseedServers = 1

	peers, err := rb.MultiServerReseed(context.Background(), 0)
	require.NoError(t, err)
	assert.NotEmpty(t, peers)
	assert.Zero(t, f.asked[maxConcurrentReseedServers].Load(), "another server was asked")
}
