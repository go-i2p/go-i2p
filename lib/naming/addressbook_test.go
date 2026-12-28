package naming

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// builtinHosts returns the destinations of the built-in names in base64.
func builtinHosts(t *testing.T) map[string]string {
	t.Helper()
	data, err := defaultHostsFS.ReadFile("hosts.txt")
	require.NoError(t, err)
	hosts := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		if name, dest, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			hosts[name] = dest
		}
	}
	return hosts
}

func addressBookResolver(t *testing.T, dir string) *HostsTxtResolver {
	t.Helper()
	r, err := NewHostsTxtResolver()
	require.NoError(t, err)
	require.NoError(t, r.LoadAddressBooksFromDir(dir))
	return r
}

func subscribe(t *testing.T, dir string, urls ...string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, subscriptionsFile), []byte(strings.Join(urls, "\n")), 0o600))
}

// makeDue makes a downloaded list old enough for the next download.
func makeDue(t *testing.T, dir, url string) {
	t.Helper()
	old := time.Now().Add(-SubscriptionInterval)
	require.NoError(t, os.Chtimes(subscriptionFile(dir, url), old, old))
}

// TestAddressBook_ChangesWithoutRestart verifies that names the user adds or
// removes count at the next lookup.
func TestAddressBook_ChangesWithoutRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), AddressBookDir)
	r := addressBookResolver(t, dir)
	_, err := r.ResolveHostname("mine.i2p")
	require.Error(t, err)

	require.NoError(t, os.Mkdir(dir, 0o700))
	path := filepath.Join(dir, "hosts.txt")
	require.NoError(t, os.WriteFile(path, []byte("mine.i2p=AAAA\nzzz.i2p=BBBB\n"), 0o600))
	_, err = r.ResolveHostname("mine.i2p")
	assert.NoError(t, err)
	dest, err := r.ResolveHostname("zzz.i2p")
	require.NoError(t, err)
	assert.Len(t, dest, 3, "the user's file should win over the built-in name")

	require.NoError(t, os.Remove(path))
	_, err = r.ResolveHostname("mine.i2p")
	assert.Error(t, err)
	dest, err = r.ResolveHostname("zzz.i2p")
	require.NoError(t, err)
	assert.Greater(t, len(dest), 3)
}

// TestUpdateSubscriptions verifies the order of the lists, that only valid
// names are taken, and that a resolver sees them without a restart.
func TestUpdateSubscriptions(t *testing.T) {
	hosts := builtinHosts(t)
	lists := map[string]string{
		"/1": "# comment\nboth.i2p=" + hosts["zzz.i2p"] + "#!date=1700000000\nzzz.i2p=" + hosts["stats.i2p"] +
			"\nbroken.i2p=AAAA\nexample.com=" + hosts["zzz.i2p"] + "\nabc.b32.i2p=" + hosts["zzz.i2p"] + "\n",
		"/2": "both.i2p=" + hosts["stats.i2p"] + "\nsecond.i2p=" + hosts["stats.i2p"] + "\nuser.i2p=" + hosts["stats.i2p"] + "\n",
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, _ = w.Write([]byte(lists[req.URL.Path]))
	}))
	defer server.Close()

	dir := t.TempDir()
	subscribe(t, dir, "# my lists", server.URL+"/1", "", server.URL+"/2")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "hosts.txt"), []byte("user.i2p=AAAA\n"), 0o600))
	r := addressBookResolver(t, dir)
	builtin := r.Size() - 1

	require.True(t, SubscriptionsDue(dir))
	require.NoError(t, UpdateSubscriptions(context.Background(), dir, server.Client()))
	assert.False(t, SubscriptionsDue(dir))

	resolved := func(name string) string {
		dest, err := r.ResolveHostname(name)
		require.NoError(t, err, name)
		return DestinationToB32(dest)
	}
	zzz, stats := resolved("zzz.i2p"), resolved("stats.i2p")
	assert.NotEqual(t, zzz, stats, "a list must not replace a built-in name")
	assert.Equal(t, zzz, resolved("both.i2p"), "the first list should win")
	assert.Equal(t, stats, resolved("second.i2p"))
	assert.NotEqual(t, stats, resolved("user.i2p"), "a list must not replace the user's name")
	assert.Equal(t, builtin+3, r.Size(), "only valid names should be added")
}

// TestUpdateSubscriptions_NotModified verifies that a list is only downloaded
// again when it is due and has changed.
func TestUpdateSubscriptions_NotModified(t *testing.T) {
	list, requests := "one.i2p="+builtinHosts(t)["zzz.i2p"]+"\n", 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requests++
		if req.Header.Get("If-None-Match") == `"1"` && req.Header.Get("If-Modified-Since") == "yesterday" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"1"`)
		w.Header().Set("Last-Modified", "yesterday")
		_, _ = w.Write([]byte(list))
	}))
	defer server.Close()

	dir := t.TempDir()
	subscribe(t, dir, server.URL)
	for range 2 {
		require.NoError(t, UpdateSubscriptions(context.Background(), dir, server.Client()))
	}
	assert.Equal(t, 1, requests)

	makeDue(t, dir, server.URL)
	require.True(t, SubscriptionsDue(dir))
	require.NoError(t, UpdateSubscriptions(context.Background(), dir, server.Client()))
	assert.Equal(t, 2, requests)
	assert.False(t, SubscriptionsDue(dir))
	_, err := addressBookResolver(t, dir).ResolveHostname("one.i2p")
	assert.NoError(t, err)
}

// TestUpdateSubscriptions_KeepsListOnFailure verifies that bad answers don't
// replace a list, and that the list stays due.
func TestUpdateSubscriptions_KeepsListOnFailure(t *testing.T) {
	list := "one.i2p=" + builtinHosts(t)["zzz.i2p"] + "\n"
	answers := []func(w http.ResponseWriter){
		func(w http.ResponseWriter) { _, _ = w.Write([]byte(list)) },
		func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) },
		func(w http.ResponseWriter) { _, _ = w.Write([]byte("<html>key=value</html>")) },
		func(w http.ResponseWriter) {
			w.Header().Set("Content-Length", "100000")
			_, _ = w.Write([]byte("two.i2p=" + list[len("one.i2p="):]))
		},
	}
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		answers[requests](w)
		requests++
	}))
	defer server.Close()

	dir := t.TempDir()
	subscribe(t, dir, server.URL)
	require.NoError(t, UpdateSubscriptions(context.Background(), dir, server.Client()))
	r := addressBookResolver(t, dir)
	for range answers[1:] {
		makeDue(t, dir, server.URL)
		assert.Error(t, UpdateSubscriptions(context.Background(), dir, server.Client()))
		assert.True(t, SubscriptionsDue(dir))
		_, err := r.ResolveHostname("one.i2p")
		assert.NoError(t, err)
		_, err = r.ResolveHostname("two.i2p")
		assert.Error(t, err)
	}
}

func TestUpdateSubscriptions_SlowServer(t *testing.T) {
	list, saved := "one.i2p="+builtinHosts(t)["zzz.i2p"]+"\n", make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/slow" {
			select {
			case <-saved:
			case <-req.Context().Done():
			}
			return
		}
		_, _ = w.Write([]byte(list))
	}))
	defer server.Close()

	dir := t.TempDir()
	subscribe(t, dir, server.URL+"/slow", server.URL+"/fast")
	r := addressBookResolver(t, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- UpdateSubscriptions(ctx, dir, server.Client()) }()

	assert.Eventually(t, func() bool {
		_, err := r.ResolveHostname("one.i2p")
		return err == nil
	}, 5*time.Second, 10*time.Millisecond, "a slow server must not delay the other list")
	close(saved)
	assert.Error(t, <-done)
}

func TestSubscriptions_Settings(t *testing.T) {
	dir := t.TempDir()
	assert.Equal(t, DefaultSubscriptions, subscriptionURLs(dir))
	assert.True(t, SubscriptionsDue(dir))

	subscribe(t, dir)
	assert.Empty(t, subscriptionURLs(dir))
	assert.False(t, SubscriptionsDue(dir), "an empty file should turn subscriptions off")
}

// TestDefaultSubscriptions_AreBuiltIn verifies that the servers of the default
// lists are known before the first download.
func TestDefaultSubscriptions_AreBuiltIn(t *testing.T) {
	hosts := builtinHosts(t)
	for _, url := range DefaultSubscriptions {
		name, _, _ := strings.Cut(strings.TrimPrefix(url, "http://"), "/")
		assert.Contains(t, hosts, name)
	}
}
