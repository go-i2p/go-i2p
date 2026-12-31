//go:build unix

package netdb

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/common/signature"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// reachableRouterInfo creates a RouterInfo with a complete address.
func reachableRouterInfo(t *testing.T, caps string) *router_info.RouterInfo {
	t.Helper()
	addr := testutil.DefaultRouterAddressConfig()
	addr.Options = map[string]string{"host": "192.0.2.1", "port": "12345"}
	return testutil.CreateSignedTestRouterInfo(t, map[string]string{"caps": caps}, &addr)
}

// saveTestRouterInfos stores count RouterInfos in dir.
func saveTestRouterInfos(t *testing.T, dir, caps string, count int) {
	t.Helper()
	db := NewStdNetDB(dir)
	defer db.Stop()
	require.NoError(t, db.Create())
	for range count {
		require.NoError(t, db.SaveEntry(&Entry{RouterInfo: reachableRouterInfo(t, caps)}))
	}
}

// startTestLoad makes db look as if the load of its files were still running.
func startTestLoad(t *testing.T, db *StdNetDB) (finish func()) {
	t.Helper()
	files := db.listRouterInfoFiles()
	load := newRouterInfoLoad(context.Background(), files)
	db.riLoad.Store(load)
	return sync.OnceFunc(func() {
		db.riLoad.Store(nil)
		close(load.done)
	})
}

// testRouterInfoVersions returns two RouterInfos of one router, the second one newer.
func testRouterInfoVersions(t *testing.T) (older, newer router_info.RouterInfo) {
	t.Helper()
	first, key := testutil.CreateSignedTestRouterInfoAndKey(t, nil, nil)
	second, err := router_info.NewRouterInfo(first.RouterIdentity(), first.Published().Time().Add(time.Minute),
		first.RouterAddresses(), map[string]string{"router.version": "0.9.67", "netId": "2"},
		key, signature.SIGNATURE_TYPE_EDDSA_SHA512_ED25519)
	require.NoError(t, err)
	return *first, *second
}

// TestLoadRouterInfoFiles_StartsBeforeAllAreLoaded verifies that a file that cannot
// be read yet does not hold up a start with enough other RouterInfos.
func TestLoadRouterInfoFiles_StartsBeforeAllAreLoaded(t *testing.T) {
	const count = routerInfosToStart + routerInfoLoadWorkers
	dir := t.TempDir()
	saveTestRouterInfos(t, dir, "LR", count)
	db := NewStdNetDB(dir)
	defer db.Stop()
	last := testutil.CreateSignedTestRouterInfo(t, nil, nil)
	hash, err := last.IdentHash()
	require.NoError(t, err)
	fifo := routerInfoFile{path: db.SkiplistFile(hash), hash: hash}
	files := append(db.listRouterInfoFiles(), fifo)
	require.NoError(t, syscall.Mkfifo(fifo.path, 0o600))

	ready := make(chan struct{})
	go func() {
		db.loadRouterInfoFiles(files)
		close(ready)
	}()
	select {
	case <-ready:
	case <-time.After(time.Minute):
		t.Error("the start waits for every file")
	}

	writer, err := os.OpenFile(fifo.path, os.O_WRONLY, 0)
	require.NoError(t, err)
	require.NoError(t, (&Entry{RouterInfo: last}).Serialize(writer))
	require.NoError(t, writer.Close())
	<-ready
	require.NoError(t, db.waitForRouterInfos(context.Background()))
	assert.Equal(t, count+1, db.Size())
}

// TestLoadExistingRouterInfos_WaitsWithoutUsableRouterInfos verifies that RouterInfos
// that cannot be used in tunnels do not count as enough to start.
func TestLoadExistingRouterInfos_WaitsWithoutUsableRouterInfos(t *testing.T) {
	dir := t.TempDir()
	saveTestRouterInfos(t, dir, "LU", routerInfosToStart+100)
	db := NewStdNetDB(dir)
	defer db.Stop()
	require.NoError(t, db.loadExistingRouterInfos())
	assert.Equal(t, routerInfosToStart+100, db.Size())
}

// TestStop_EndsRouterInfoLoad verifies that Stop ends the load and waits for it, and
// that the next start of the same NetDB loads the rest.
func TestStop_EndsRouterInfoLoad(t *testing.T) {
	const count = routerInfosToStart + routerInfoLoadWorkers + 50
	dir := t.TempDir()
	saveTestRouterInfos(t, dir, "LR", count)
	db := NewStdNetDB(dir)
	files := db.listRouterInfoFiles()
	blocked := files[count-50]
	content, err := os.ReadFile(blocked.path)
	require.NoError(t, err)
	require.NoError(t, os.Remove(blocked.path))
	require.NoError(t, syscall.Mkfifo(blocked.path, 0o600))
	db.loadRouterInfoFiles(files)
	load := db.riLoad.Load()
	require.NotNil(t, load)
	writer, err := os.OpenFile(blocked.path, os.O_WRONLY, 0) // waits for the reader
	require.NoError(t, err)

	stopped := make(chan struct{})
	go func() {
		db.Stop()
		close(stopped)
	}()
	<-load.ctx.Done()
	_, err = writer.Write(content)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	<-stopped
	assert.Nil(t, db.riLoad.Load())
	assert.Equal(t, count-49, db.Size())

	require.NoError(t, db.Ensure())
	require.NoError(t, db.waitForRouterInfos(context.Background()))
	assert.Equal(t, count, db.Size())
}

// TestRouterInfoLoad_KeepsNewestRouterInfo verifies that neither a file nor a
// message with an older RouterInfo replaces a newer one while files are loading.
func TestRouterInfoLoad_KeepsNewestRouterInfo(t *testing.T) {
	older, newer := testRouterInfoVersions(t)
	hash, err := older.IdentHash()
	require.NoError(t, err)

	for name, versions := range map[string][2]router_info.RouterInfo{
		"newer from network": {older, newer},
		"newer in file":      {newer, older},
	} {
		t.Run(name, func(t *testing.T) {
			db := newTestStdNetDB(t)
			writeRouterInfoFileToNetDB(t, db, versions[0])
			defer startTestLoad(t, db)()

			db.StoreRouterInfo(versions[1])
			file := routerInfoFile{path: db.SkiplistFile(hash), hash: hash}
			db.loadRouterInfoFile(file)

			entry, _ := db.riCache.get(hash)
			require.NotNil(t, entry.RouterInfo)
			assert.Equal(t, newer.Published().Time(), entry.RouterInfo.Published().Time())
			expiry, _ := db.riCache.getExpiry(hash)
			assert.Equal(t, newer.Published().Time().Add(RouterInfoMaxAge), expiry)
			saved, err := db.loadAndParseRouterInfo(file.path)
			require.NoError(t, err)
			assert.Equal(t, newer.Published().Time(), saved.Published().Time())
		})
	}
}

// TestGetRouterInfo_TracksExpirationDuringLoad verifies that a RouterInfo read ahead
// of the load can expire like the others.
func TestGetRouterInfo_TracksExpirationDuringLoad(t *testing.T) {
	db := newTestStdNetDB(t)
	hash := writeRouterInfoFileToNetDB(t, db, *testutil.CreateSignedTestRouterInfo(t, nil, nil))
	defer startTestLoad(t, db)()

	require.NotNil(t, db.GetRouterInfo(hash))
	_, found := db.riCache.getExpiry(hash)
	assert.True(t, found)
}

// TestRouterInfoLoad_LeavesRefreshedPeerOut verifies that the load does not bring
// back a RouterInfo that was dropped as stale.
func TestRouterInfoLoad_LeavesRefreshedPeerOut(t *testing.T) {
	db := newTestStdNetDB(t)
	hash := writeRouterInfoFileToNetDB(t, db, *testutil.CreateSignedTestRouterInfo(t, nil, nil))
	db.RequestRouterInfoRefresh(hash)
	require.NoError(t, db.loadExistingRouterInfos())
	assert.Zero(t, db.Size())
}

// TestSelectFloodfillRouters_DuringLoad verifies that the closest floodfills are
// found although their files have not been loaded.
func TestSelectFloodfillRouters_DuringLoad(t *testing.T) {
	db := newTestStdNetDB(t)
	var hashes []common.Hash
	for range 5 {
		ri := createTestRouterInfoWithOptions(t, map[string]string{"caps": "XfR", "netId": "2"})
		hashes = append(hashes, writeRouterInfoFileToNetDB(t, db, *ri))
	}
	defer startTestLoad(t, db)()

	for _, target := range hashes {
		got, err := db.SelectFloodfillRouters(target, 1)
		require.NoError(t, err)
		require.Len(t, got, 1)
		hash, err := got[0].IdentHash()
		require.NoError(t, err)
		assert.Equal(t, target, hash)
	}
}

// TestReseed_WaitsForRouterInfoLoad verifies that a count that is low only because
// files are still loading does not cause a reseed.
func TestReseed_WaitsForRouterInfoLoad(t *testing.T) {
	db := newTestStdNetDB(t)
	finish := startTestLoad(t, db)
	defer finish()
	bootstrapper := &countingBootstrap{}

	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	require.Error(t, db.ReseedWithContext(stopped, bootstrapper, 2))

	addRouterInfoEntries(db, 3)
	finish()
	require.NoError(t, db.ReseedWithContext(context.Background(), bootstrapper, 2))
	assert.Zero(t, bootstrapper.calls)
}

type countingBootstrap struct{ calls int }

func (b *countingBootstrap) GetPeers(context.Context, int) ([]router_info.RouterInfo, error) {
	b.calls++
	return nil, nil
}

// TestListRouterInfoFiles verifies that the root directory is read too and that
// files with a broken name are left out.
func TestListRouterInfoFiles(t *testing.T) {
	db := newTestStdNetDB(t)
	hash := writeRouterInfoFileToNetDB(t, db, *testutil.CreateSignedTestRouterInfo(t, nil, nil))
	inRoot := filepath.Join(db.Path(), filepath.Base(db.SkiplistFile(hash)))
	require.NoError(t, os.WriteFile(inRoot, nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(db.Path(), "routerInfo-!.dat"), nil, 0o600))

	files := db.listRouterInfoFiles()
	require.Len(t, files, 2)
	assert.Equal(t, inRoot, files[0].path)
	assert.True(t, strings.EqualFold(db.SkiplistFile(hash), files[1].path))
	assert.Equal(t, hash, files[1].hash)
}

// TestRouterInfosCanBeSelected verifies that the selections find a RouterInfo from a
// file as well as one from the network. They may rely on what [entryCache.put] sets.
func TestRouterInfosCanBeSelected(t *testing.T) {
	ri := *reachableRouterInfo(t, "XfR")
	hash, err := ri.IdentHash()
	require.NoError(t, err)

	for name, add := range map[string]func(*testing.T, *StdNetDB){
		"from file": func(t *testing.T, db *StdNetDB) {
			writeRouterInfoFileToNetDB(t, db, ri)
			require.NoError(t, db.loadExistingRouterInfos())
		},
		"from network": func(t *testing.T, db *StdNetDB) {
			raw, err := ri.Bytes()
			require.NoError(t, err)
			compressed, err := gzipCompress(raw)
			require.NoError(t, err)
			data := append(binary.BigEndian.AppendUint16(nil, uint16(len(compressed))), compressed...)
			require.NoError(t, db.StoreRouterInfoFromMessage(hash, data, i2np.DatabaseStoreTypeRouterInfo))
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := newTestStdNetDB(t)
			add(t, db)

			floodfills, err := db.SelectFloodfillRouters(hash, 1)
			assert.NoError(t, err)
			assert.Len(t, floodfills, 1)
			hops, err := db.SelectPeers(1, nil)
			assert.NoError(t, err)
			assert.Len(t, hops, 1)
		})
	}
}

// TestAddRouterInfoToCache_NewestStays verifies that of two RouterInfos added at the
// same time the newer one stays, with its expiration time.
func TestAddRouterInfoToCache_NewestStays(t *testing.T) {
	older, newer := testRouterInfoVersions(t)
	hash, err := older.IdentHash()
	require.NoError(t, err)

	for range 2000 {
		db := &StdNetDB{riCache: newEntryCache(10, admissionConfig{})}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for _, ri := range []router_info.RouterInfo{older, newer} {
			wg.Go(func() {
				<-start
				db.addRouterInfoToCache(hash, ri)
			})
		}
		close(start)
		wg.Wait()

		entry, _ := db.riCache.get(hash)
		require.Equal(t, newer.Published().Time(), entry.RouterInfo.Published().Time())
		expiry, _ := db.riCache.getExpiry(hash)
		require.Equal(t, newer.Published().Time().Add(RouterInfoMaxAge), expiry)
	}
}
