package netdb

import (
	"encoding/binary"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestStoreRouterInfo_ReplacesOldestWhenFull verifies that a full NetDB drops the
// RouterInfo published longest ago for a newer one, and keeps it over an older one.
func TestStoreRouterInfo_ReplacesOldestWhenFull(t *testing.T) {
	db := NewStdNetDB(t.TempDir())
	require.NoError(t, db.Ensure())
	db.SetMaxRouterInfos(2)
	source := common.Hash{1}

	store := func() (common.Hash, error) {
		ri := createTestRouterInfoWithOptions(t, map[string]string{"caps": "LR", "netId": "2", "router.version": "0.9.67"})
		hash, err := ri.IdentHash()
		require.NoError(t, err)
		raw, err := ri.Bytes()
		require.NoError(t, err)
		compressed, err := gzipCompress(raw)
		require.NoError(t, err)
		payload := binary.BigEndian.AppendUint16(nil, uint16(len(compressed)))
		return hash, db.StoreRouterInfoFromMessageWithSource(hash, append(payload, compressed...), i2np.DatabaseStoreTypeRouterInfo, source)
	}

	oldest, err := store()
	require.NoError(t, err)
	db.trackRouterInfoExpiration(oldest, time.Now().Add(-2*time.Hour))
	older, err := store()
	require.NoError(t, err)
	db.trackRouterInfoExpiration(older, time.Now().Add(-time.Hour))

	newest, err := store()
	require.NoError(t, err)
	_, found := db.riCache.get(newest)
	assert.True(t, found, "a newer RouterInfo should be stored")
	_, found = db.riCache.get(oldest)
	assert.False(t, found, "the oldest RouterInfo should be dropped")
	assert.NoFileExists(t, db.SkiplistFile(oldest))
	_, found = db.riCache.get(older)
	assert.True(t, found, "only one RouterInfo should be dropped")

	db.trackRouterInfoExpiration(older, time.Now().Add(time.Hour))
	db.trackRouterInfoExpiration(newest, time.Now().Add(time.Hour))
	_, err = store()
	assert.Error(t, err, "a RouterInfo older than all others should be refused")
	assert.Equal(t, 2, db.riCache.count())
}

// TestLoadExistingRouterInfos_TracksExpiration verifies that RouterInfos loaded from
// disk can expire and be replaced like those received from the network.
func TestLoadExistingRouterInfos_TracksExpiration(t *testing.T) {
	dir := t.TempDir()
	db := NewStdNetDB(dir)
	require.NoError(t, db.Ensure())
	ri := createTestRouterInfoWithOptions(t, map[string]string{"caps": "LR", "netId": "2", "router.version": "0.9.67"})
	hash, err := ri.IdentHash()
	require.NoError(t, err)
	db.StoreRouterInfo(*ri)
	want, found := db.riCache.getExpiry(hash)
	require.True(t, found)

	restarted := NewStdNetDB(dir)
	require.NoError(t, restarted.Ensure())
	require.Equal(t, 1, restarted.riCache.count())
	got, found := restarted.riCache.getExpiry(hash)
	assert.True(t, found, "a loaded RouterInfo should have an expiration time")
	assert.Equal(t, want, got)
}
