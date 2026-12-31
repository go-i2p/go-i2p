// Tests for BUG-5: the file/local-import paths (disk load and reseed) must
// enforce the netdb.net_id filter on RouterInfos, matching i2pd, which deletes
// RouterInfos advertising a foreign netId when importing them from disk.

package netdb

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeRouterInfoFileToNetDB writes ri as a framed Entry at the skiplist path
// for its identity hash, simulating a netDb directory imported from another
// router (e.g. shared with a Java I2P or i2pd node).
func writeRouterInfoFileToNetDB(t *testing.T, db *StdNetDB, ri router_info.RouterInfo) common.Hash {
	t.Helper()
	hash, err := ri.IdentHash()
	require.NoError(t, err)

	fpath := db.SkiplistFile(hash)
	require.NoError(t, os.MkdirAll(filepath.Dir(fpath), 0o700))

	f, err := os.Create(fpath)
	require.NoError(t, err)
	defer f.Close()
	require.NoError(t, (&Entry{RouterInfo: &ri}).Serialize(f))
	return hash
}

// TestLoadExistingRouterInfos_RejectsForeignNetID verifies that a RouterInfo
// file advertising a foreign netId is not loaded from disk into the NetDB,
// while a RouterInfo for the expected network is.
func TestLoadExistingRouterInfos_RejectsForeignNetID(t *testing.T) {
	tmpDir := t.TempDir()
	db := NewStdNetDB(tmpDir)
	require.NoError(t, db.Create())

	ownRI := *testutil.CreateSignedTestRouterInfo(t, nil, nil)
	foreignRI := *testutil.CreateSignedTestRouterInfo(t, map[string]string{"netId": "42"}, nil)

	ownHash := writeRouterInfoFileToNetDB(t, db, ownRI)
	foreignHash := writeRouterInfoFileToNetDB(t, db, foreignRI)

	require.NoError(t, db.loadExistingRouterInfos(context.Background()))

	_, ownLoaded := db.riCache.get(ownHash)
	assert.True(t, ownLoaded, "own-network RouterInfo should load from disk")
	_, foreignLoaded := db.riCache.get(foreignHash)
	assert.False(t, foreignLoaded, "foreign-netId RouterInfo should not load from disk")
}

// TestLoadExistingRouterInfos_RespectsConfiguredNetID verifies the disk-load
// filter follows the configured netdb.net_id: after SetNetID("3"), a netId=3
// RouterInfo loads and the production netId=2 one does not.
func TestLoadExistingRouterInfos_RespectsConfiguredNetID(t *testing.T) {
	tmpDir := t.TempDir()
	db := NewStdNetDB(tmpDir)
	require.NoError(t, db.Create())
	db.SetNetID("3")

	testnetRI := *testutil.CreateSignedTestRouterInfo(t, map[string]string{"netId": "3"}, nil)
	prodRI := *testutil.CreateSignedTestRouterInfo(t, map[string]string{"netId": "2"}, nil)

	testnetHash := writeRouterInfoFileToNetDB(t, db, testnetRI)
	prodHash := writeRouterInfoFileToNetDB(t, db, prodRI)

	require.NoError(t, db.loadExistingRouterInfos(context.Background()))

	_, testnetLoaded := db.riCache.get(testnetHash)
	assert.True(t, testnetLoaded, "testnet RouterInfo should load when netdb.net_id=3")
	_, prodLoaded := db.riCache.get(prodHash)
	assert.False(t, prodLoaded, "production RouterInfo should not load when netdb.net_id=3")
}

// TestValidateSingleRouterInfo_RejectsForeignNetID verifies the reseed
// validation path rejects a foreign-netId RouterInfo even when strict option
// validation is disabled (the file/local-import gap from BUG-5).
func TestValidateSingleRouterInfo_RejectsForeignNetID(t *testing.T) {
	tmpDir := t.TempDir()
	db := NewStdNetDB(tmpDir)
	db.SetStrictRouterInfoNetworkValidation(false)

	foreignRI := *testutil.CreateSignedTestRouterInfo(t, map[string]string{"netId": "42"}, nil)
	ownRI := *testutil.CreateSignedTestRouterInfo(t, nil, nil)

	_, ok := db.validateSingleRouterInfo(foreignRI, time.Now())
	assert.False(t, ok, "foreign-netId RouterInfo should be rejected from reseed")

	_, ok = db.validateSingleRouterInfo(ownRI, time.Now())
	assert.True(t, ok, "own-network RouterInfo should pass reseed validation")
}
