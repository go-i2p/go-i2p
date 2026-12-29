package router

import (
	"testing"

	"github.com/go-i2p/go-i2p/lib/netdb"
	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNetDBUseAfterClose verifies that a dial that outlives the router gets an
// error for a NetDB that Close has dropped.
func TestNetDBUseAfterClose(t *testing.T) {
	db := netdb.NewStdNetDB(t.TempDir())
	require.NoError(t, db.Ensure())
	ri := testutil.CreateSignedTestRouterInfo(t, map[string]string{"caps": "R", "netId": "2"}, nil)
	db.StoreRouterInfo(*ri)
	hash, err := ri.IdentHash()
	require.NoError(t, err)
	data, err := ri.Bytes()
	require.NoError(t, err)

	r := &Router{netdb: db}
	_, err = r.lookupRouterInNetDB(hash)
	require.NoError(t, err)

	r.clearRoutingComponents()
	assert.Nil(t, r.GetNetDB())
	_, err = r.lookupRouterInNetDB(hash)
	assert.Error(t, err)
	_, err = r.getRouterInfoChannel(hash)
	assert.Error(t, err)
	assert.Error(t, r.storeRouterFromSSU2(data))
	assert.Empty(t, r.collectSSU2Candidates())
	assert.Empty(t, r.collectIntroducerCandidates(3))
}
