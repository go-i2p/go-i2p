package netdb

import (
	"context"
	"testing"

	"github.com/go-i2p/go-i2p/lib/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnsureWithContext_StopsLoading(t *testing.T) {
	dir := t.TempDir()
	saved := NewStdNetDB(dir)
	defer saved.Stop()
	require.NoError(t, saved.Create())
	writeRouterInfoFileToNetDB(t, saved, *testutil.CreateSignedTestRouterInfo(t, nil, nil))

	db := NewStdNetDB(dir)
	defer db.Stop()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.ErrorIs(t, db.EnsureWithContext(ctx), context.Canceled)
	assert.Zero(t, db.Size())

	assert.NoError(t, db.Ensure(), "the next call loads the rest")
	assert.Equal(t, 1, db.Size())
}
