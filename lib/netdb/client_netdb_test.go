// Tests for the client-side NetDB wrapper. Clients store lease sets only;
// routerinfo storage is reserved for the router-side NetDB.

package netdb

import (
	"context"
	"os"
	"testing"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/lease_set"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestClientNetDB_Isolation tests that ClientNetDB only exposes LeaseSet operations.
// This validates the interface isolation principle.
func TestClientNetDB_Isolation(t *testing.T) {
	clientDB := newTestClientNetDB(t)

	// Verify ClientNetDB has LeaseSet operations
	assertClientLeaseSetMethodsExist(t, clientDB)

	// Verify basic operations work
	assertBasicNetDBOperations(t, clientDB)
}

// TestClientNetDB_LeaseSetOperations tests LeaseSet storage and retrieval.
func TestClientNetDB_LeaseSetOperations(t *testing.T) {
	clientDB := newTestClientNetDB(t)
	assertEmptyLeaseSetOperations(t, clientDB)
}

// TestClientNetDB_Path tests filesystem path access.
func TestClientNetDB_Path(t *testing.T) {
	tempDir := t.TempDir()
	stdDB := NewStdNetDB(tempDir)
	clientDB := NewClientNetDB(stdDB)
	assertNetDBPath(t, clientDB, tempDir)
}

// TestClientNetDB_Ensure tests database initialization.
func TestClientNetDB_Ensure(t *testing.T) {
	tempDir := t.TempDir()
	stdDB := NewStdNetDB(tempDir)
	clientDB := NewClientNetDB(stdDB)
	assertNetDBEnsure(t, clientDB, tempDir)
}

// TestClientNetDB_ConcurrentAccess tests thread safety of ClientNetDB operations.
func TestClientNetDB_ConcurrentAccess(t *testing.T) {
	clientDB := newTestClientNetDB(t)

	// Run concurrent GetLeaseSetCount operations
	runConcurrentOps(t, 10, 100, func() {
		_ = clientDB.GetLeaseSetCount()
	})
}

// TestClientNetDB_SharedStdNetDB tests that ClientNetDB and RouterNetDB can share the same StdNetDB.
func TestClientNetDB_SharedStdNetDB(t *testing.T) {
	stdDB := newTestStdNetDB(t)

	clientDB := NewClientNetDB(stdDB)
	routerDB := NewRouterNetDB(stdDB)

	// Both should point to the same underlying database
	assert.Equal(t, clientDB.Path(), routerDB.Path())

	// Both should be able to initialize the same database
	assert.NoError(t, clientDB.Ensure())
	assert.NoError(t, routerDB.Ensure())
}

// TestClientNetDB_StopInMemory verifies that stopping an in-memory database
// writes no files, and that late lookups and a second Stop neither hang nor panic.
func TestClientNetDB_StopInMemory(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	stdDB := NewStdNetDB("")
	clientDB := NewClientNetDB(stdDB)
	stdDB.lsCache.entries[common.Hash{1}] = Entry{LeaseSet: &lease_set.LeaseSet{}}

	clientDB.Stop()
	clientDB.Stop()

	assert.ErrorIs(t, stdDB.ctx.Err(), context.Canceled)
	_, ok := <-clientDB.GetLeaseSet(common.Hash{2})
	assert.False(t, ok)
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, files)
}
