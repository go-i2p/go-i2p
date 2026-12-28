package transport

import (
	"context"
	"testing"

	"github.com/go-i2p/logger"
	"github.com/stretchr/testify/assert"
)

// TestAppendCleanupCallback_AfterCleanup verifies that a callback added after
// the session closed still runs, so that it can give back the pool slot.
func TestAppendCleanupCallback_AfterCleanup(t *testing.T) {
	sc := NewSessionCore(context.Background(), logger.WithField("test", "late_cleanup"))

	var before, after int
	sc.AppendCleanupCallback(func() { before++ })
	sc.CallCleanupCallback()
	sc.AppendCleanupCallback(func() { after++ })
	sc.CallCleanupCallback()

	assert.Equal(t, 1, before)
	assert.Equal(t, 1, after)
}
