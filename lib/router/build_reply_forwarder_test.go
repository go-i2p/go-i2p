// Tests for relaying tunnel builds. Validates what happens when the next router
// is not known yet.

package router

import (
	"testing"

	common "github.com/go-i2p/common/data"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-i2p/go-i2p/lib/i2np"
)

// TestBuildReplyForwarder_LooksUpUnknownRouter verifies that a build for an
// unknown router is sent once the router is found.
func TestBuildReplyForwarder_LooksUpUnknownRouter(t *testing.T) {
	next := common.Hash{1}
	session := newMockTransportSession()
	provider := &mockSessionProvider{sessions: map[common.Hash]i2np.I2NPTransportSession{}}
	canLookUp := false
	var found func()
	f := &transportBuildReplyForwarder{
		sessionProvider: provider,
		lookup: func(router common.Hash, cb func()) bool {
			assert.Equal(t, next, router)
			found = cb
			return canLookUp
		},
	}

	require.Error(t, f.ForwardBuildRequestToRouter(next, 1, []byte{1}), "no lookup possible")

	canLookUp = true
	require.NoError(t, f.ForwardBuildRequestToRouter(next, 1, []byte{1}))
	assert.Empty(t, session.queuedMessages)

	provider.sessions[next] = session
	found()
	require.Len(t, session.queuedMessages, 1)
	assert.Equal(t, i2np.I2NPMessageTypeShortTunnelBuild, session.queuedMessages[0].Type())
}
