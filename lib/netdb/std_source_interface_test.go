// Tests that StdNetDB implements the source-aware store path interface.

package netdb

import (
	"github.com/go-i2p/go-i2p/lib/i2np"
)

// Compile-time regression guard: StdNetDB must satisfy source-aware storage
// so DatabaseStore ingress can preserve source attribution for admission fairness.
var _ i2np.NetDBStoreWithSource = (*StdNetDB)(nil)
