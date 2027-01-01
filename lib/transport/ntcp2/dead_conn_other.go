//go:build !linux

package ntcp2

import (
	"net"
	"time"
)

// unansweredData is only known on Linux. macOS gives up after 30 seconds by
// itself, and the other systems keep their own limits.
func unansweredData(net.Conn) (retries int, silence time.Duration) { return 0, 0 }
