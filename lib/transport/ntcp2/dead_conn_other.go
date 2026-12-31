//go:build !linux

package ntcp2

import "time"

// setUnackedTimeout does nothing: macOS gives up after 30 seconds by itself, and
// the limits of the other systems are left as they are.
func setUnackedTimeout(uintptr, time.Duration) error { return nil }
