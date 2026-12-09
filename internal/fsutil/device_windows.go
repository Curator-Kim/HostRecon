//go:build windows

package fsutil

import "os"

// Windows mount-point probing is not implemented; the walker does not attempt
// to cross volume boundaries by device ID.
func deviceID(_ os.FileInfo) (uint64, bool) { return 0, false }
