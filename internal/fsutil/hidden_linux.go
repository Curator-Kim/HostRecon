//go:build linux

package fsutil

import "os"

func isHiddenInfo(_ os.FileInfo) bool { return false }
