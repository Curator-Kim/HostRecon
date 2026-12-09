//go:build linux

package fsutil

import "path/filepath"

// DefaultRoot returns the Linux filesystem root.
func DefaultRoot() string { return string(filepath.Separator) }

func isVolumeRoot(path string) bool {
	return filepath.Clean(path) == string(filepath.Separator)
}
