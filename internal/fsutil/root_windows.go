//go:build windows

package fsutil

import (
	"os"
	"path/filepath"
	"strings"
)

// DefaultRoot returns the current volume root (for example C:\).
func DefaultRoot() string {
	if sys := os.Getenv("SystemRoot"); sys != "" {
		if vol := filepath.VolumeName(sys); vol != "" {
			return vol + string(filepath.Separator)
		}
	}
	wd, err := os.Getwd()
	if err == nil {
		if vol := filepath.VolumeName(wd); vol != "" {
			return vol + string(filepath.Separator)
		}
	}
	return string(filepath.Separator)
}

func isVolumeRoot(path string) bool {
	vol := filepath.VolumeName(path)
	if vol == "" {
		return false
	}
	clean := filepath.Clean(path)
	return strings.EqualFold(clean, filepath.Clean(vol+string(filepath.Separator)))
}
