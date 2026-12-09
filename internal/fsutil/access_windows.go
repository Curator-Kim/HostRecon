//go:build windows

package fsutil

import "os"

// checkReadable verifies read access by opening and immediately closing the
// file. No bytes are read.
func checkReadable(path string) *bool {
	f, err := os.Open(path)
	if err != nil {
		if os.IsPermission(err) {
			v := false
			return &v
		}
		return nil
	}
	_ = f.Close()
	v := true
	return &v
}
