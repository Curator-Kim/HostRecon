//go:build linux

package fsutil

import "syscall"

// checkReadable uses access(2) without opening file content.
func checkReadable(path string) *bool {
	if err := syscall.Access(path, 4 /* R_OK */); err == nil {
		v := true
		return &v
	} else if err == syscall.EACCES {
		v := false
		return &v
	}
	return nil
}
