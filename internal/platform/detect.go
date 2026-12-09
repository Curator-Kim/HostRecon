// Package platform detects local platform capabilities without widening scan
// scope or reading secrets.
package platform

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// Capabilities records locally detected optional platform interfaces.
type Capabilities struct {
	Systemd         bool
	DpkgDatabase    bool
	RPMCommand      bool
	WindowsServices bool
}

// Detect returns capability flags for the current operating system.
func Detect(root string) Capabilities {
	if root == "" {
		root = string(filepath.Separator)
	}
	if runtime.GOOS == "windows" {
		var caps Capabilities
		if _, err := exec.LookPath("sc.exe"); err == nil {
			caps.WindowsServices = true
		}
		if _, err := exec.LookPath("tasklist.exe"); err == nil {
			caps.WindowsServices = true
		}
		return caps
	}
	var caps Capabilities
	if root == string(filepath.Separator) {
		if info, err := os.Stat("/run/systemd/system"); err == nil && info.IsDir() {
			caps.Systemd = true
		}
		if _, err := exec.LookPath("rpm"); err == nil {
			caps.RPMCommand = true
		}
	}
	if info, err := os.Stat(filepath.Join(root, "var", "lib", "dpkg", "status")); err == nil && info.Mode().IsRegular() {
		caps.DpkgDatabase = true
	}
	return caps
}
