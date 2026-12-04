// Package linux contains Linux-specific capability probes. Platform decisions
// stay here instead of widening collector scope.
package linux

import (
	"os"
	"os/exec"
	"path/filepath"
)

// Capabilities records locally detected optional platform interfaces.
type Capabilities struct {
	Systemd      bool
	DpkgDatabase bool
	RPMCommand   bool
}

// Detect checks fixed local paths and command availability without invoking
// scanners or user-supplied commands.
func Detect(root string) Capabilities {
	if root == "" {
		root = string(filepath.Separator)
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
