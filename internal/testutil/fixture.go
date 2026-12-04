// Package testutil creates synthetic, confined test roots.
package testutil

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"hostrecon/internal/fsutil"
)

// Root returns an isolated fixture root.
func Root(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

// Real maps a host-absolute fixture path below root.
func Real(t *testing.T, root, display string) string {
	t.Helper()
	return filepath.Join(root, strings.TrimPrefix(filepath.Clean(display), string(filepath.Separator)))
}

// WriteFile creates a regular fixture file.
func WriteFile(t *testing.T, root, display, content string) string {
	t.Helper()
	p := Real(t, root, display)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

// Mkdir creates a fixture directory.
func Mkdir(t *testing.T, root, display string) string {
	t.Helper()
	p := Real(t, root, display)
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	return p
}

// WriteBasicHost creates os-release, kernel, and empty proc metadata.
func WriteBasicHost(t *testing.T, root string) {
	t.Helper()
	WriteFile(t, root, "/etc/os-release", "NAME=\"Fixture Linux\"\nID=fixture\nVERSION_ID=\"1.0\"\n")
	WriteFile(t, root, "/proc/sys/kernel/osrelease", "6.0-fixture\n")
	Mkdir(t, root, "/proc")
	Mkdir(t, root, "/var/lib/dpkg")
}

// WriteProcess creates a synthetic /proc/<pid> entry with comm and exe target.
func WriteProcess(t *testing.T, root string, pid int, name, exe string) {
	t.Helper()
	dir := "/proc/" + strconv.Itoa(pid)
	WriteFile(t, root, dir+"/comm", name+"\n")
	target := exe
	if !strings.HasPrefix(target, "/") {
		target = "/" + target
	}
	if _, err := os.Stat(target); err != nil {
		target = "/bin/sh"
	}
	if err := os.Symlink(target, Real(t, root, dir+"/exe")); err != nil {
		t.Fatalf("symlink process exe: %v", err)
	}
}

// NewResolver returns a resolver for the fixture root.
func NewResolver(t *testing.T, root string) *fsutil.Resolver {
	t.Helper()
	r, err := fsutil.NewResolver(root)
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	return r
}
