package platform_test

import (
	"runtime"
	"testing"

	"hostrecon/internal/platform"
	"hostrecon/internal/testutil"
)

func TestDetectReturnsStableCapabilities(t *testing.T) {
	root := testutil.Root(t)
	if runtime.GOOS == "linux" {
		testutil.WriteFile(t, root, "/var/lib/dpkg/status", "")
	}
	caps := platform.Detect(root)
	if runtime.GOOS == "linux" && !caps.DpkgDatabase {
		t.Fatal("dpkg status not detected")
	}
	if runtime.GOOS == "windows" && caps.Systemd {
		t.Fatal("systemd must be false on windows")
	}
}
