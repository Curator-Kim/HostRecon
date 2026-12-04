package linux_test

import (
	"testing"

	linuxplatform "hostrecon/internal/platform/linux"
	"hostrecon/internal/testutil"
)

func TestDetectFixtureCapabilities(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/var/lib/dpkg/status", "")
	testutil.Mkdir(t, root, "/run/systemd/system")
	caps := linuxplatform.Detect(root)
	if !caps.DpkgDatabase {
		t.Fatal("dpkg database not detected")
	}
	if caps.Systemd {
		t.Fatal("fixture root must not enable host systemd")
	}
	if caps.RPMCommand {
		t.Fatal("fixture root must not enable host rpm commands")
	}
}
