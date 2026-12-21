package fsutil_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"hostrecon/internal/fsutil"
	"hostrecon/internal/model"
	"hostrecon/internal/testutil"
)

func TestCheckRegularMetadataOnly(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/etc/nginx/nginx.conf", "SECRET_MARKER=do-not-output\n")
	r := testutil.NewResolver(t, root)
	res := r.CheckRegular("/etc/nginx/nginx.conf", []string{"/etc"})
	if res.State != fsutil.CheckOK || !res.Regular {
		t.Fatalf("state=%s regular=%v reason=%s", res.State, res.Regular, res.Reason)
	}
	if res.Exists == nil || !*res.Exists || res.Readable == nil || !*res.Readable {
		t.Fatalf("exists/readable wrong: %#v", res)
	}
	if res.Permissions == nil || *res.Permissions != "0644" {
		t.Fatalf("permissions=%v", res.Permissions)
	}

	missing := r.CheckRegular("/etc/nginx/missing.conf", []string{"/etc"})
	if missing.State != fsutil.CheckNotFound || missing.Exists == nil || *missing.Exists {
		t.Fatalf("missing result: %#v", missing)
	}
	out := r.CheckRegular("/opt/x.conf", []string{"/etc"})
	if out.State != fsutil.CheckOutOfScope {
		t.Fatalf("out state=%s", out.State)
	}
}

func TestCheckSkipsFinalSymlinkAndEscapedParent(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/etc/nginx/real.conf", "x\n")
	testutil.Mkdir(t, root, "/srv/outside")
	testutil.WriteFile(t, root, "/srv/outside/escaped.conf", "x\n")
	if err := os.Symlink(testutil.Real(t, root, "/etc/nginx/real.conf"), testutil.Real(t, root, "/etc/nginx/link.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(testutil.Real(t, root, "/srv/outside"), testutil.Real(t, root, "/etc/escaped")); err != nil {
		t.Fatal(err)
	}
	r := testutil.NewResolver(t, root)
	link := r.CheckRegular("/etc/nginx/link.conf", []string{"/etc"})
	if link.State != fsutil.CheckSymlink {
		t.Fatalf("symlink state=%s", link.State)
	}
	escaped := r.CheckRegular("/etc/escaped/escaped.conf", []string{"/etc"})
	if escaped.State != fsutil.CheckOutOfScope {
		t.Fatalf("escaped state=%s reason=%s", escaped.State, escaped.Reason)
	}
}

func TestWalkDepthBudgetAndSpecialFiles(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/opt/app/app.conf", "a\n")
	testutil.WriteFile(t, root, "/opt/app/conf.d/b.conf", "b\n")
	testutil.WriteFile(t, root, "/opt/app/conf.d/deep/c.conf", "c\n")
	testutil.WriteFile(t, root, "/opt/app/.ssh/config", "secret\n")
	testutil.WriteFile(t, root, "/opt/app/.config/private.conf", "secret\n")
	budget := &model.Budget{Max: 100}
	wr := fsutil.Walk(context.Background(), fsutil.WalkOptions{
		Resolver: testutil.NewResolver(t, root), Root: "/opt/app", Depth: 1, Budget: budget, Include: fsutil.ConfigNameMatcher,
	})
	if wr.LimitHit {
		t.Fatal("unexpected limit")
	}
	if len(wr.Files) != 1 || wr.Files[0].Normalized != "/opt/app/app.conf" {
		t.Fatalf("depth files=%#v", wr.Files)
	}
	budget2 := &model.Budget{Max: 100}
	wr2 := fsutil.Walk(context.Background(), fsutil.WalkOptions{
		Resolver: testutil.NewResolver(t, root), Root: "/opt/app", Depth: 4, Budget: budget2, Include: fsutil.ConfigNameMatcher,
	})
	if len(wr2.Files) != 3 {
		t.Fatalf("deep files=%#v warnings=%v", wr2.Files, wr2.Warnings)
	}
	for _, f := range wr2.Files {
		if strings.Contains(f.Display, ".ssh") || strings.Contains(f.Display, ".config") {
			t.Fatalf("private path was scanned: %s", f.Display)
		}
	}

	testutil.WriteFile(t, root, "/opt/app/bad\nname.conf", "x\n")
	fifo := testutil.Real(t, root, "/opt/app/blocked.conf")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	loop := testutil.Real(t, root, "/opt/app/loop")
	if err := os.Symlink("/opt/app", loop); err != nil {
		t.Fatal(err)
	}
	budget3 := &model.Budget{Max: 100}
	wr3 := fsutil.Walk(context.Background(), fsutil.WalkOptions{
		Resolver: testutil.NewResolver(t, root), Root: "/opt/app", Depth: 4, Budget: budget3, Include: fsutil.ConfigNameMatcher,
	})
	for _, f := range wr3.Files {
		if strings.Contains(f.Display, "blocked") || strings.Contains(f.Display, "loop") || strings.Contains(f.Display, "\n") {
			t.Fatalf("special/unsafe file included: %q", f.Display)
		}
	}
	if _, err := fsutil.Normalize("/etc/bad\npath"); err == nil {
		t.Fatal("control character path accepted")
	}

	limited := &model.Budget{Max: 2}
	wr4 := fsutil.Walk(context.Background(), fsutil.WalkOptions{
		Resolver: testutil.NewResolver(t, root), Root: "/opt/app", Depth: 4, Budget: limited, Include: fsutil.ConfigNameMatcher,
	})
	if !wr4.LimitHit || wr4.Visited > 2 {
		t.Fatalf("limit=%v visited=%d", wr4.LimitHit, wr4.Visited)
	}
}

func TestWalkPermissionAndCancel(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/opt/app/locked/x.conf", "x\n")
	locked := testutil.Real(t, root, "/opt/app/locked")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o755)
	wr := fsutil.Walk(context.Background(), fsutil.WalkOptions{
		Resolver: testutil.NewResolver(t, root), Root: "/opt/app", Depth: 4, Budget: &model.Budget{Max: 100}, Include: fsutil.ConfigNameMatcher,
	})
	if wr.PermissionDenials == 0 {
		t.Fatalf("expected permission denial, warnings=%v", wr.Warnings)
	}

	linkRoot := testutil.Real(t, root, "/opt/app-link")
	if err := os.Symlink(testutil.Real(t, root, "/opt/app"), linkRoot); err != nil {
		t.Fatal(err)
	}
	wrLink := fsutil.Walk(context.Background(), fsutil.WalkOptions{
		Resolver: testutil.NewResolver(t, root), Root: "/opt/app-link", Depth: 4, Budget: &model.Budget{Max: 100}, Include: fsutil.ConfigNameMatcher,
	})
	if len(wrLink.Files) != 0 || len(wrLink.Warnings) == 0 {
		t.Fatalf("symlink scan root not rejected: %#v", wrLink)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wr2 := fsutil.Walk(ctx, fsutil.WalkOptions{
		Resolver: testutil.NewResolver(t, root), Root: "/opt/app", Depth: 4, Budget: &model.Budget{Max: 100}, Include: fsutil.ConfigNameMatcher,
	})
	if !wr2.Canceled {
		t.Fatalf("expected cancellation, got %#v", wr2)
	}
}

func TestGlobExpansionAndUnsafePatterns(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/etc/nginx/conf.d/a.conf", "a\n")
	testutil.WriteFile(t, root, "/etc/nginx/conf.d/b.conf", "b\n")
	r := testutil.NewResolver(t, root)
	got := fsutil.ExpandGlob(context.Background(), r, "/etc/nginx/conf.d/*.conf", 10, &model.Budget{Max: 10})
	if len(got.Paths) != 2 {
		t.Fatalf("paths=%v", got.Paths)
	}
	if _, err := fsutil.CleanPattern("/etc/**/*.conf"); err == nil {
		t.Fatal("recursive glob accepted")
	}
	if _, err := fsutil.CleanPattern("/etc/$(id)/x.conf"); err == nil {
		t.Fatal("shell-like pattern accepted")
	}
}

func TestSensitiveAndConfigNames(t *testing.T) {
	for _, name := range []string{"id_rsa", "server.key", "app.env", "web.conf.bak", ".hidden.yaml", "credentials.json", "debian.cnf", "pgpass"} {
		if !fsutil.IsSensitiveFile(name) {
			t.Fatalf("%s should be sensitive", name)
		}
	}
	for _, name := range []string{"nginx.conf", "daemon.json", "zoo.cfg", "Caddyfile"} {
		if !fsutil.IsConfigCandidate(name) || fsutil.IsSensitiveFile(name) {
			t.Fatalf("%s should be a config candidate", name)
		}
	}
	for _, p := range []string{"/etc/.ssh/config", "/etc/ssl/private/server.conf", "/opt/app/credentials/app.conf"} {
		if !fsutil.IsSensitivePath(p) {
			t.Fatalf("%s should be a sensitive path", p)
		}
	}
	if fsutil.IsSensitivePath("/etc/nginx/nginx.conf") {
		t.Fatal("normal config path marked sensitive")
	}
	if !fsutil.TopLevelForbidden("/") || !fsutil.TopLevelForbidden("/home/user/app") || !fsutil.TopLevelForbidden("/proc/1") {
		t.Fatal("forbidden roots not rejected")
	}
	if fsutil.TopLevelForbidden("/tmp/approved") || fsutil.TopLevelForbidden("/opt/app") {
		t.Fatal("explicit application roots rejected")
	}
	_ = filepath.Separator
}

func TestHiddenScanHelpers(t *testing.T) {
	if fsutil.ConfigNameMatcherForScan(".env", false) {
		t.Fatal("hidden .env allowed without opt-in")
	}
	if !fsutil.ConfigNameMatcherForScan(".env", true) {
		t.Fatal("hidden .env not allowed with opt-in")
	}
	if !fsutil.ConfigNameMatcherForScan(".hidden.conf", true) {
		t.Fatal("hidden conf not allowed with opt-in")
	}
	if fsutil.ConfigNameMatcherForScan("server.key", true) {
		t.Fatal("private key allowed")
	}
	if fsutil.ConfigNameMatcherForScan(".git-credentials", true) {
		t.Fatal("git credentials allowed")
	}
	if !fsutil.IsHiddenName(".env") || fsutil.IsHiddenName("nginx.conf") {
		t.Fatal("hidden name detection wrong")
	}
}

func TestWindowsConfigNamesAndSystemDirs(t *testing.T) {
	for _, name := range []string{"web.config", "app.config", "applicationHost.config"} {
		if !fsutil.IsConfigCandidate(name) {
			t.Fatalf("%s should be a config candidate", name)
		}
	}
	for _, dir := range []string{"System32", "WinSxS", "$Recycle.Bin", "System Volume Information"} {
		if !fsutil.ExcludedDirName(dir) {
			t.Fatalf("%s should be excluded", dir)
		}
	}
}

func TestCleanPatternPortableAbsolutePaths(t *testing.T) {
	for _, pattern := range []string{
		"/etc/apache2/conf-enabled/*.conf",
		`C:\ProgramData\App\conf.d\*.conf`,
		`C:/ProgramData/App/conf.d/*.conf`,
		`\\server\share\app\*.conf`,
	} {
		if _, err := fsutil.CleanPattern(pattern); err != nil {
			t.Fatalf("pattern %q rejected: %v", pattern, err)
		}
	}
	for _, bad := range []string{"etc/app/*.conf", `C:\ProgramData\**\*.conf`, `C:\ProgramData\..\*.conf`, "/"} {
		if _, err := fsutil.CleanPattern(bad); err == nil {
			t.Fatalf("bad pattern %q accepted", bad)
		}
	}
}
