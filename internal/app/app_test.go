package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hostrecon/internal/app"
	"hostrecon/internal/model"
	"hostrecon/internal/testutil"
)

func run(t *testing.T, ctx context.Context, root string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := app.Run(ctx, args, app.Options{Stdout: &out, Stderr: &errOut, Root: root})
	return code, out.String(), errOut.String()
}

func decodeReport(t *testing.T, s string) model.Report {
	t.Helper()
	var r model.Report
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, s)
	}
	return r
}

func fixtureWithNginx(t *testing.T, running bool) string {
	t.Helper()
	root := testutil.Root(t)
	testutil.WriteBasicHost(t, root)
	testutil.WriteFile(t, root, "/etc/nginx/nginx.conf", "server {}\n")
	if running {
		testutil.WriteProcess(t, root, 321, "nginx", "/bin/sh")
	}
	return root
}

func TestVersionHelpAndRuleCommands(t *testing.T) {
	root := testutil.Root(t)
	code, out, _ := run(t, context.Background(), root, "--version")
	if code != 0 || !strings.Contains(out, "hostrecon 0.2.1") {
		t.Fatalf("version code=%d out=%s", code, out)
	}
	code, out, _ = run(t, context.Background(), root, "--help")
	if code != 0 || !strings.Contains(out, "Usage:") {
		t.Fatalf("help code=%d out=%s", code, out)
	}
	code, out, _ = run(t, context.Background(), root, "--validate-rules")
	if code != 0 || !strings.Contains(out, "validated 30 rules") {
		t.Fatalf("validate code=%d out=%s", code, out)
	}
	code, out, _ = run(t, context.Background(), root, "--list-rules")
	if code != 0 || !strings.Contains(out, "nginx") || !strings.Contains(out, "loaded=30") {
		t.Fatalf("list code=%d out=%s", code, out)
	}
}

func TestQuickJSONRunningNginx(t *testing.T) {
	root := fixtureWithNginx(t, true)
	code, out, errOut := run(t, context.Background(), root, "--mode", "quick", "--format", "json", "--no-hostname")
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	r := decodeReport(t, out)
	if !r.Complete || r.Host.Hostname != "" {
		t.Fatalf("report=%#v", r)
	}
	if len(r.Software) != 1 {
		t.Fatalf("software=%#v", r.Software)
	}
	sw := r.Software[0]
	if sw.RuleID != "nginx" || sw.RuntimeStatus != model.RuntimeRunning {
		t.Fatalf("software=%#v", sw)
	}
	if len(sw.ConfigFiles) != 1 || sw.ConfigFiles[0].Status != model.StatusActive {
		t.Fatalf("configs=%#v", sw.ConfigFiles)
	}
	foundSkipped := false
	for _, c := range r.Coverage.Collectors {
		if c.Name == "packages" && c.Status == model.CollectorSkipped && c.Reason == "quick_mode" {
			foundSkipped = true
		}
	}
	if !foundSkipped {
		t.Fatalf("coverage=%#v", r.Coverage.Collectors)
	}
}

func TestStandardInstalledPackageNotRunning(t *testing.T) {
	root := fixtureWithNginx(t, false)
	testutil.WriteFile(t, root, "/var/lib/dpkg/status", `Package: nginx
Status: install ok installed
Version: 1.24.0
Conffiles:
 /etc/nginx/nginx.conf hash
`)
	code, out, errOut := run(t, context.Background(), root, "--mode", "standard", "--format", "json", "--target", "nginx")
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	r := decodeReport(t, out)
	if len(r.Software) != 1 {
		t.Fatalf("software=%#v", r.Software)
	}
	sw := r.Software[0]
	if sw.RuntimeStatus != model.RuntimeInstalled || sw.Version == nil || *sw.Version != "1.24.0" {
		t.Fatalf("software=%#v", sw)
	}
	if sw.ConfigFiles[0].Status != model.StatusInstalled {
		t.Fatalf("config=%#v", sw.ConfigFiles[0])
	}
}

func TestStandardScanDirNonstandardCandidateAndNoSecretLeak(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteBasicHost(t, root)
	testutil.WriteFile(t, root, "/var/lib/dpkg/status", "")
	testutil.WriteFile(t, root, "/opt/app/nginx.conf", "SECRET_MARKER=top-secret\n")
	code, out, errOut := run(t, context.Background(), root, "--mode", "standard", "--format", "json", "--scan-dir", "/opt/app", "--target", "nginx")
	if code != 0 {
		t.Fatalf("code=%d stderr=%s out=%s", code, errOut, out)
	}
	r := decodeReport(t, out)
	if len(r.Software) != 1 || len(r.Software[0].ConfigFiles) != 1 {
		t.Fatalf("software=%#v", r.Software)
	}
	cfg := r.Software[0].ConfigFiles[0]
	if cfg.Path != "/opt/app/nginx.conf" || cfg.Status != model.StatusCandidate {
		t.Fatalf("cfg=%#v", cfg)
	}
	if strings.Contains(out, "SECRET_MARKER") || strings.Contains(errOut, "SECRET_MARKER") {
		t.Fatal("secret content leaked")
	}
}

func TestBudgetExhaustionReturnsPartialReport(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteBasicHost(t, root)
	testutil.WriteFile(t, root, "/var/lib/dpkg/status", "")
	for i := 0; i < 10; i++ {
		testutil.WriteFile(t, root, "/opt/app/f"+string(rune('a'+i))+".conf", "x\n")
	}
	code, out, errOut := run(t, context.Background(), root, "--mode", "standard", "--format", "json", "--scan-dir", "/opt/app", "--max-files", "1")
	if code != model.ExitPartial {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	r := decodeReport(t, out)
	if r.Complete {
		t.Fatal("report marked complete")
	}
	if len(r.Coverage.LimitsHit) == 0 {
		t.Fatalf("limits=%v", r.Coverage.LimitsHit)
	}
}

func TestCanceledContextReturnsPartialReport(t *testing.T) {
	root := fixtureWithNginx(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code, out, _ := run(t, ctx, root, "--mode", "quick", "--format", "json")
	if code != model.ExitPartial {
		t.Fatalf("code=%d out=%s", code, out)
	}
	r := decodeReport(t, out)
	if r.Complete {
		t.Fatal("canceled run marked complete")
	}
}

func TestInvalidArgumentsAndRuleDirectories(t *testing.T) {
	root := testutil.Root(t)
	cases := [][]string{
		{"--mode", "bogus"},
		{"--format", "xml"},
		{"--mode", "quick", "--scan-dir", "/opt/app"},
		{"--mode", "quick", "--target", "does-not-exist"},
		{"--workers", "0"},
		{"--depth", "0"},
		{"--list-rules", "--validate-rules"},
		{"--rules", filepath.Join(root, "missing")},
	}
	for _, args := range cases {
		code, _, _ := run(t, context.Background(), root, args...)
		if code != model.ExitInvalid {
			t.Errorf("args %v: code=%d", args, code)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("schema_version: 9\nid: bad\nname: Bad\ncategory: system\nplatforms: [linux]\ndefault_configs: [/etc/bad]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, _ := run(t, context.Background(), root, "--validate-rules", "--rules", dir)
	if code != model.ExitInvalid {
		t.Fatalf("bad rules code=%d", code)
	}
}

func TestOutputFileExclusiveAndPrivate(t *testing.T) {
	root := fixtureWithNginx(t, true)
	outPath := filepath.Join(t.TempDir(), "report.json")
	code, stdout, errOut := run(t, context.Background(), root, "--mode", "quick", "--format", "json", "-o", outPath)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	if stdout != "" {
		t.Fatalf("stdout should be empty with -o: %q", stdout)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%o", info.Mode().Perm())
	}
	data, _ := os.ReadFile(outPath)
	if !json.Valid(data) {
		t.Fatal("output file is not JSON")
	}
	before := string(data)
	code, _, _ = run(t, context.Background(), root, "--mode", "quick", "--format", "json", "-o", outPath)
	if code != model.ExitInvalid {
		t.Fatalf("overwrite code=%d", code)
	}
	after, _ := os.ReadFile(outPath)
	if string(after) != before {
		t.Fatal("existing report was modified")
	}
}

func TestConfigOnlyAndTargetFilter(t *testing.T) {
	root := fixtureWithNginx(t, true)
	code, out, errOut := run(t, context.Background(), root, "--mode", "quick", "--format", "json", "--config-only", "--target", "nginx")
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	r := decodeReport(t, out)
	if len(r.Software) != 1 {
		t.Fatalf("software=%d", len(r.Software))
	}
	sw := r.Software[0]
	if sw.Executable != nil || len(sw.ServiceNames) != 0 || len(sw.PackageNames) != 0 {
		t.Fatalf("config-only retained identity: %#v", sw)
	}
	if r.Host.Kernel != "" || r.Host.Hostname != "" {
		t.Fatalf("config-only retained host: %#v", r.Host)
	}
	if len(r.Unassociated) != 0 {
		t.Fatalf("target retained unassociated: %#v", r.Unassociated)
	}
}

func TestMissingPackageManagerIsPartial(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteBasicHost(t, root)
	code, out, errOut := run(t, context.Background(), root, "--mode", "standard", "--format", "json")
	if code != model.ExitPartial {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	r := decodeReport(t, out)
	if r.Complete {
		t.Fatal("report marked complete")
	}
	found := false
	for _, c := range r.Coverage.Collectors {
		if c.Name == "packages" && (c.Status == model.CollectorDegraded || c.Status == model.CollectorFailed) {
			found = true
		}
	}
	if !found {
		t.Fatalf("coverage=%#v", r.Coverage.Collectors)
	}
}

func TestStaticFixtureAndExampleReport(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", "testdata", "fixture-host"))
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, context.Background(), root, "--mode", "standard", "--format", "json", "--scan-dir", "/opt/approved-app", "--target", "nginx")
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	for _, marker := range []string{"SYNTHETIC_CONFIG_MARKER", "SYNTHETIC_SCAN_MARKER", "SYNTHETIC_PRIVATE_MARKER", "SYNTHETIC_CMDLINE_MARKER"} {
		if strings.Contains(out, marker) || strings.Contains(errOut, marker) {
			t.Fatalf("synthetic secret marker leaked: %s", marker)
		}
	}
	r := decodeReport(t, out)
	if len(r.Software) != 1 || r.Software[0].RuleID != "nginx" {
		t.Fatalf("software=%#v", r.Software)
	}

	examplePath, err := filepath.Abs(filepath.Join("..", "..", "examples", "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatal(err)
	}
	var example model.Report
	if err := json.Unmarshal(data, &example); err != nil {
		t.Fatalf("example report: %v", err)
	}
	if example.SchemaVersion != model.SchemaVersion || len(example.Software) != 1 {
		t.Fatalf("example report content: %#v", example)
	}
}

func TestRepeatedRunIsStable(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", "testdata", "fixture-host"))
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--mode", "standard", "--format", "json", "--scan-dir", "/opt/approved-app"}
	code1, out1, err1 := run(t, context.Background(), root, args...)
	code2, out2, err2 := run(t, context.Background(), root, args...)
	if code1 != 0 || code2 != 0 {
		t.Fatalf("codes=%d/%d stderr=%s/%s", code1, code2, err1, err2)
	}
	if out1 != out2 {
		t.Fatal("same fixture produced different report ordering/content")
	}
}

func TestNonexistentRootIsFatal(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	code, _, _ := run(t, context.Background(), missing, "--mode", "quick")
	if code != model.ExitFatal {
		t.Fatalf("code=%d", code)
	}
}

func TestPermissionLimitedScanIsPartial(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteBasicHost(t, root)
	testutil.WriteFile(t, root, "/var/lib/dpkg/status", "")
	testutil.WriteFile(t, root, "/opt/app/locked/x.conf", "x\n")
	locked := testutil.Real(t, root, "/opt/app/locked")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o755)
	code, out, errOut := run(t, context.Background(), root, "--mode", "standard", "--format", "json", "--scan-dir", "/opt/app")
	if code != model.ExitPartial {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	r := decodeReport(t, out)
	if r.Complete {
		t.Fatal("permission-limited report marked complete")
	}
	found := false
	for _, c := range r.Coverage.Collectors {
		if c.Name == "discovery" && c.Status == model.CollectorDegraded {
			found = true
		}
	}
	if !found {
		t.Fatalf("coverage=%#v", r.Coverage.Collectors)
	}
}

func TestCollectEnvCLIMaskingAndReveal(t *testing.T) {
	root := fixtureWithNginx(t, true)
	testutil.WriteFile(t, root, "/proc/321/environ", "DB_PASSWORD=topsecret\x00PUBLIC_HOST=example\x00")
	code, out, errOut := run(t, context.Background(), root, "--mode", "quick", "--format", "json", "--collect-env")
	if code != 0 && code != model.ExitPartial {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	r := decodeReport(t, out)
	if !strings.Contains(out, "DB_PASSWORD") || strings.Contains(out, "topsecret") {
		t.Fatalf("masked env output wrong: %s", out)
	}
	found := false
	for _, env := range r.Environment {
		_ = env
	}
	for _, env := range r.Environment {
		if env.Name == "DB_PASSWORD" {
			found = true
		}
	}
	if !found {
		// process env is attached to software; self env only for native root
		for _, sw := range r.Software {
			for _, env := range sw.Environment {
				if env.Name == "DB_PASSWORD" {
					found = true
					if env.Value != nil {
						t.Fatal("masked value present")
					}
				}
			}
		}
	}
	if !found {
		t.Fatalf("DB_PASSWORD not collected: %+v", r)
	}
	if !strings.Contains(out, "PUBLIC_HOST") || !strings.Contains(out, "example") {
		t.Fatalf("public env missing: %s", out)
	}

	code, out, errOut = run(t, context.Background(), root, "--mode", "quick", "--format", "json", "--collect-env", "--reveal-env")
	if code != 0 && code != model.ExitPartial {
		t.Fatalf("reveal code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "topsecret") {
		t.Fatalf("reveal did not emit secret: %s", out)
	}
}

func TestRevealEnvRequiresCollectEnv(t *testing.T) {
	root := testutil.Root(t)
	code, _, _ := run(t, context.Background(), root, "--no-env", "--reveal-env")
	if code != model.ExitInvalid {
		t.Fatalf("code=%d", code)
	}
}

func TestHiddenDefaultsOnAndCanBeDisabled(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteBasicHost(t, root)
	testutil.WriteFile(t, root, "/var/lib/dpkg/status", "")
	testutil.WriteFile(t, root, "/opt/app/.hidden.conf", "x\n")
	testutil.WriteFile(t, root, "/opt/app/ok.conf", "x\n")

	code, out, errOut := run(t, context.Background(), root, "--mode", "standard", "--format", "json", "--scan-dir", "/opt/app")
	if code != 0 && code != model.ExitPartial {
		t.Fatalf("default code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, ".hidden.conf") {
		t.Fatalf("default run missed hidden config: %s", out)
	}

	code, out, errOut = run(t, context.Background(), root, "--mode", "standard", "--format", "json", "--scan-dir", "/opt/app", "--no-hidden")
	if code != 0 && code != model.ExitPartial {
		t.Fatalf("no-hidden code=%d stderr=%s", code, errOut)
	}
	r := decodeReport(t, out)
	for _, cfg := range r.Unassociated {
		if strings.HasSuffix(cfg.Path, ".hidden.conf") {
			t.Fatalf("hidden config discovered with --no-hidden: %s", cfg.Path)
		}
	}
}

func TestAllowSensitiveCLI(t *testing.T) {
	root := fixtureWithNginx(t, true)
	testutil.WriteFile(t, root, "/etc/nginx/nginx.conf", "server {}\npassword = \"cli-secret\"\n")
	code, out, errOut := run(t, context.Background(), root, "--mode", "quick", "--format", "json")
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	if strings.Contains(out, "cli-secret") {
		t.Fatal("secret leaked without opt-in")
	}
	code, out, errOut = run(t, context.Background(), root, "--mode", "quick", "--format", "json", "--allow-sensitive")
	if code != 0 {
		t.Fatalf("sensitive code=%d stderr=%s", code, errOut)
	}
	r := decodeReport(t, out)
	if !r.SensitiveScan.Enabled || len(r.SensitiveFindings) == 0 {
		t.Fatalf("sensitive findings missing: %#v", r.SensitiveScan)
	}
	if !strings.Contains(out, "cli-secret") {
		t.Fatal("sensitive value not emitted with opt-in")
	}
	for _, c := range r.Coverage.Collectors {
		if c.Name == "sensitive" && c.Status == "skipped" {
			t.Fatalf("sensitive collector skipped when enabled")
		}
	}
}

func TestExcludedPathsReported(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteBasicHost(t, root)
	testutil.WriteFile(t, root, "/var/lib/dpkg/status", "")
	testutil.WriteFile(t, root, "/opt/app/.env", "DB_PASSWORD=x\n")
	testutil.WriteFile(t, root, "/opt/app/.hidden/secret.conf", "x\n")
	testutil.WriteFile(t, root, "/opt/app/server.key", "x\n")
	testutil.WriteFile(t, root, "/opt/app/ok.conf", "x\n")
	code, out, errOut := run(t, context.Background(), root, "--mode", "standard", "--format", "json", "--scan-dir", "/opt/app", "--no-hidden")
	if code != 0 && code != model.ExitPartial {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	r := decodeReport(t, out)
	if len(r.Excluded) < 3 {
		t.Fatalf("excluded=%#v", r.Excluded)
	}
	reasons := map[string]bool{}
	for _, e := range r.Excluded {
		reasons[e.Reason] = true
	}
	for _, want := range []string{"hidden_file", "hidden_directory", "sensitive_file"} {
		if !reasons[want] {
			t.Fatalf("missing excluded reason %s in %#v", want, r.Excluded)
		}
	}
}

func TestColorModes(t *testing.T) {
	root := fixtureWithNginx(t, true)
	code, out, errOut := run(t, context.Background(), root, "--mode", "quick", "--format", "table", "--color", "always", "--target", "nginx")
	if code != 0 && code != model.ExitPartial {
		t.Fatalf("always code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "\x1b[") {
		t.Fatalf("color always produced no ANSI: %q", out)
	}
	code, out, _ = run(t, context.Background(), root, "--mode", "quick", "--format", "table", "--color", "never", "--target", "nginx")
	if code != 0 && code != model.ExitPartial {
		t.Fatalf("never code=%d", code)
	}
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("color never produced ANSI: %q", out)
	}
	code, _, _ = run(t, context.Background(), root, "--color", "bogus")
	if code != model.ExitInvalid {
		t.Fatalf("invalid color code=%d", code)
	}
}

func TestTerminalOnlyPrintsSensitiveEnv(t *testing.T) {
	root := fixtureWithNginx(t, true)
	testutil.WriteFile(t, root, "/proc/321/environ", "DB_PASSWORD=topsecret\x00PUBLIC_HOST=example\x00")
	code, out, errOut := run(t, context.Background(), root, "--mode", "quick", "--format", "table", "--color", "never", "--target", "nginx")
	if code != 0 && code != model.ExitPartial {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "DB_PASSWORD") || !strings.Contains(out, "<masked>") {
		t.Fatalf("sensitive env missing: %s", out)
	}
	if strings.Contains(out, "PUBLIC_HOST") || strings.Contains(out, "example") {
		t.Fatalf("non-sensitive env printed: %s", out)
	}
}
