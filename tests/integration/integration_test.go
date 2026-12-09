package integration_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate integration test")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func buildBinary(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("Linux integration test")
	}
	bin := filepath.Join(t.TempDir(), "hostrecon")
	cmd := exec.Command("go", "build", "-trimpath", "-o", bin, "./cmd/hostrecon")
	cmd.Dir = moduleRoot(t)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("build failed: %v\n%s", err, stderr.String())
	}
	return bin
}

func TestBinaryCLIAndScopedScan(t *testing.T) {
	bin := buildBinary(t)
	run := func(args ...string) (int, string, string) {
		cmd := exec.Command(bin, args...)
		var out, errOut bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errOut
		err := cmd.Run()
		code := 0
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("run %v: %v", args, err)
			}
		}
		return code, out.String(), errOut.String()
	}

	code, out, errOut := run("--version")
	if code != 0 || !strings.Contains(out, "hostrecon 0.2.0") {
		t.Fatalf("version code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run("--validate-rules")
	if code != 0 || !strings.Contains(out, "validated 30 rules") {
		t.Fatalf("validate code=%d out=%q err=%q", code, out, errOut)
	}

	scanDir := t.TempDir()
	secretPath := filepath.Join(scanDir, "nginx.conf")
	if err := os.WriteFile(secretPath, []byte("SECRET_MARKER=integration-secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run("--mode", "standard", "--format", "json", "--scan-dir", scanDir, "--target", "nginx", "--max-files", "5000", "--timeout", "20s")
	if code != 0 && code != 3 {
		t.Fatalf("scan code=%d err=%q out=%q", code, out, errOut)
	}
	var report struct {
		Software []struct {
			RuleID      string `json:"rule_id"`
			ConfigFiles []struct {
				Path   string `json:"path"`
				Status string `json:"status"`
			} `json:"config_files"`
		} `json:"software"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	found := false
	for _, sw := range report.Software {
		if sw.RuleID != "nginx" {
			continue
		}
		for _, cfg := range sw.ConfigFiles {
			if cfg.Path == filepath.ToSlash(secretPath) {
				found = true
				if cfg.Status != "candidate" {
					t.Fatalf("scanned nonstandard config status=%s", cfg.Status)
				}
			}
		}
	}
	if !found {
		t.Fatalf("scanned config not found:\n%s", out)
	}
	if strings.Contains(out, "SECRET_MARKER") || strings.Contains(errOut, "SECRET_MARKER") {
		t.Fatal("secret marker leaked")
	}
}

func TestNewOptInFeatures(t *testing.T) {
	bin := buildBinary(t)
	run := func(args ...string) (int, string, string) {
		cmd := exec.Command(bin, args...)
		var out, errOut bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errOut
		err := cmd.Run()
		code := 0
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("run %v: %v", args, err)
			}
		}
		return code, out.String(), errOut.String()
	}

	root := t.TempDir()
	appDir := filepath.Join(root, "opt", "app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"nginx.conf":   "server {}\npassword = \"integration-secret\"\n",
		".env":         "DB_PASSWORD=hidden-secret\n",
		".hidden.conf": "hidden = 1\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(appDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Default run: hidden files are discovered by default, but secret values
	// are not read without --allow-sensitive.
	code, out, _ := run("--mode", "standard", "--format", "json", "--scan-dir", appDir, "--target", "nginx")
	if code != 0 && code != 3 {
		t.Fatalf("default run code=%d", code)
	}
	for _, marker := range []string{"integration-secret", "hidden-secret"} {
		if strings.Contains(out, marker) {
			t.Fatalf("secret %q leaked by default", marker)
		}
	}
	var offReport struct {
		Unassociated []struct {
			Path string `json:"path"`
		} `json:"unassociated_configs"`
	}
	if err := json.Unmarshal([]byte(out), &offReport); err != nil {
		t.Fatalf("default JSON: %v", err)
	}
	foundDefaultHidden := false
	for _, cfg := range offReport.Unassociated {
		if strings.HasSuffix(cfg.Path, ".hidden.conf") {
			foundDefaultHidden = true
		}
	}
	if !foundDefaultHidden {
		t.Fatalf("hidden file not discovered by default: %#v", offReport.Unassociated)
	}

	// Opt-in run: hidden dotfiles discovered and sensitive values emitted.
	code, out, errOut := run("--mode", "standard", "--format", "json", "--scan-dir", appDir, "--hidden", "--allow-sensitive", "--target", "nginx")
	if code != 0 && code != 3 {
		t.Fatalf("opt-in run code=%d err=%q", code, errOut)
	}
	if !strings.Contains(out, "integration-secret") {
		t.Fatalf("sensitive value missing with --allow-sensitive: %s", out)
	}
	var onReport struct {
		Unassociated []struct {
			Path string `json:"path"`
		} `json:"unassociated_configs"`
	}
	if err := json.Unmarshal([]byte(out), &onReport); err != nil {
		t.Fatalf("opt-in JSON: %v", err)
	}
	foundHidden := false
	for _, cfg := range onReport.Unassociated {
		if strings.HasSuffix(cfg.Path, ".hidden.conf") {
			foundHidden = true
		}
	}
	if !foundHidden {
		t.Fatalf("hidden file missing with --hidden: %#v", onReport.Unassociated)
	}
	var report struct {
		SensitiveScan struct {
			Enabled bool `json:"enabled"`
		} `json:"sensitive_scan"`
		SensitiveFindings []struct {
			Path string `json:"path"`
		} `json:"sensitive_findings"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if !report.SensitiveScan.Enabled || len(report.SensitiveFindings) == 0 {
		t.Fatalf("sensitive report missing: %s", out)
	}

	// --reveal-env with --no-env is invalid.
	code, _, _ = run("--no-env", "--reveal-env")
	if code != 2 {
		t.Fatalf("reveal-env with no-env code=%d", code)
	}
}
