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
	if code != 0 || !strings.Contains(out, "hostrecon 0.1.0") {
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
