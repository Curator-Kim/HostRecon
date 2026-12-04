package output_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"hostrecon/internal/model"
	"hostrecon/internal/output"
)

func ptr[T any](v T) *T { return &v }

func sampleReport() model.Report {
	return model.Report{
		SchemaVersion: model.SchemaVersion,
		ToolVersion:   model.ToolVersion,
		Mode:          model.ModeQuick,
		Complete:      true,
		Host:          model.HostInfo{OS: "linux", Distribution: "Fixture", Architecture: "amd64"},
		Software: []model.SoftwareInstance{{
			InstanceID: "nginx:default", RuleID: "nginx", Name: "Nginx", Category: "web_server",
			Version: ptr("1.24"), RuntimeStatus: model.RuntimeRunning, Executable: ptr("/usr/sbin/nginx"),
			ServiceNames: []string{"nginx.service"}, PackageNames: []string{"nginx"},
			ConfigFiles: []model.ConfigFile{{
				Path: "/etc/nginx/nginx.conf", NormalizedPath: "/etc/nginx/nginx.conf",
				Exists: ptr(true), Readable: ptr(true), Permissions: ptr("0644"), CheckStatus: "ok",
				Status: model.StatusActive, Confidence: 95,
				Evidence: []model.Evidence{{Type: model.EvidenceDefaultRule, RuleID: "nginx"}},
			}},
		}},
		Unassociated: []model.ConfigFile{},
		Coverage: model.Coverage{
			Collectors: []model.CollectorStatus{{Name: "host", Status: model.CollectorCompleted}},
			LimitsHit:  []string{}, Warnings: []string{},
		},
	}
}

func TestWriteJSONValidAndStable(t *testing.T) {
	r := sampleReport()
	var a, b bytes.Buffer
	if err := output.WriteJSON(&a, r); err != nil {
		t.Fatal(err)
	}
	if err := output.WriteJSON(&b, r); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() {
		t.Fatal("JSON output not stable")
	}
	var parsed map[string]any
	if err := json.Unmarshal(a.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, a.String())
	}
	if parsed["schema_version"] != "1.0" {
		t.Fatalf("schema=%v", parsed["schema_version"])
	}
	if !strings.Contains(a.String(), `"status":"active"`) {
		t.Fatalf("missing status: %s", a.String())
	}
}

func TestWriteJSONUsesEmptyArrays(t *testing.T) {
	r := model.Report{SchemaVersion: "1.0", ToolVersion: "x", Mode: "quick"}
	var buf bytes.Buffer
	if err := output.WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, want := range []string{`"software":[]`, `"unassociated_configs":[]`, `"collectors":[]`, `"limits_hit":[]`, `"warnings":[]`} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s in %s", want, s)
		}
	}
}

func TestWriteTerminal(t *testing.T) {
	var buf bytes.Buffer
	if err := output.WriteTerminal(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, want := range []string{"HostRecon 0.1.0", "COMPLETE", "[nginx] Nginx", "/etc/nginx/nginx.conf", "active", "evidence"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in %s", want, s)
		}
	}
}

func TestTerminalSanitizesControlCharacters(t *testing.T) {
	r := sampleReport()
	r.Software[0].ConfigFiles[0].Path = "/etc/nginx/evil\n\x1b[31mred.conf"
	var buf bytes.Buffer
	if err := output.WriteTerminal(&buf, r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "\x1b") || strings.Contains(buf.String(), "/etc/nginx/evil\n") {
		t.Fatalf("terminal control characters not sanitized: %q", buf.String())
	}
}

func TestConfigOnlyRemovesIdentityDetails(t *testing.T) {
	r := sampleReport().ConfigOnly()
	if r.Host.Hostname != "" || r.Host.Kernel != "" {
		t.Fatalf("host detail retained: %#v", r.Host)
	}
	if r.Software[0].Executable != nil || len(r.Software[0].ServiceNames) != 0 || len(r.Software[0].PackageNames) != 0 {
		t.Fatalf("software detail retained: %#v", r.Software[0])
	}
	if len(r.Software[0].ConfigFiles) != 1 {
		t.Fatal("config lost")
	}
}
