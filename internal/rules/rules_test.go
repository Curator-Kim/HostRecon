package rules

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestBuiltinRuleCoverage(t *testing.T) {
	res, err := LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rules) != 30 {
		t.Fatalf("builtin rules=%d want 30", len(res.Rules))
	}
	cat := map[string]int{}
	for _, r := range res.Rules {
		cat[r.Category]++
		if len(r.DefaultConfigs)+len(r.ConfigPatterns)+len(r.ConfigFilenames) == 0 {
			t.Fatalf("%s has no config source", r.ID)
		}
		if r.Name == "" || len(r.Platforms) == 0 {
			t.Fatalf("%s missing identity", r.ID)
		}
	}
	for _, c := range []string{"web_server", "database", "middleware", "system", "container"} {
		if cat[c] == 0 {
			t.Fatalf("category %s missing", c)
		}
	}
}

func TestRuleMatching(t *testing.T) {
	r := Rule{
		ServiceNames:    []string{"nginx.service", "postgresql@*"},
		PackageNames:    []string{"nginx*", "MariaDB-server"},
		ProcessNames:    []string{"nginx", "mysqld"},
		ConfigFilenames: []string{"nginx.conf", "*.cfg"},
	}
	cases := []struct {
		name string
		got  bool
	}{
		{"package glob", r.MatchesPackage("nginx-core")},
		{"package case", r.MatchesPackage("mariadb-server")},
		{"service", r.MatchesService("nginx")},
		{"service template", r.MatchesService("postgresql@16-main.service")},
		{"process", r.MatchesProcess("nginx", "/usr/sbin/nginx")},
		{"process exe", r.MatchesProcess("worker", "/usr/sbin/mysqld")},
		{"filename", r.MatchesFilename("nginx.conf")},
		{"filename pattern", r.MatchesFilename("site.cfg")},
	}
	for _, c := range cases {
		if !c.got {
			t.Errorf("%s: expected match", c.name)
		}
	}
	if r.MatchesPackage("apache2") || r.MatchesFilename("nginx.conf.bak") {
		t.Fatal("unexpected match")
	}
}

func TestRuleValidationRejectsUnsafeAndUnknown(t *testing.T) {
	valid := Rule{
		SchemaVersion: 1, ID: "custom-ok", Name: "Custom", Category: "system",
		Platforms: []string{"linux"}, DefaultConfigs: []string{"/etc/custom/custom.conf"},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid rule rejected: %v", err)
	}
	mutations := []func(*Rule){
		func(r *Rule) { r.SchemaVersion = 2 },
		func(r *Rule) { r.ID = "Bad ID" },
		func(r *Rule) { r.Category = "other" },
		func(r *Rule) { r.Platforms = []string{"plan9"} },
		func(r *Rule) { r.DefaultConfigs = []string{"etc/custom.conf"} },
		func(r *Rule) { r.DefaultConfigs = []string{"/etc/../etc/custom.conf"} },
		func(r *Rule) { r.ConfigPatterns = []string{"/etc/**/x.conf"} },
		func(r *Rule) { r.ConfigPatterns = []string{"/etc/$(id)/x.conf"} },
		func(r *Rule) { r.ConfigFilenames = []string{"../x.conf"} },
		func(r *Rule) { r.DefaultConfigs = []string{"/etc/ssh/id_rsa"} },
		func(r *Rule) { r.DefaultConfigs = []string{"/etc/.ssh/config"} },
		func(r *Rule) { r.ConfigPatterns = []string{"/etc/ssl/private/*.conf"} },
		func(r *Rule) { r.Name = "evil\nname" },
		func(r *Rule) { r.DefaultConfigs = []string{"/etc/custom/bad\npath.conf"} },
	}
	for i, mutate := range mutations {
		r := valid
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("mutation %d was accepted", i)
		}
	}
}

func TestExternalRuleLoadConflictAndOverride(t *testing.T) {
	dir := t.TempDir()
	foreign := filepath.Join(dir, "foreign.yaml")
	if err := os.WriteFile(foreign, []byte(`schema_version: 1
id: custom-app
name: Custom App
category: system
platforms: [linux]
default_configs: [/etc/custom/app.conf]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Load(LoadOptions{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if res.External != 1 || len(res.Rules) != 31 {
		t.Fatalf("external=%d rules=%d", res.External, len(res.Rules))
	}

	conflict := filepath.Join(dir, "conflict.yaml")
	if err := os.WriteFile(conflict, []byte(`schema_version: 1
id: nginx
name: Override Nginx
category: web_server
platforms: [linux]
default_configs: [/etc/nginx/nginx.conf]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(LoadOptions{Dir: dir}); err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("expected conflict, got %v", err)
	}
	over, err := Load(LoadOptions{Dir: dir, AllowOverride: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(over.Overridden) != 1 || over.Overridden[0] != "nginx" {
		t.Fatalf("overridden=%v", over.Overridden)
	}
	for _, r := range over.Rules {
		if r.ID == "nginx" && (r.Source != "external" || r.Name != "Override Nginx") {
			t.Fatalf("override not applied: %#v", r)
		}
	}
}

func TestExternalRuleStrictParsing(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte(`schema_version: 1
id: evil
name: Evil
category: system
platforms: [linux]
default_configs: [/etc/evil.conf]
command: /bin/sh -c id
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(LoadOptions{Dir: dir}); err == nil || !strings.Contains(err.Error(), "field command") {
		t.Fatalf("unknown field not rejected: %v", err)
	}
	if err := os.WriteFile(bad, []byte(`schema_version: 1
id: evil
name: Evil
category: system
platforms: [linux]
default_configs: [/etc/evil.conf]
---
schema_version: 1
id: evil2
name: Evil2
category: system
platforms: [linux]
default_configs: [/etc/evil2.conf]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(LoadOptions{Dir: dir}); err == nil {
		t.Fatal("multi-document rule accepted")
	}
}

func TestExampleExternalRuleLoads(t *testing.T) {
	dir, err := filepath.Abs(filepath.Join("..", "..", "examples", "rules"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Load(LoadOptions{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if res.External != 1 || len(res.Rules) != 31 {
		t.Fatalf("external=%d rules=%d", res.External, len(res.Rules))
	}
}

func TestExternalRuleRejectsSpecialFilesAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "target.yaml")
	if err := os.WriteFile(target, []byte("schema_version: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "link.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe.yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Load(LoadOptions{Dir: dir})
	if err != nil {
		t.Fatalf("special files should be skipped, got %v", err)
	}
	if len(res.Rules) != 30 {
		t.Fatalf("unexpected rule count %d", len(res.Rules))
	}
	if len(res.Warnings) < 2 {
		t.Fatalf("expected skip warnings, got %v", res.Warnings)
	}
}

func TestWindowsRuleAndPlatformSupport(t *testing.T) {
	r := Rule{
		SchemaVersion: 1, ID: "win-app", Name: "Windows App", Category: "system",
		Platforms:       []string{"windows"},
		DefaultConfigs:  []string{`C:\ProgramData\WinApp\app.conf`},
		ConfigPatterns:  []string{`C:\ProgramData\WinApp\conf.d\*.conf`},
		ConfigFilenames: []string{"app.conf"},
		ProcessNames:    []string{"winapp"},
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("windows rule rejected: %v", err)
	}
	if !r.SupportsOS("windows") || r.SupportsOS("linux") {
		t.Fatal("platform support mismatch")
	}
	if !r.MatchesProcess("WINAPP.EXE", "") {
		t.Fatal(".exe process name not matched")
	}
	if err := (&Rule{
		SchemaVersion: 1, ID: "bad-win", Name: "Bad", Category: "system",
		Platforms: []string{"windows"}, ConfigPatterns: []string{`C:\ProgramData\**\*.conf`},
	}).Validate(); err == nil {
		t.Fatal("recursive Windows pattern accepted")
	}
}
