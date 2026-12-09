package discovery_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hostrecon/internal/collector"
	"hostrecon/internal/discovery"
	"hostrecon/internal/model"
	"hostrecon/internal/rules"
	"hostrecon/internal/secret"
	"hostrecon/internal/testutil"
)

func allRules(t *testing.T) []rules.Rule {
	t.Helper()
	res, err := rules.LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	return res.Rules
}

func oneRule(t *testing.T, id string) rules.Rule {
	t.Helper()
	for _, r := range allRules(t) {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("rule %s not found", id)
	return rules.Rule{}
}

func runEngine(t *testing.T, root string, rs []rules.Rule, scope model.Scope, input discovery.Input) discovery.Result {
	t.Helper()
	if scope.Depth == 0 {
		scope.Depth = 4
	}
	if scope.Workers == 0 {
		scope.Workers = 2
	}
	if scope.MaxFiles == 0 {
		scope.MaxFiles = 1000
	}
	scope.Root = root
	return (&discovery.Engine{
		Rules: rs, Resolver: testutil.NewResolver(t, root), Scope: scope,
		Budget: &model.Budget{Max: scope.MaxFiles},
	}).Discover(context.Background(), input)
}

func findSoftware(r discovery.Result, id string) *model.SoftwareInstance {
	for i := range r.Software {
		if r.Software[i].RuleID == id {
			return &r.Software[i]
		}
	}
	return nil
}

func hasEvidence(ev []model.Evidence, typ string) bool {
	for _, e := range ev {
		if e.Type == typ {
			return true
		}
	}
	return false
}

func TestEveryBuiltinRulePositiveAndNegative(t *testing.T) {
	for _, rule := range allRules(t) {
		rule := rule
		t.Run(rule.ID, func(t *testing.T) {
			if len(rule.DefaultConfigs) == 0 {
				t.Fatalf("test requires a default config for %s", rule.ID)
			}
			root := testutil.Root(t)
			testutil.WriteFile(t, root, rule.DefaultConfigs[0], "fixture\n")
			res := runEngine(t, root, []rules.Rule{rule}, model.Scope{Mode: model.ModeQuick}, discovery.Input{})
			sw := findSoftware(res, rule.ID)
			if sw == nil || len(sw.ConfigFiles) != 1 {
				t.Fatalf("positive result=%#v warnings=%v", res, res.Warnings)
			}
			cfg := sw.ConfigFiles[0]
			if cfg.Path != rule.DefaultConfigs[0] || cfg.Status != model.StatusCandidate || cfg.Confidence != 65 {
				t.Fatalf("positive cfg=%#v", cfg)
			}
			if sw.RuntimeStatus == model.RuntimeRunning {
				t.Fatalf("path existence misreported as running")
			}

			empty := testutil.Root(t)
			neg := runEngine(t, empty, []rules.Rule{rule}, model.Scope{Mode: model.ModeQuick}, discovery.Input{})
			if findSoftware(neg, rule.ID) != nil {
				t.Fatalf("negative fixture produced %#v", neg.Software)
			}
		})
	}
}

func TestActiveOnlyWithRunningEvidence(t *testing.T) {
	rule := oneRule(t, "nginx")
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/etc/nginx/nginx.conf", "server {}\n")

	candidate := runEngine(t, root, []rules.Rule{rule}, model.Scope{Mode: model.ModeQuick}, discovery.Input{})
	sw := findSoftware(candidate, "nginx")
	if sw == nil || sw.ConfigFiles[0].Status != model.StatusCandidate || sw.ConfigFiles[0].Confidence != 65 {
		t.Fatalf("candidate=%#v", sw)
	}
	if sw.RuntimeStatus == model.RuntimeRunning {
		t.Fatal("not running but marked running")
	}

	running := runEngine(t, root, []rules.Rule{rule}, model.Scope{Mode: model.ModeQuick}, discovery.Input{
		Services: collector.ServiceEvidence{RunningUnits: []string{"nginx.service"}},
	})
	sw = findSoftware(running, "nginx")
	if sw == nil || sw.RuntimeStatus != model.RuntimeRunning {
		t.Fatalf("running=%#v", sw)
	}
	if sw.ConfigFiles[0].Status != model.StatusActive || sw.ConfigFiles[0].Confidence != 95 {
		t.Fatalf("active cfg=%#v", sw.ConfigFiles[0])
	}
}

func TestInstalledPackageNotRunning(t *testing.T) {
	rule := oneRule(t, "nginx")
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/etc/nginx/nginx.conf", "server {}\n")
	res := runEngine(t, root, []rules.Rule{rule}, model.Scope{Mode: model.ModeQuick}, discovery.Input{
		Packages: collector.PackageEvidence{Available: true, Packages: []collector.Package{{
			Name: "nginx", Version: "1.24", Source: "dpkg", Conffiles: []string{"/etc/nginx/nginx.conf"},
		}}},
	})
	sw := findSoftware(res, "nginx")
	if sw == nil {
		t.Fatal("software missing")
	}
	if sw.RuntimeStatus != model.RuntimeInstalled {
		t.Fatalf("runtime=%s", sw.RuntimeStatus)
	}
	if sw.Version == nil || *sw.Version != "1.24" {
		t.Fatalf("version=%v", sw.Version)
	}
	cfg := sw.ConfigFiles[0]
	if cfg.Status != model.StatusInstalled || cfg.Confidence != 75 {
		t.Fatalf("cfg=%#v", cfg)
	}
	if !hasEvidence(cfg.Evidence, model.EvidenceDefaultRule) || !hasEvidence(cfg.Evidence, model.EvidencePackageConffile) {
		t.Fatalf("evidence=%#v", cfg.Evidence)
	}
}

func TestNonstandardScanStaysCandidateEvenWhenRunning(t *testing.T) {
	rule := oneRule(t, "nginx")
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/opt/app/nginx.conf", "SECRET_MARKER_IN_CONTENT\n")
	scope := model.Scope{Mode: model.ModeStandard, ScanEnabled: true, ScanDirs: []string{"/opt/app"}, Depth: 4}
	res := runEngine(t, root, []rules.Rule{rule}, scope, discovery.Input{
		Services: collector.ServiceEvidence{RunningUnits: []string{"nginx.service"}},
	})
	sw := findSoftware(res, "nginx")
	if sw == nil || len(sw.ConfigFiles) != 1 {
		t.Fatalf("result=%#v", res)
	}
	cfg := sw.ConfigFiles[0]
	if cfg.Path != "/opt/app/nginx.conf" || cfg.Status != model.StatusCandidate || cfg.Confidence != 40 {
		t.Fatalf("scanned cfg=%#v", cfg)
	}
	if !hasEvidence(cfg.Evidence, model.EvidenceDirectoryScan) {
		t.Fatalf("evidence=%#v", cfg.Evidence)
	}
	data, _ := json.Marshal(res)
	if strings.Contains(string(data), "SECRET_MARKER_IN_CONTENT") {
		t.Fatal("file content leaked into result")
	}
}

func TestMySQLAndMariaDBStayDistinctOnSharedPath(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/etc/my.cnf", "[mysqld]\n")
	rs := []rules.Rule{oneRule(t, "mysql"), oneRule(t, "mariadb")}
	res := runEngine(t, root, rs, model.Scope{Mode: model.ModeQuick}, discovery.Input{
		Packages: collector.PackageEvidence{Available: true, Packages: []collector.Package{
			{Name: "mysql-server", Version: "8.0", Source: "dpkg", Conffiles: []string{"/etc/my.cnf"}},
			{Name: "mariadb-server", Version: "10.11", Source: "dpkg", Conffiles: []string{"/etc/my.cnf"}},
		}},
	})
	mysql := findSoftware(res, "mysql")
	maria := findSoftware(res, "mariadb")
	if mysql == nil || maria == nil {
		t.Fatalf("software=%#v", res.Software)
	}
	if mysql.InstanceID == maria.InstanceID {
		t.Fatal("instances merged")
	}
	if len(mysql.ConfigFiles) != 1 || len(maria.ConfigFiles) != 1 || mysql.ConfigFiles[0].Path != maria.ConfigFiles[0].Path {
		t.Fatalf("configs mysql=%#v maria=%#v", mysql.ConfigFiles, maria.ConfigFiles)
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "multiple software instances") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing ambiguity warning: %v", res.Warnings)
	}
}

func TestDirectoryScanUnassociatedAndExclusions(t *testing.T) {
	rule := oneRule(t, "nginx")
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/opt/app/custom.conf", "SECRET_A\n")
	testutil.WriteFile(t, root, "/opt/app/nginx.conf", "SECRET_B\n")
	testutil.WriteFile(t, root, "/opt/app/.ssh/config", "SECRET_C\n")
	testutil.WriteFile(t, root, "/opt/app/custom.conf.bak", "SECRET_D\n")
	testutil.WriteFile(t, root, "/opt/app/private.key", "SECRET_E\n")
	testutil.WriteFile(t, root, "/opt/app/nginx.conf.example", "SECRET_F\n")
	scope := model.Scope{Mode: model.ModeStandard, ScanEnabled: true, ScanDirs: []string{"/opt/app"}, Depth: 4}
	res := runEngine(t, root, []rules.Rule{rule}, scope, discovery.Input{})
	if len(res.Unassociated) != 1 || res.Unassociated[0].Path != "/opt/app/custom.conf" {
		t.Fatalf("unassociated=%#v warnings=%v", res.Unassociated, res.Warnings)
	}
	if res.Unassociated[0].Status != model.StatusCandidate || res.Unassociated[0].Confidence != 40 {
		t.Fatalf("unassociated cfg=%#v", res.Unassociated[0])
	}
	sw := findSoftware(res, "nginx")
	if sw == nil || len(sw.ConfigFiles) != 1 || sw.ConfigFiles[0].Path != "/opt/app/nginx.conf" {
		t.Fatalf("software=%#v", sw)
	}
	data, _ := json.Marshal(res)
	for _, secret := range []string{"SECRET_A", "SECRET_B", "SECRET_C", "SECRET_D", "SECRET_E", "SECRET_F"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("secret marker %s leaked", secret)
		}
	}
}

func TestBudgetLimitAndCancellation(t *testing.T) {
	rule := oneRule(t, "nginx")
	root := testutil.Root(t)
	for i := 0; i < 20; i++ {
		testutil.WriteFile(t, root, "/opt/app/f"+string(rune('a'+i))+".conf", "x\n")
	}
	scope := model.Scope{Mode: model.ModeStandard, ScanEnabled: true, ScanDirs: []string{"/opt/app"}, Depth: 4, MaxFiles: 2, Workers: 2}
	res := runEngine(t, root, []rules.Rule{rule}, scope, discovery.Input{})
	if len(res.Limits) == 0 {
		t.Fatalf("expected limit, warnings=%v", res.Warnings)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	eng := &discovery.Engine{Rules: []rules.Rule{rule}, Resolver: testutil.NewResolver(t, root), Scope: scope, Budget: &model.Budget{Max: 100}}
	canceled := eng.Discover(ctx, discovery.Input{})
	if len(canceled.Warnings) == 0 {
		t.Fatal("expected cancellation warning")
	}
}

func TestPermissionRestrictedScanRecordsPartialEvidence(t *testing.T) {
	rule := oneRule(t, "nginx")
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/opt/app/locked/x.conf", "x\n")
	locked := testutil.Real(t, root, "/opt/app/locked")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o755)
	scope := model.Scope{Mode: model.ModeStandard, ScanEnabled: true, ScanDirs: []string{"/opt/app"}, Depth: 4}
	res := runEngine(t, root, []rules.Rule{rule}, scope, discovery.Input{})
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(strings.ToLower(w), "permission denied") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings=%v", res.Warnings)
	}
}

func TestDefaultPathOutsideScopeNotChecked(t *testing.T) {
	rule := rules.Rule{
		SchemaVersion: 1, ID: "outside", Name: "Outside", Category: "system",
		Platforms: []string{"linux"}, DefaultConfigs: []string{"/home/user/app/outside.conf"},
	}
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/home/user/app/outside.conf", "x\n")
	res := runEngine(t, root, []rules.Rule{rule}, model.Scope{Mode: model.ModeQuick}, discovery.Input{})
	if len(res.Software) != 0 {
		t.Fatalf("outside-scope path discovered: %#v", res.Software)
	}
	if _, err := filepath.Abs("/"); err != nil {
		t.Fatal(err)
	}
}

func TestConfigPatternScopeAndExpansion(t *testing.T) {
	rule := rules.Rule{
		SchemaVersion: 1, ID: "pattern-app", Name: "Pattern App", Category: "system",
		Platforms: []string{"linux"}, ConfigPatterns: []string{"/opt/app/*.conf"},
	}
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/opt/app/a.conf", "x\n")
	testutil.WriteFile(t, root, "/usr/share/outside/b.conf", "x\n")
	outsideRule := rules.Rule{
		SchemaVersion: 1, ID: "outside-pattern", Name: "Outside Pattern", Category: "system",
		Platforms: []string{"linux"}, ConfigPatterns: []string{"/usr/share/outside/*.conf"},
	}

	scope := model.Scope{Mode: model.ModeStandard, ScanEnabled: true, ScanDirs: []string{"/opt/app"}, Depth: 4}
	res := runEngine(t, root, []rules.Rule{rule, outsideRule}, scope, discovery.Input{})
	sw := findSoftware(res, "pattern-app")
	if sw == nil || len(sw.ConfigFiles) != 1 {
		t.Fatalf("pattern result=%#v", res)
	}
	if !hasEvidence(sw.ConfigFiles[0].Evidence, model.EvidenceConfigPattern) {
		t.Fatalf("evidence=%#v", sw.ConfigFiles[0].Evidence)
	}
	if findSoftware(res, "outside-pattern") != nil {
		t.Fatalf("out-of-scope pattern expanded: %#v", res.Software)
	}
}

func TestHiddenFilesDisabledAndEnabled(t *testing.T) {
	rule := oneRule(t, "nginx")
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/opt/app/.env", "DB_PASSWORD=hidden-secret\n")
	testutil.WriteFile(t, root, "/opt/app/.hidden.conf", "x\n")
	testutil.WriteFile(t, root, "/opt/app/nginx.conf", "x\n")

	normal := runEngine(t, root, []rules.Rule{rule}, model.Scope{
		Mode: model.ModeStandard, ScanEnabled: true, ScanDirs: []string{"/opt/app"}, Depth: 4,
	}, discovery.Input{})
	for _, cfg := range normal.Unassociated {
		if strings.HasPrefix(filepath.Base(cfg.Path), ".") {
			t.Fatalf("hidden file discovered without opt-in: %s", cfg.Path)
		}
	}

	hidden := runEngine(t, root, []rules.Rule{rule}, model.Scope{
		Mode: model.ModeStandard, ScanEnabled: true, ScanDirs: []string{"/opt/app"}, Depth: 4, HiddenFiles: true,
	}, discovery.Input{})
	foundDotEnv := false
	foundHiddenConf := false
	for _, cfg := range hidden.Unassociated {
		switch filepath.Base(cfg.Path) {
		case ".env":
			foundDotEnv = true
		case ".hidden.conf":
			foundHiddenConf = true
		}
	}
	if !foundDotEnv || !foundHiddenConf {
		t.Fatalf("hidden candidates missing: %#v", hidden.Unassociated)
	}
}

func TestSensitiveExtractionOptIn(t *testing.T) {
	rule := oneRule(t, "nginx")
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/etc/nginx/nginx.conf", "db_password = \"top-secret\"\napi_token: abc123\nuser = alice\n")

	off := runEngine(t, root, []rules.Rule{rule}, model.Scope{Mode: model.ModeQuick}, discovery.Input{})
	if off.SensitiveRun.Enabled || len(off.Sensitive) != 0 {
		t.Fatalf("sensitive extraction ran without opt-in: %#v", off.SensitiveRun)
	}

	on := runEngine(t, root, []rules.Rule{rule}, model.Scope{Mode: model.ModeQuick, AllowSensitive: true}, discovery.Input{})
	engOpts := secret.DefaultOptions()
	_ = engOpts
	if !on.SensitiveRun.Enabled || on.SensitiveRun.FilesRead != 1 || len(on.Sensitive) < 2 {
		t.Fatalf("sensitive extraction failed: %#v %#v", on.SensitiveRun, on.Sensitive)
	}
	values := map[string]string{}
	for _, f := range on.Sensitive {
		values[f.Key] = f.Value
	}
	if values["db_password"] != "top-secret" || values["api_token"] != "abc123" {
		t.Fatalf("findings=%#v", on.Sensitive)
	}
	for _, f := range on.Sensitive {
		if f.Key == "user" {
			t.Fatalf("non-sensitive value extracted: %#v", f)
		}
	}
}

func TestEnvironmentAssociation(t *testing.T) {
	rule := oneRule(t, "nginx")
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/etc/nginx/nginx.conf", "x\n")
	res := runEngine(t, root, []rules.Rule{rule}, model.Scope{Mode: model.ModeQuick}, discovery.Input{
		Environment: []collector.EnvVariable{
			{Name: "PATH", Value: strPtr("/usr/bin"), Source: "self"},
			{Name: "DB_PASSWORD", Source: "pid:42:nginx", Sensitive: true},
		},
	})
	if len(res.Environment) != 1 || res.Environment[0].Name != "PATH" {
		t.Fatalf("self env=%#v", res.Environment)
	}
	sw := findSoftware(res, "nginx")
	if sw == nil || len(sw.Environment) != 1 || sw.Environment[0].Name != "DB_PASSWORD" {
		t.Fatalf("instance env=%#v", sw)
	}
	if sw.Environment[0].Value != nil {
		t.Fatal("masked env leaked value")
	}
}

func strPtr(s string) *string { return &s }

func TestRulesAreFilteredByRuntimePlatform(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteFile(t, root, "/etc/winapp/winapp.conf", "x\n")
	winRule := rules.Rule{
		SchemaVersion: 1, ID: "winonly", Name: "WinOnly", Category: "system",
		Platforms: []string{"windows"}, DefaultConfigs: []string{"/etc/winapp/winapp.conf"},
	}
	res := runEngine(t, root, []rules.Rule{winRule}, model.Scope{Mode: model.ModeQuick}, discovery.Input{})
	if findSoftware(res, "winonly") != nil {
		t.Fatalf("windows-only rule active on non-windows runtime: %#v", res.Software)
	}
}
