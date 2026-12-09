package collector_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"hostrecon/internal/collector"
	"hostrecon/internal/testutil"
)

type fakeRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

func (f fakeRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return f(ctx, name, args...)
}

func TestCollectHostFixture(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteBasicHost(t, root)
	ev := collector.CollectHost(root, false)
	if ev.Host.OS != "linux" || ev.Host.Distribution != "Fixture Linux" || ev.Host.DistributionVersion != "1.0" {
		t.Fatalf("host=%#v", ev.Host)
	}
	if ev.Host.Kernel != "6.0-fixture" || ev.Host.Hostname == "" {
		t.Fatalf("kernel/hostname=%#v", ev.Host)
	}
	if len(ev.Warnings) != 0 {
		t.Fatalf("warnings=%v", ev.Warnings)
	}
	noName := collector.CollectHost(root, true)
	if noName.Host.Hostname != "" {
		t.Fatalf("hostname not suppressed: %q", noName.Host.Hostname)
	}
}

func TestCollectHostMissingFilesDegrades(t *testing.T) {
	ev := collector.CollectHost(testutil.Root(t), true)
	if len(ev.Warnings) < 2 {
		t.Fatalf("warnings=%v", ev.Warnings)
	}
}

func TestCollectServicesMetadataOnly(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteBasicHost(t, root)
	testutil.WriteFile(t, root, "/proc/123/cmdline", "nginx --secret=SECRET_MARKER\n")
	testutil.WriteProcess(t, root, 123, "nginx", "/bin/sh")
	testutil.WriteProcess(t, root, 200, "worker", "/bin/sh")
	runner := fakeRunner(func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != "systemctl" {
			t.Fatalf("unexpected command %s", name)
		}
		return []byte("nginx.service loaded active running Nginx\nssh.service loaded active running OpenSSH\n"), nil
	})
	ev := collector.CollectServices(context.Background(), collector.ServicesOptions{
		Root: root, Runner: runner, Systemctl: true,
	})
	if !ev.SystemdAvailable || !ev.ProcessesAvailable {
		t.Fatalf("availability=%#v", ev)
	}
	if len(ev.RunningUnits) != 2 || ev.RunningUnits[0] != "nginx.service" {
		t.Fatalf("units=%v", ev.RunningUnits)
	}
	if len(ev.Processes) != 2 || ev.Processes[0].Name != "nginx" {
		t.Fatalf("processes=%v", ev.Processes)
	}
	data, _ := json.Marshal(ev)
	if strings.Contains(string(data), "SECRET_MARKER") || strings.Contains(string(data), "cmdline") {
		t.Fatalf("collector leaked command line: %s", data)
	}
}

func TestCollectServicesMissingProc(t *testing.T) {
	root := testutil.Root(t)
	ev := collector.CollectServices(context.Background(), collector.ServicesOptions{Root: root})
	if ev.ProcessesAvailable || len(ev.Warnings) == 0 {
		t.Fatalf("expected degradation: %#v", ev)
	}
}

func TestCollectPackagesDPKGFixture(t *testing.T) {
	root := testutil.Root(t)
	status := `Package: nginx
Status: install ok installed
Version: 1.24.0-1
Conffiles:
 /etc/nginx/nginx.conf abc
 /etc/nginx/mime.types def
Description: web server

Package: apache2
Status: install ok installed
Version: 2.4.0
Conffiles:
 /etc/apache2/apache2.conf xyz

Package: removed
Status: deinstall ok config-files
Version: 1
Conffiles:
 /etc/removed/removed.conf zzz

`
	testutil.WriteFile(t, root, "/var/lib/dpkg/status", status)
	ev := collector.CollectPackages(context.Background(), collector.PackagesOptions{
		Root: root, Match: func(name string) bool { return strings.HasPrefix(name, "nginx") },
	})
	if !ev.Available || ev.Manager != "dpkg" {
		t.Fatalf("evidence=%#v", ev)
	}
	if len(ev.Packages) != 1 {
		t.Fatalf("packages=%#v", ev.Packages)
	}
	p := ev.Packages[0]
	if p.Name != "nginx" || p.Version != "1.24.0-1" || len(p.Conffiles) != 2 {
		t.Fatalf("package=%#v", p)
	}
}

func TestCollectPackagesRPMFallbackFixedArgs(t *testing.T) {
	root := testutil.Root(t)
	var calls [][]string
	runner := fakeRunner(func(ctx context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{name}, args...))
		switch {
		case name == "rpm" && len(args) == 3 && args[0] == "-qa":
			return []byte("nginx\t1.24-1\nbash\t5.2-1\n"), nil
		case name == "rpm" && len(args) == 2 && args[0] == "-qc" && args[1] == "nginx":
			return []byte("/etc/nginx/nginx.conf\n/etc/nginx/mime.types\n"), nil
		default:
			return nil, errors.New("unexpected")
		}
	})
	ev := collector.CollectPackages(context.Background(), collector.PackagesOptions{
		Root: root, Runner: runner, AllowCommandFallback: true,
		Match: func(name string) bool { return name == "nginx" },
	})
	if !ev.Available || ev.Manager != "rpm" || len(ev.Packages) != 2 {
		t.Fatalf("evidence=%#v", ev)
	}
	if len(calls) != 2 {
		t.Fatalf("calls=%v", calls)
	}
	if strings.Join(calls[1], " ") != "rpm -qc nginx" {
		t.Fatalf("unexpected args: %v", calls[1])
	}
}

func TestCollectPackagesNoManager(t *testing.T) {
	ev := collector.CollectPackages(context.Background(), collector.PackagesOptions{Root: testutil.Root(t)})
	if ev.Available || len(ev.Warnings) == 0 {
		t.Fatalf("expected unavailable: %#v", ev)
	}
}

func TestCollectEnvironmentMasksByDefault(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteProcess(t, root, 700, "nginx", "/bin/sh")
	testutil.WriteFile(t, root, "/proc/700/environ", "PATH=/usr/bin\x00DB_PASSWORD=topsecret\x00PUBLIC_HOST=example\x00")
	ev := collector.CollectEnvironment(context.Background(), collector.EnvOptions{
		Root: root, Enabled: true, CollectProcs: true,
		Match: func(name string) bool { return name == "nginx" },
	})
	if !ev.Available {
		t.Fatalf("env=%#v", ev)
	}
	procVars := 0
	for _, v := range ev.Variables {
		if v.Source == "pid:700:nginx" {
			procVars++
		}
	}
	if procVars != 3 {
		t.Fatalf("process env=%#v", ev)
	}
	for _, v := range ev.Variables {
		if v.Source != "pid:700:nginx" {
			continue
		}
		if v.Name == "DB_PASSWORD" {
			if !v.Sensitive || v.Value != nil {
				t.Fatalf("secret not masked: %#v", v)
			}
		}
		if v.Name == "PUBLIC_HOST" && (v.Value == nil || *v.Value != "example") {
			t.Fatalf("public value wrong: %#v", v)
		}
	}
}

func TestCollectEnvironmentRevealAndDisabled(t *testing.T) {
	root := testutil.Root(t)
	testutil.WriteProcess(t, root, 701, "nginx", "/bin/sh")
	testutil.WriteFile(t, root, "/proc/701/environ", "API_TOKEN=revealed-token\x00")
	ev := collector.CollectEnvironment(context.Background(), collector.EnvOptions{
		Root: root, Enabled: true, Reveal: true, CollectProcs: true,
		Match: func(name string) bool { return true },
	})
	foundToken := false
	for _, v := range ev.Variables {
		if v.Name == "API_TOKEN" && v.Source != "self" {
			foundToken = true
			if v.Value == nil || *v.Value != "revealed-token" {
				t.Fatalf("reveal failed: %#v", v)
			}
		}
	}
	if !foundToken {
		t.Fatalf("API_TOKEN not collected: %#v", ev)
	}
	disabled := collector.CollectEnvironment(context.Background(), collector.EnvOptions{Root: root, Enabled: false})
	if disabled.Available || len(disabled.Variables) != 0 {
		t.Fatalf("disabled env collected: %#v", disabled)
	}
}
