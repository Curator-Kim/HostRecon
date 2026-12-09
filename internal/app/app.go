// Package app implements CLI parsing, orchestration, and exit-code mapping.
package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"hostrecon/internal/collector"
	"hostrecon/internal/discovery"
	"hostrecon/internal/fsutil"
	"hostrecon/internal/model"
	"hostrecon/internal/output"
	"hostrecon/internal/platform"
	"hostrecon/internal/rules"
	"hostrecon/internal/secret"
)

// Options provides injectable process boundaries for tests.
type Options struct {
	Stdout io.Writer
	Stderr io.Writer
	Root   string
	Runner collector.Runner
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("empty value")
	}
	*s = append(*s, v)
	return nil
}

// Run parses args, executes the selected action, and returns a documented exit
// code. It never panics on invalid input.
func Run(parent context.Context, args []string, opts Options) int {
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	if opts.Stderr == nil {
		opts.Stderr = io.Discard
	}
	if opts.Root == "" {
		opts.Root = fsutil.DefaultRoot()
	}
	if opts.Runner == nil {
		opts.Runner = collector.ExecRunner{}
	}
	if parent == nil {
		parent = context.Background()
	}

	fs := flag.NewFlagSet("hostrecon", flag.ContinueOnError)
	fs.SetOutput(opts.Stderr)
	var scanDirs stringList
	mode := fs.String("mode", model.ModeQuick, "scan mode: quick, standard, deep")
	configOnly := fs.Bool("config-only", false, "show only software and configuration fields")
	target := fs.String("target", "", "comma-separated rule IDs to include")
	fs.Var(&scanDirs, "scan-dir", "explicit application directory to scan (repeatable)")
	depth := fs.Int("depth", 4, "directory traversal depth limit")
	timeout := fs.Duration("timeout", 0, "total run timeout (Go duration; default by mode)")
	maxFiles := fs.Int("max-files", 0, "maximum visited entries (default by mode)")
	workers := fs.Int("workers", 4, "maximum concurrent workers (1-64)")
	format := fs.String("format", "table", "output format: table or json")
	colorMode := fs.String("color", "auto", "color output: auto, always, never")
	outputPath := fs.String("output", "", "output file (exclusive create, mode 0600)")
	fs.StringVar(outputPath, "o", "", "alias for --output")
	rulesDir := fs.String("rules", "", "external rule directory")
	listRules := fs.Bool("list-rules", false, "list successfully loaded rules and exit")
	validateRules := fs.Bool("validate-rules", false, "validate rules and exit without scanning")
	noHostname := fs.Bool("no-hostname", false, "do not collect or output hostname")
	collectEnv := fs.Bool("collect-env", true, "collect environment variables from HostRecon and rule-matched processes (default true; secret values masked)")
	noEnv := fs.Bool("no-env", false, "disable default environment variable collection")
	revealEnv := fs.Bool("reveal-env", false, "emit sensitive environment values in clear text")
	hiddenFiles := fs.Bool("hidden", true, "include hidden dotfile configuration candidates in --scan-dir walks (default true)")
	noHidden := fs.Bool("no-hidden", false, "disable default hidden-file discovery")
	allowSensitive := fs.Bool("allow-sensitive", false, "extract secret-like values (keys, passwords, tokens) from discovered config files")
	showVersion := fs.Bool("version", false, "show version")
	allowOverride := fs.Bool("allow-rule-override", false, "allow external rules to replace built-in IDs")
	fs.Usage = func() {}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeUsage(opts.Stdout)
			return model.ExitOK
		}
		fmt.Fprintln(opts.Stderr, "hostrecon: use --help for usage")
		return model.ExitInvalid
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(opts.Stderr, "hostrecon: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return model.ExitInvalid
	}
	if *showVersion {
		fmt.Fprintf(opts.Stdout, "hostrecon %s (schema %s)\n", model.ToolVersion, model.SchemaVersion)
		return model.ExitOK
	}
	if *listRules && *validateRules {
		fmt.Fprintln(opts.Stderr, "hostrecon: --list-rules and --validate-rules are mutually exclusive")
		return model.ExitInvalid
	}

	loaded, err := rules.Load(rules.LoadOptions{Dir: *rulesDir, AllowOverride: *allowOverride})
	if err != nil {
		fmt.Fprintf(opts.Stderr, "hostrecon: rule validation failed: %v\n", err)
		return model.ExitInvalid
	}
	for _, warning := range loaded.Warnings {
		fmt.Fprintf(opts.Stderr, "hostrecon: warning: %s\n", warning)
	}
	if *listRules {
		return writeRuleList(opts, *outputPath, loaded)
	}
	if *validateRules {
		text := fmt.Sprintf("validated %d rules (builtin=%d external=%d)\n", len(loaded.Rules), loaded.Builtin, loaded.External)
		if len(loaded.Overridden) > 0 {
			text += "overridden: " + strings.Join(loaded.Overridden, ",") + "\n"
		}
		return writeTextOutput(opts, *outputPath, text)
	}

	scope, err := buildScope(model.Scope{
		Mode:           *mode,
		Root:           opts.Root,
		ScanDirs:       []string(scanDirs),
		Depth:          *depth,
		MaxFiles:       *maxFiles,
		Workers:        *workers,
		Timeout:        *timeout,
		NoHostname:     *noHostname,
		ConfigOnly:     *configOnly,
		CollectEnv:     *collectEnv && !*noEnv,
		HiddenFiles:    *hiddenFiles && !*noHidden,
		AllowSensitive: *allowSensitive,
	}, *target)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "hostrecon: %v\n", err)
		return model.ExitInvalid
	}
	if *format != "table" && *format != "json" {
		fmt.Fprintf(opts.Stderr, "hostrecon: unsupported format %q\n", *format)
		return model.ExitInvalid
	}
	if *colorMode != "auto" && *colorMode != "always" && *colorMode != "never" {
		fmt.Fprintf(opts.Stderr, "hostrecon: unsupported color mode %q\n", *colorMode)
		return model.ExitInvalid
	}
	if *revealEnv && !scope.CollectEnv {
		fmt.Fprintln(opts.Stderr, "hostrecon: --reveal-env requires environment collection (not --no-env)")
		return model.ExitInvalid
	}
	ruleIDs := rules.IDSet(loaded.Rules)
	for _, t := range scope.Targets {
		if !ruleIDs[t] {
			fmt.Fprintf(opts.Stderr, "hostrecon: unknown target rule ID %q\n", t)
			return model.ExitInvalid
		}
	}
	resolver, err := fsutil.NewResolver(opts.Root)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "hostrecon: %v\n", err)
		return model.ExitFatal
	}
	scope.Root = resolver.Root()
	scanDirsNormalized, err := normalizeScanDirs(resolver, scope.ScanDirs)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "hostrecon: %v\n", err)
		return model.ExitInvalid
	}
	scope.ScanDirs = scanDirsNormalized

	runCtx, cancel := context.WithTimeout(parent, scope.Timeout)
	defer cancel()

	caps := platform.Detect(resolver.Root())
	hostEv := collector.CollectHost(resolver.Root(), scope.NoHostname)
	serviceOpts := collector.ServicesOptions{
		Root:      resolver.Root(),
		Runner:    opts.Runner,
		Systemctl: caps.Systemd,
	}
	serviceEv := collector.CollectServices(runCtx, serviceOpts)
	envEv := collector.CollectEnvironment(runCtx, collector.EnvOptions{
		Root:         resolver.Root(),
		Runner:       opts.Runner,
		Enabled:      scope.CollectEnv,
		Reveal:       *revealEnv,
		CollectProcs: true,
		MaxValueLen:  secret.DefaultMaxValueBytes,
		MaxVariables: 4096,
		Match: func(name string) bool {
			for _, r := range loaded.Rules {
				if r.MatchesProcess(name, "") {
					return true
				}
			}
			return false
		},
	})
	var packageEv collector.PackageEvidence
	packageReason := "quick_mode"
	if scope.IncludePackages && runtime.GOOS == "windows" {
		packageReason = "unsupported_platform"
	} else if scope.IncludePackages {
		packageEv = collector.CollectPackages(runCtx, collector.PackagesOptions{
			Root:                 resolver.Root(),
			Runner:               opts.Runner,
			Match:                packageMatcher(loaded.Rules),
			AllowCommandFallback: caps.RPMCommand,
		})
		packageReason = ""
	}

	budget := &model.Budget{Max: scope.MaxFiles}
	engine := &discovery.Engine{
		Rules: loaded.Rules, Resolver: resolver, Scope: scope, Budget: budget,
		AllowSensitive: scope.AllowSensitive, SensitiveLimits: secret.DefaultOptions(),
	}
	disc := engine.Discover(runCtx, discovery.Input{Services: serviceEv, Packages: packageEv, Environment: envEv.Variables})

	report := model.Report{
		SchemaVersion:     model.SchemaVersion,
		ToolVersion:       model.ToolVersion,
		Mode:              scope.Mode,
		Host:              hostEv.Host,
		Environment:       disc.Environment,
		Software:          disc.Software,
		Unassociated:      disc.Unassociated,
		Excluded:          disc.Excluded,
		SensitiveFindings: disc.Sensitive,
		SensitiveScan:     disc.SensitiveRun,
	}
	report.Coverage = buildCoverage(scope, hostEv, serviceEv, envEv, packageEv, packageReason, disc, budget, runCtx)
	report.Complete = coverageComplete(report.Coverage, disc, runCtx)
	if scope.ConfigOnly {
		report = report.ConfigOnly()
	}
	if len(scope.Targets) > 0 {
		report = filterTargets(report, scope.Targets)
	}
	report = output.Normalize(report)

	colorOn := false
	switch *colorMode {
	case "always":
		colorOn = true
	case "auto":
		colorOn = *format == "table" && *outputPath == "" && output.IsTerminal(opts.Stdout)
	}
	if *format == "json" {
		colorOn = false
	}
	if err := writeReport(opts, *outputPath, *format, report, colorOn); err != nil {
		fmt.Fprintf(opts.Stderr, "hostrecon: output failed: %v\n", err)
		if errors.Is(err, os.ErrExist) {
			return model.ExitInvalid
		}
		return model.ExitFatal
	}
	if !report.Complete {
		fmt.Fprintln(opts.Stderr, "hostrecon: partial results; see coverage.limits_hit and coverage.warnings")
		return model.ExitPartial
	}
	return model.ExitOK
}

func buildScope(in model.Scope, target string) (model.Scope, error) {
	switch in.Mode {
	case model.ModeQuick:
		in.IncludePackages = false
		in.ScanEnabled = false
		if in.MaxFiles == 0 {
			in.MaxFiles = 0
		}
		if in.Timeout == 0 {
			in.Timeout = 5 * time.Second
		}
	case model.ModeStandard:
		in.IncludePackages = true
		in.ScanEnabled = true
		if in.MaxFiles == 0 {
			in.MaxFiles = 20000
		}
		if in.Timeout == 0 {
			in.Timeout = 30 * time.Second
		}
	case model.ModeDeep:
		in.IncludePackages = true
		in.ScanEnabled = true
		if in.MaxFiles == 0 {
			in.MaxFiles = 100000
		}
		if in.Timeout == 0 {
			in.Timeout = 120 * time.Second
		}
	default:
		return in, fmt.Errorf("unsupported mode %q", in.Mode)
	}
	if in.Timeout < 0 {
		return in, fmt.Errorf("timeout must be positive")
	}
	if in.MaxFiles < 0 {
		return in, fmt.Errorf("max-files must be non-negative")
	}
	if in.Depth < 1 || in.Depth > 64 {
		return in, fmt.Errorf("depth must be between 1 and 64")
	}
	if in.Workers < 1 || in.Workers > 64 {
		return in, fmt.Errorf("workers must be between 1 and 64")
	}
	if in.Mode == model.ModeQuick && len(in.ScanDirs) > 0 {
		return in, fmt.Errorf("--scan-dir requires --mode standard or --mode deep")
	}
	if target != "" {
		for _, t := range strings.Split(target, ",") {
			t = strings.TrimSpace(t)
			if t != "" {
				in.Targets = append(in.Targets, t)
			}
		}
		sort.Strings(in.Targets)
		in.Targets = unique(in.Targets)
	}
	return in, nil
}

func normalizeScanDirs(resolver *fsutil.Resolver, dirs []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		clean, err := fsutil.Normalize(dir)
		if err != nil {
			return nil, fmt.Errorf("scan-dir %q: %w", dir, err)
		}
		if fsutil.TopLevelForbidden(clean) {
			return nil, fmt.Errorf("scan-dir %q is virtual, device, boot, home, private, or volatile data", dir)
		}
		realPath, err := resolver.Real(clean)
		if err != nil {
			return nil, fmt.Errorf("scan-dir %q: %w", dir, err)
		}
		info, err := os.Lstat(realPath)
		if err != nil {
			return nil, fmt.Errorf("scan-dir %q: %w", dir, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("scan-dir %q is a symlink; use the resolved directory", dir)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("scan-dir %q is not a directory", dir)
		}
		if seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	sort.Strings(out)
	return out, nil
}

func packageMatcher(rs []rules.Rule) func(string) bool {
	return func(name string) bool {
		for _, r := range rs {
			if r.MatchesPackage(name) {
				return true
			}
		}
		return false
	}
}

func buildCoverage(scope model.Scope, host collector.HostEvidence, svc collector.ServiceEvidence, env collector.EnvEvidence, pkg collector.PackageEvidence, pkgReason string, disc discovery.Result, budget *model.Budget, ctx context.Context) model.Coverage {
	cov := model.Coverage{}
	hostStatus := model.CollectorCompleted
	if len(host.Warnings) > 0 {
		hostStatus = model.CollectorDegraded
	}
	cov.Collectors = append(cov.Collectors, model.CollectorStatus{Name: "host", Status: hostStatus, Reason: joinWarnings(host.Warnings)})
	svcStatus := model.CollectorCompleted
	switch {
	case svc.ProcessesAvailable || svc.SystemdAvailable:
	case len(svc.Warnings) > 0:
		svcStatus = model.CollectorDegraded
	default:
		svcStatus = model.CollectorFailed
	}
	cov.Collectors = append(cov.Collectors, model.CollectorStatus{Name: "services", Status: svcStatus, Reason: joinWarnings(svc.Warnings)})
	if !scope.IncludePackages || pkgReason == "unsupported_platform" {
		cov.Collectors = append(cov.Collectors, model.CollectorStatus{Name: "packages", Status: model.CollectorSkipped, Reason: pkgReason})
	} else if pkg.Available {
		cov.Collectors = append(cov.Collectors, model.CollectorStatus{Name: "packages", Status: model.CollectorCompleted, Reason: pkg.Manager})
	} else {
		status := model.CollectorDegraded
		if len(pkg.Warnings) == 0 {
			status = model.CollectorFailed
		}
		cov.Collectors = append(cov.Collectors, model.CollectorStatus{Name: "packages", Status: status, Reason: joinWarnings(pkg.Warnings)})
	}
	if scope.CollectEnv {
		envStatus := model.CollectorCompleted
		if len(env.Warnings) > 0 {
			envStatus = model.CollectorDegraded
		}
		cov.Collectors = append(cov.Collectors, model.CollectorStatus{Name: "environment", Status: envStatus, Reason: joinWarnings(env.Warnings)})
	} else {
		cov.Collectors = append(cov.Collectors, model.CollectorStatus{Name: "environment", Status: model.CollectorSkipped, Reason: "not_requested"})
	}
	cov.Collectors = append(cov.Collectors, model.CollectorStatus{Name: "rules", Status: model.CollectorCompleted})
	scanStatus := model.CollectorCompleted
	scanReason := ""
	if scope.Mode == model.ModeQuick {
		scanStatus = model.CollectorSkipped
		scanReason = "quick_mode"
	} else if len(scope.ScanDirs) == 0 {
		scanReason = "no_explicit_scan_dirs"
	}
	cov.Collectors = append(cov.Collectors, model.CollectorStatus{Name: "scanner", Status: scanStatus, Reason: scanReason})
	discStatus := model.CollectorCompleted
	discReason := ""
	if ctx.Err() != nil {
		discStatus = model.CollectorDegraded
		discReason = "timeout_or_canceled"
	} else if len(disc.Limits) > 0 || budget.Hit {
		discStatus = model.CollectorDegraded
		discReason = "budget_limit"
	} else if hasPartialWarning(disc.Warnings) {
		discStatus = model.CollectorDegraded
		discReason = "permission_limited"
	}
	cov.Collectors = append(cov.Collectors, model.CollectorStatus{Name: "discovery", Status: discStatus, Reason: discReason})
	if scope.AllowSensitive {
		sensitiveStatus := model.CollectorCompleted
		sensitiveReason := ""
		if disc.SensitiveRun.LimitReached || disc.SensitiveRun.Truncated {
			sensitiveStatus = model.CollectorDegraded
			sensitiveReason = "limit_reached"
		}
		cov.Collectors = append(cov.Collectors, model.CollectorStatus{Name: "sensitive", Status: sensitiveStatus, Reason: sensitiveReason})
	} else {
		cov.Collectors = append(cov.Collectors, model.CollectorStatus{Name: "sensitive", Status: model.CollectorSkipped, Reason: "not_requested"})
	}

	cov.LimitsHit = append(cov.LimitsHit, disc.Limits...)
	if budget.Hit {
		cov.LimitsHit = append(cov.LimitsHit, "filesystem_entry_budget_exhausted")
	}
	cov.Warnings = append(cov.Warnings, host.Warnings...)
	cov.Warnings = append(cov.Warnings, svc.Warnings...)
	cov.Warnings = append(cov.Warnings, env.Warnings...)
	cov.Warnings = append(cov.Warnings, pkg.Warnings...)
	cov.Warnings = append(cov.Warnings, disc.Warnings...)
	sort.Strings(cov.LimitsHit)
	cov.LimitsHit = uniqueEmpty(cov.LimitsHit)
	sort.Strings(cov.Warnings)
	cov.Warnings = uniqueEmpty(cov.Warnings)
	return cov
}

func coverageComplete(cov model.Coverage, disc discovery.Result, ctx context.Context) bool {
	if ctx.Err() != nil || len(disc.Limits) > 0 || len(cov.LimitsHit) > 0 {
		return false
	}
	for _, c := range cov.Collectors {
		if c.Status == model.CollectorDegraded || c.Status == model.CollectorFailed {
			return false
		}
	}
	for _, w := range cov.Warnings {
		if hasPartialWarning([]string{w}) {
			return false
		}
	}
	return true
}

func hasPartialWarning(warnings []string) bool {
	for _, w := range warnings {
		l := strings.ToLower(w)
		if strings.Contains(l, "permission denied") || strings.Contains(l, "permission_denied") ||
			strings.Contains(l, "unreadable") || strings.Contains(l, "canceled") || strings.Contains(l, "cancelled") {
			return true
		}
	}
	return false
}

func writeReport(opts Options, path, format string, report model.Report, color bool) error {
	return writeExclusive(opts, path, func(w io.Writer) error {
		if format == "json" {
			return output.WriteJSON(w, report)
		}
		return output.WriteTerminalWithOptions(w, report, output.TerminalOptions{Color: color})
	})
}

func writeRuleList(opts Options, path string, loaded rules.LoadResult) int {
	return writeTextOutput(opts, path, renderRuleList(loaded))
}

func renderRuleList(loaded rules.LoadResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-20s %-28s %-12s %-9s %s\n", "ID", "NAME", "CATEGORY", "SOURCE", "FILE")
	for _, r := range loaded.Rules {
		fmt.Fprintf(&b, "%-20s %-28s %-12s %-9s %s\n", r.ID, r.Name, r.Category, r.Source, filepath.Base(r.File))
	}
	fmt.Fprintf(&b, "\nloaded=%d builtin=%d external=%d\n", len(loaded.Rules), loaded.Builtin, loaded.External)
	return b.String()
}

func writeTextOutput(opts Options, path, text string) int {
	err := writeExclusive(opts, path, func(w io.Writer) error {
		_, err := io.WriteString(w, text)
		return err
	})
	if err != nil {
		fmt.Fprintf(opts.Stderr, "hostrecon: output failed: %v\n", err)
		if errors.Is(err, os.ErrExist) {
			return model.ExitInvalid
		}
		return model.ExitFatal
	}
	return model.ExitOK
}

func writeExclusive(opts Options, path string, write func(io.Writer) error) error {
	if path == "" {
		return write(opts.Stdout)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	writeErr := write(f)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		// This file was created exclusively by HostRecon; remove a partial
		// report rather than leave malformed output behind.
		_ = os.Remove(path)
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	}
	return nil
}

func filterTargets(r model.Report, targets []string) model.Report {
	wanted := map[string]bool{}
	for _, t := range targets {
		wanted[t] = true
	}
	out := r
	out.Software = make([]model.SoftwareInstance, 0, len(r.Software))
	allowedPaths := map[string]bool{}
	for _, sw := range r.Software {
		if wanted[sw.RuleID] {
			out.Software = append(out.Software, sw)
			for _, cfg := range sw.ConfigFiles {
				allowedPaths[cfg.Path] = true
			}
		}
	}
	// Unassociated and excluded paths are scan-scope facts, not software
	// instances; keep them while filtering the software list.
	for _, cfg := range r.Unassociated {
		allowedPaths[cfg.Path] = true
	}
	filteredFindings := make([]model.SensitiveFinding, 0, len(r.SensitiveFindings))
	for _, f := range r.SensitiveFindings {
		if allowedPaths[f.Path] {
			filteredFindings = append(filteredFindings, f)
		}
	}
	out.SensitiveFindings = filteredFindings
	out.SensitiveScan.Findings = len(filteredFindings)
	return out
}

func joinWarnings(in []string) string {
	if len(in) == 0 {
		return ""
	}
	if len(in) > 3 {
		in = in[:3]
	}
	return strings.Join(in, "; ")
}

func unique(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(in))
	prev := ""
	for i, v := range in {
		if i == 0 || v != prev {
			out = append(out, v)
		}
		prev = v
	}
	return out
}

func uniqueEmpty(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return unique(in)
}

func writeUsage(w io.Writer) {
	fmt.Fprint(w, `HostRecon - offline, read-only Linux host asset and configuration discovery

Usage:
  hostrecon [options]

Options:
  --mode quick|standard|deep   Scan mode (default quick)
  --config-only                Show software/config fields only
  --target ID[,ID...]          Filter by rule ID
  --scan-dir DIR               Explicit application directory (repeatable; standard/deep)
  --depth N                    Directory depth limit (default 4)
  --timeout DURATION           Total timeout (default: quick 5s, standard 30s, deep 120s)
  --max-files N                Visited-entry budget (default: standard 20000, deep 100000)
  --workers N                  Concurrent workers 1-64 (default 4)
  --format table|json          Output format (default table)
  --color auto|always|never    ANSI color for table output (default auto)
  -o, --output FILE            Exclusive output file, mode 0600
  --rules DIR                  External YAML rule directory
  --allow-rule-override        Explicitly allow external rule ID replacement
  --list-rules                 List loaded rules and exit
  --validate-rules             Validate rules and exit without scanning
  --no-hostname                Do not collect or output hostname
  --collect-env                Collect environment variables (default; secret values masked)
  --no-env                     Disable default environment variable collection
  --reveal-env                 Emit sensitive environment values in clear text
  --hidden                     Include hidden dotfile configs in --scan-dir walks (default)
  --no-hidden                  Disable default hidden-file discovery
  --allow-sensitive            Extract secret-like values from discovered config files
  --version                    Show version
  -h, --help                   Show this help

Safety:
  Local, offline, read-only by default. Environment variables and hidden config
  candidates are collected by default; --no-env / --no-hidden disable them.
  Config content and credential values require explicit --allow-sensitive.
  Scanning is limited to known config paths and explicitly authorized --scan-dir
  roots.
`)
}
