// Package discovery associates rules, package/service metadata, and bounded
// filesystem candidates into explainable software/config instances.
package discovery

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"hostrecon/internal/collector"
	"hostrecon/internal/fsutil"
	"hostrecon/internal/model"
	"hostrecon/internal/rules"
	"hostrecon/internal/secret"
)

const (
	defaultPatternMatches = 256
	maxPatternExpansions  = 4096
)

// Input is metadata-only evidence from collectors.
type Input struct {
	Services    collector.ServiceEvidence
	Packages    collector.PackageEvidence
	Environment []collector.EnvVariable
}

// Result is the discovery engine output.
type Result struct {
	Software     []model.SoftwareInstance
	Unassociated []model.ConfigFile
	Environment  []model.EnvVariable
	Excluded     []model.ExcludedPath
	Sensitive    []model.SensitiveFinding
	SensitiveRun model.SensitiveScan
	Warnings     []string
	Limits       []string
	Stats        Stats
}

// Stats records bounded work performed, not a coverage claim.
type Stats struct {
	PathsChecked      int
	ScannedEntries    int
	PatternExpansions int
}

// Engine is a rule-backed discovery engine bound to one scope.
type Engine struct {
	Rules           []rules.Rule
	Resolver        *fsutil.Resolver
	Scope           model.Scope
	Budget          *model.Budget
	AllowSensitive  bool
	SensitiveLimits secret.Options
}

type pathCandidate struct {
	path     string
	evidence []model.Evidence
}

type ruleCandidate struct {
	ruleID string
	pathCandidate
}

// Discover runs bounded candidate collection and metadata validation.
func (e *Engine) Discover(ctx context.Context, input Input) Result {
	var res Result
	if e.Resolver == nil {
		res.Warnings = []string{"discovery: missing resolver"}
		return res
	}
	if e.Budget == nil {
		e.Budget = &model.Budget{Max: e.Scope.MaxFiles}
	}
	baseRoots := baseConfigRoots()
	exactRoots := append([]string{}, baseRoots...)
	if runtime.GOOS != "windows" {
		exactRoots = append(exactRoots, "/usr/local", "/opt")
	}
	exactRoots = append(exactRoots, e.Scope.ScanDirs...)
	patternRoots := append([]string{}, baseRoots...)
	patternRoots = append(patternRoots, e.Scope.ScanDirs...)
	pkgRoots := append([]string{}, baseRoots...)
	pkgRoots = append(pkgRoots, e.Scope.ScanDirs...)
	exactRoots = dedupeClean(exactRoots)
	patternRoots = dedupeClean(patternRoots)
	pkgRoots = dedupeClean(pkgRoots)
	allRoots := dedupeClean(append(append([]string{}, exactRoots...), patternRoots...))

	activeRules := make([]rules.Rule, 0, len(e.Rules))
	for _, r := range e.Rules {
		if r.SupportsOS(runtime.GOOS) {
			activeRules = append(activeRules, r)
		}
	}

	ruleCands := map[string]*ruleCandidate{}
	addCandidate := func(ruleID, display string, ev model.Evidence) {
		clean, err := fsutil.Normalize(display)
		if err != nil {
			return
		}
		key := ruleID + "\x00" + clean
		if c, ok := ruleCands[key]; ok {
			c.evidence = appendEvidence(c.evidence, ev)
			return
		}
		ruleCands[key] = &ruleCandidate{ruleID: ruleID, pathCandidate: pathCandidate{path: clean, evidence: []model.Evidence{ev}}}
	}

	patternExpansions := 0
	patternLimitHit := false
	patternsDisabled := false
	for _, rule := range activeRules {
		if err := ctx.Err(); err != nil {
			res.Warnings = append(res.Warnings, "discovery: canceled during rule candidate collection")
			break
		}
		for _, display := range rule.DefaultConfigs {
			clean, err := fsutil.Normalize(display)
			if err != nil || !fsutil.WithinAny(clean, exactRoots) {
				continue
			}
			addCandidate(rule.ID, clean, model.Evidence{Type: model.EvidenceDefaultRule, RuleID: rule.ID, Source: rule.Name})
		}
		if patternsDisabled {
			continue
		}
		for _, pattern := range rule.ConfigPatterns {
			if err := ctx.Err(); err != nil {
				break
			}
			if !patternAllowed(pattern, patternRoots) {
				continue
			}
			exp := fsutil.ExpandGlob(ctx, e.Resolver, pattern, defaultPatternMatches, e.Budget)
			res.Warnings = append(res.Warnings, exp.Warnings...)
			if exp.LimitHit {
				res.Limits = append(res.Limits, "config_pattern_limit_reached")
			}
			for _, display := range exp.Paths {
				clean, err := fsutil.Normalize(display)
				if err != nil || !fsutil.WithinAny(clean, patternRoots) {
					continue
				}
				patternExpansions++
				if patternExpansions > maxPatternExpansions {
					patternLimitHit = true
					patternsDisabled = true
					break
				}
				addCandidate(rule.ID, clean, model.Evidence{Type: model.EvidenceConfigPattern, RuleID: rule.ID, Source: pattern})
			}
			if patternsDisabled {
				break
			}
		}
	}
	res.Stats.PatternExpansions = patternExpansions
	if patternLimitHit {
		res.Limits = append(res.Limits, "config_pattern_expansion_limit")
	}

	// Package conffiles only contribute for packages matched by a rule.
	packageCandidates := 0
packageLoop:
	for _, rule := range activeRules {
		for _, pkg := range input.Packages.Packages {
			if !rule.MatchesPackage(pkg.Name) {
				continue
			}
			for _, display := range pkg.Conffiles {
				clean, err := fsutil.Normalize(display)
				if err != nil || !fsutil.WithinAny(clean, pkgRoots) {
					continue
				}
				if fsutil.IsSensitivePath(clean) {
					continue
				}
				if packageCandidates >= 10000 {
					res.Limits = append(res.Limits, "package_conffile_limit")
					break packageLoop
				}
				packageCandidates++
				addCandidate(rule.ID, clean, model.Evidence{Type: model.EvidencePackageConffile, RuleID: rule.ID, Source: pkg.Name})
			}
		}
	}

	// Scan only explicitly authorized roots, once, with a shared budget.
	// Unassociated files are finalized directly from walk metadata so large
	// scans do not require a second path map or a stat per file.
	scanSeen := map[string]bool{}
	existsTrue := true
	if e.Scope.ScanEnabled && len(e.Scope.ScanDirs) > 0 {
		for _, dir := range e.Scope.ScanDirs {
			if err := ctx.Err(); err != nil {
				res.Warnings = append(res.Warnings, "discovery: canceled during directory scan")
				break
			}
			if fsutil.TopLevelForbidden(dir) {
				res.Warnings = append(res.Warnings, fmt.Sprintf("discovery: rejected scan directory %s", dir))
				continue
			}
			dir := dir
			scanEvidence := []model.Evidence{{Type: model.EvidenceDirectoryScan, Source: dir}}
			walk := fsutil.Walk(ctx, fsutil.WalkOptions{
				Resolver:      e.Resolver,
				Root:          dir,
				Depth:         e.Scope.Depth,
				Budget:        e.Budget,
				IncludeHidden: e.Scope.HiddenFiles,
				Include: func(name string) bool {
					return fsutil.ConfigNameMatcherForScan(name, e.Scope.HiddenFiles)
				},
				OnExcluded: func(path, reason string) {
					if reason != "hidden_file" && reason != "hidden_directory" && reason != "sensitive_file" && reason != "excluded_directory" {
						return
					}
					clean, err := fsutil.Normalize(path)
					if err != nil {
						return
					}
					if reason == "sensitive_file" && !e.Scope.HiddenFiles && fsutil.IsHiddenName(filepath.Base(clean)) {
						reason = "hidden_file"
					}
					res.Excluded = append(res.Excluded, model.ExcludedPath{Path: clean, Reason: reason})
				},
				OnFile: func(file fsutil.WalkedFile) {
					clean, err := fsutil.Normalize(file.Display)
					if err != nil || scanSeen[clean] {
						return
					}
					scanSeen[clean] = true
					matched := false
					for _, rule := range activeRules {
						if !rule.MatchesFilename(file.Name) {
							continue
						}
						matched = true
						addCandidate(rule.ID, clean, model.Evidence{Type: model.EvidenceDirectoryScan, RuleID: rule.ID, Source: dir})
					}
					if matched {
						return
					}
					res.Unassociated = append(res.Unassociated, model.ConfigFile{
						Path:           clean,
						NormalizedPath: clean,
						Exists:         &existsTrue,
						Readable:       file.Readable,
						Permissions:    file.Permissions,
						CheckStatus:    fsutil.CheckOK,
						Status:         model.StatusCandidate,
						Confidence:     40,
						Evidence:       scanEvidence,
					})
				},
			})
			res.Stats.ScannedEntries += walk.Visited
			res.Warnings = append(res.Warnings, walk.Warnings...)
			if walk.LimitHit {
				res.Limits = append(res.Limits, "filesystem_entry_budget_exhausted")
			}
		}
	}

	paths := map[string]bool{}
	for _, c := range ruleCands {
		paths[c.path] = true
	}
	checks := e.checkPaths(ctx, paths, allRoots)
	res.Stats.PathsChecked = len(checks)

	selfEnv, procEnv := splitEnvironment(input.Environment)
	res.Environment = selfEnv

	// Build one instance per rule. Different rules remain distinct.
	for _, rule := range activeRules {
		inst, ok := e.buildInstance(rule, input, ruleCands, checks, &res, procEnv)
		if ok {
			res.Software = append(res.Software, inst)
		}
	}
	sort.Slice(res.Software, func(i, j int) bool { return res.Software[i].InstanceID < res.Software[j].InstanceID })

	sort.Slice(res.Unassociated, func(i, j int) bool { return res.Unassociated[i].Path < res.Unassociated[j].Path })
	sort.Slice(res.Excluded, func(i, j int) bool {
		if res.Excluded[i].Path != res.Excluded[j].Path {
			return res.Excluded[i].Path < res.Excluded[j].Path
		}
		return res.Excluded[i].Reason < res.Excluded[j].Reason
	})
	res.Excluded = dedupeExcluded(res.Excluded)
	if len(res.Excluded) > 2000 {
		res.Excluded = res.Excluded[:2000]
		res.Limits = append(res.Limits, "excluded_path_limit")
	}

	// Preserve shared paths while making cross-instance ambiguity visible.
	pathRules := map[string]map[string]bool{}
	for _, sw := range res.Software {
		for _, cfg := range sw.ConfigFiles {
			if pathRules[cfg.Path] == nil {
				pathRules[cfg.Path] = map[string]bool{}
			}
			pathRules[cfg.Path][sw.RuleID] = true
		}
	}
	for p, ids := range pathRules {
		if len(ids) < 2 {
			continue
		}
		names := make([]string, 0, len(ids))
		for id := range ids {
			names = append(names, id)
		}
		sort.Strings(names)
		res.Warnings = append(res.Warnings, fmt.Sprintf("discovery: path %s is associated with multiple software instances: %s", p, strings.Join(names, ",")))
	}

	sort.Strings(res.Warnings)
	res.Warnings = dedupeStrings(res.Warnings)
	sort.Strings(res.Limits)
	res.Limits = dedupeStrings(res.Limits)
	if res.Software == nil {
		res.Software = []model.SoftwareInstance{}
	}
	if res.Environment == nil {
		res.Environment = []model.EnvVariable{}
	}
	if res.Excluded == nil {
		res.Excluded = []model.ExcludedPath{}
	}
	if res.Unassociated == nil {
		res.Unassociated = []model.ConfigFile{}
	}
	if res.Warnings == nil {
		res.Warnings = []string{}
	}
	if res.Limits == nil {
		res.Limits = []string{}
	}
	if e.AllowSensitive || e.Scope.AllowSensitive {
		res.Sensitive, res.SensitiveRun = e.extractSensitive(ctx, res.Software, res.Unassociated)
		if res.SensitiveRun.Truncated {
			res.Limits = append(res.Limits, "sensitive_value_truncated")
		}
		if res.SensitiveRun.LimitReached {
			res.Limits = append(res.Limits, "sensitive_finding_limit")
		}
		sort.Strings(res.Limits)
		res.Limits = dedupeStrings(res.Limits)
	}
	if res.Sensitive == nil {
		res.Sensitive = []model.SensitiveFinding{}
	}
	return res
}

func (e *Engine) extractSensitive(ctx context.Context, software []model.SoftwareInstance, unassociated []model.ConfigFile) ([]model.SensitiveFinding, model.SensitiveScan) {
	opts := e.SensitiveLimits
	if opts.MaxFileBytes <= 0 {
		opts = secret.DefaultOptions()
	}
	seen := map[string]bool{}
	var paths []string
	for _, sw := range software {
		for _, cfg := range sw.ConfigFiles {
			if cfg.CheckStatus != fsutil.CheckOK || cfg.Readable == nil || !*cfg.Readable {
				continue
			}
			if !sensitiveReadableCandidate(cfg) {
				continue
			}
			if seen[cfg.Path] {
				continue
			}
			seen[cfg.Path] = true
			paths = append(paths, cfg.Path)
		}
	}
	for _, cfg := range unassociated {
		if cfg.CheckStatus != fsutil.CheckOK || cfg.Readable == nil || !*cfg.Readable {
			continue
		}
		if seen[cfg.Path] {
			continue
		}
		seen[cfg.Path] = true
		paths = append(paths, cfg.Path)
	}
	sort.Strings(paths)
	out := model.SensitiveScan{Enabled: true}
	var findings []model.SensitiveFinding
	for _, display := range paths {
		if err := ctx.Err(); err != nil {
			break
		}
		if opts.MaxFiles > 0 && out.FilesScanned >= opts.MaxFiles {
			out.LimitReached = true
			break
		}
		out.FilesScanned++
		realPath, err := e.Resolver.Real(display)
		if err != nil {
			continue
		}
		got, err := secret.ExtractFile(realPath, opts)
		if err != nil {
			continue
		}
		out.FilesRead++
		for _, f := range got {
			if opts.MaxFindings > 0 && len(findings) >= opts.MaxFindings {
				out.LimitReached = true
				break
			}
			f.Path = display
			findings = append(findings, model.SensitiveFinding{
				Path: f.Path, Line: f.Line, Kind: f.Kind, Key: f.Key, Value: f.Value, Truncated: f.Truncated,
			})
			if f.Truncated {
				out.Truncated = true
			}
		}
		if out.LimitReached {
			break
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Key < b.Key
	})
	out.Findings = len(findings)
	if findings == nil {
		findings = []model.SensitiveFinding{}
	}
	return findings, out
}

func (e *Engine) buildInstance(rule rules.Rule, input Input, cands map[string]*ruleCandidate, checks map[string]fsutil.CheckResult, res *Result, procEnv []model.EnvVariable) (model.SoftwareInstance, bool) {
	var runningUnits []string
	for _, unit := range input.Services.RunningUnits {
		if rule.MatchesService(unit) {
			runningUnits = append(runningUnits, unit)
		}
	}
	sort.Strings(runningUnits)
	runningUnits = dedupeStrings(runningUnits)
	var procs []collector.Process
	for _, proc := range input.Services.Processes {
		if rule.MatchesProcess(proc.Name, proc.Executable) {
			procs = append(procs, proc)
		}
	}
	sort.Slice(procs, func(i, j int) bool {
		if procs[i].Executable == procs[j].Executable {
			return procs[i].Name < procs[j].Name
		}
		return procs[i].Executable < procs[j].Executable
	})
	var pkgs []collector.Package
	for _, pkg := range input.Packages.Packages {
		if rule.MatchesPackage(pkg.Name) {
			pkgs = append(pkgs, pkg)
		}
	}
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Name < pkgs[j].Name })
	running := len(runningUnits) > 0 || len(procs) > 0
	runtimeStatus := model.RuntimeUnknown
	switch {
	case running:
		runtimeStatus = model.RuntimeRunning
	case len(pkgs) > 0:
		runtimeStatus = model.RuntimeInstalled
	}

	var instanceEnv []model.EnvVariable
	for _, env := range procEnv {
		if rule.MatchesProcess(envProcessName(env.Source), "") {
			instanceEnv = append(instanceEnv, env)
		}
	}
	cfgByPath := map[string]model.ConfigFile{}
	for key, cand := range cands {
		if cand.ruleID != rule.ID {
			continue
		}
		_ = key
		chk, ok := checks[cand.path]
		if !ok || !configVisible(chk) {
			continue
		}
		cfg := configFromCheck(chk, cand.evidence)
		if cfg.CheckStatus == fsutil.CheckOK {
			cfg.Status, cfg.Confidence = evaluateStatus(running, cfg.Evidence)
		} else {
			res.Warnings = append(res.Warnings, fmt.Sprintf("discovery: %s for %s", cfg.CheckStatus, cfg.Path))
			cfg.Status = model.StatusUnknown
			cfg.Confidence = 20
		}
		if prev, exists := cfgByPath[cfg.Path]; exists {
			prev.Evidence = mergeEvidence(prev.Evidence, cfg.Evidence)
			if cfg.Confidence > prev.Confidence {
				prev.Status = cfg.Status
				prev.Confidence = cfg.Confidence
			}
			cfgByPath[cfg.Path] = prev
		} else {
			cfgByPath[cfg.Path] = cfg
		}
	}
	if len(cfgByPath) == 0 && !running && len(pkgs) == 0 && len(instanceEnv) == 0 {
		return model.SoftwareInstance{}, false
	}
	configs := make([]model.ConfigFile, 0, len(cfgByPath))
	for _, cfg := range cfgByPath {
		sort.Slice(cfg.Evidence, func(i, j int) bool { return evidenceKey(cfg.Evidence[i]) < evidenceKey(cfg.Evidence[j]) })
		configs = append(configs, cfg)
	}
	sort.Slice(configs, func(i, j int) bool { return configs[i].Path < configs[j].Path })
	serviceNames := make([]string, 0, len(runningUnits))
	serviceNames = append(serviceNames, runningUnits...)
	packageNames := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		packageNames = append(packageNames, p.Name)
	}
	var version *string
	if len(pkgs) > 0 && pkgs[0].Version != "" {
		v := pkgs[0].Version
		version = &v
	}
	var executable *string
	if len(procs) > 0 && procs[0].Executable != "" {
		ex := procs[0].Executable
		executable = &ex
	}
	inst := model.SoftwareInstance{
		InstanceID:    rule.ID + ":default",
		RuleID:        rule.ID,
		Name:          rule.Name,
		Category:      rule.Category,
		Version:       version,
		RuntimeStatus: runtimeStatus,
		Executable:    executable,
		ServiceNames:  serviceNames,
		PackageNames:  packageNames,
		ConfigFiles:   configs,
		Environment:   dedupeEnv(instanceEnv),
	}
	if inst.ServiceNames == nil {
		inst.ServiceNames = []string{}
	}
	if inst.PackageNames == nil {
		inst.PackageNames = []string{}
	}
	if inst.ConfigFiles == nil {
		inst.ConfigFiles = []model.ConfigFile{}
	}
	return inst, true
}

func evaluateStatus(running bool, ev []model.Evidence) (string, int) {
	known := false
	installed := false
	scan := false
	best := 0
	for _, e := range ev {
		switch e.Type {
		case model.EvidenceDefaultRule, model.EvidenceConfigPattern:
			known = true
			if 65 > best {
				best = 65
			}
		case model.EvidencePackageConffile:
			known = true
			installed = true
			if 75 > best {
				best = 75
			}
		case model.EvidenceDirectoryScan:
			scan = true
			if 40 > best {
				best = 40
			}
		}
	}
	if running && known {
		if best < 95 {
			best = 95
		}
		return model.StatusActive, best
	}
	if installed {
		return model.StatusInstalled, best
	}
	if known {
		return model.StatusCandidate, best
	}
	if scan {
		return model.StatusCandidate, best
	}
	return model.StatusUnknown, best
}

func configVisible(chk fsutil.CheckResult) bool {
	switch chk.State {
	case fsutil.CheckOK, fsutil.CheckPermission, fsutil.CheckWrongType, fsutil.CheckSymlink:
		return true
	default:
		return false
	}
}

func configFromCheck(chk fsutil.CheckResult, ev []model.Evidence) model.ConfigFile {
	return model.ConfigFile{
		Path:           chk.Display,
		NormalizedPath: chk.Normalized,
		Exists:         chk.Exists,
		Readable:       chk.Readable,
		Permissions:    chk.Permissions,
		CheckStatus:    chk.State,
		Status:         model.StatusUnknown,
		Confidence:     0,
		Evidence:       appendEvidence(nil, ev...),
	}
}

func (e *Engine) checkPaths(ctx context.Context, paths map[string]bool, allowedRoots []string) map[string]fsutil.CheckResult {
	out := make(map[string]fsutil.CheckResult, len(paths))
	if len(paths) == 0 {
		return out
	}
	list := make([]string, 0, len(paths))
	for p := range paths {
		list = append(list, p)
	}
	sort.Strings(list)
	workers := e.Scope.Workers
	if workers <= 0 {
		workers = 4
	}
	if workers > len(list) {
		workers = len(list)
	}
	type job struct{ path string }
	jobs := make(chan job)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				if ctx.Err() != nil {
					return
				}
				chk := e.Resolver.CheckRegular(job.path, allowedRoots)
				mu.Lock()
				out[job.path] = chk
				mu.Unlock()
			}
		}()
	}
sendLoop:
	for _, p := range list {
		select {
		case jobs <- job{path: p}:
		case <-ctx.Done():
			break sendLoop
		}
	}
	close(jobs)
	wg.Wait()
	return out
}

func appendEvidence(dst []model.Evidence, evs ...model.Evidence) []model.Evidence {
	for _, ev := range evs {
		dup := false
		for _, existing := range dst {
			if existing == ev {
				dup = true
				break
			}
		}
		if !dup {
			dst = append(dst, ev)
		}
	}
	sort.Slice(dst, func(i, j int) bool { return evidenceKey(dst[i]) < evidenceKey(dst[j]) })
	return dst
}

func mergeEvidence(a, b []model.Evidence) []model.Evidence { return appendEvidence(a, b...) }

func evidenceKey(e model.Evidence) string {
	return e.Type + "\x00" + e.RuleID + "\x00" + e.Source + "\x00" + e.Note
}

func dedupeStrings(in []string) []string {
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

func dedupeClean(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, p := range in {
		clean, err := fsutil.Normalize(p)
		if err != nil || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	sort.Strings(out)
	return out
}

func sensitiveReadableCandidate(cfg model.ConfigFile) bool {
	if fsutil.IsConfigCandidate(filepath.Base(cfg.Path)) {
		return true
	}
	for _, ev := range cfg.Evidence {
		switch ev.Type {
		case model.EvidenceDefaultRule, model.EvidenceConfigPattern, model.EvidenceDirectoryScan:
			return true
		}
	}
	return false
}

func dedupeExcluded(in []model.ExcludedPath) []model.ExcludedPath {
	if len(in) == 0 {
		return []model.ExcludedPath{}
	}
	out := make([]model.ExcludedPath, 0, len(in))
	var prev model.ExcludedPath
	for i, v := range in {
		if i > 0 && v == prev {
			continue
		}
		prev = v
		out = append(out, v)
	}
	return out
}

func splitEnvironment(in []collector.EnvVariable) ([]model.EnvVariable, []model.EnvVariable) {
	self := []model.EnvVariable{}
	proc := []model.EnvVariable{}
	for _, v := range in {
		mv := model.EnvVariable{Name: v.Name, Value: v.Value, Source: v.Source, Sensitive: v.Sensitive, Truncated: v.Truncated}
		if v.Source == "self" {
			self = append(self, mv)
		} else {
			proc = append(proc, mv)
		}
	}
	sort.Slice(self, func(i, j int) bool { return self[i].Name < self[j].Name })
	return self, proc
}

func envProcessName(source string) string {
	parts := strings.Split(source, ":")
	if len(parts) < 3 || parts[0] != "pid" {
		return ""
	}
	return strings.Join(parts[2:], ":")
}

func dedupeEnv(in []model.EnvVariable) []model.EnvVariable {
	seen := map[string]bool{}
	out := make([]model.EnvVariable, 0, len(in))
	for _, v := range in {
		key := v.Source + "\x00" + v.Name
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func baseConfigRoots() []string {
	if runtime.GOOS == "windows" {
		var roots []string
		for _, env := range []string{"ProgramData", "ProgramFiles", "ProgramFiles(x86)"} {
			if v := os.Getenv(env); v != "" {
				roots = append(roots, v)
			}
		}
		if len(roots) == 0 {
			roots = []string{`C:\ProgramData`, `C:\Program Files`}
		}
		return roots
	}
	return []string{"/etc", "/usr/local/etc"}
}

func patternAllowed(pattern string, roots []string) bool {
	prefix := pattern
	if idx := strings.IndexByte(prefix, '*'); idx >= 0 {
		prefix = prefix[:idx]
	}
	if prefix == "" {
		return false
	}
	prefix = filepath.Clean(prefix)
	return fsutil.WithinAny(prefix, roots)
}

// MatchesBasename is exposed for tests and future unassociated heuristics.
func MatchesBasename(pattern, name string) bool {
	ok, _ := path.Match(strings.ToLower(pattern), strings.ToLower(name))
	return ok
}
