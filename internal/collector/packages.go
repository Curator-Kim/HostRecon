package collector

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// PackagesOptions scopes installed-package metadata collection.
type PackagesOptions struct {
	Root                 string
	Runner               Runner
	Match                func(string) bool
	AllowCommandFallback bool
	MaxConffilePackages  int
}

// CollectPackages parses dpkg status directly and falls back to fixed-argument
// rpm queries. It stores package identity and conffile paths only.
func CollectPackages(ctx context.Context, opts PackagesOptions) PackageEvidence {
	ev := PackageEvidence{Packages: []Package{}, Warnings: []string{}}
	if opts.Root == "" {
		opts.Root = string(filepath.Separator)
	}
	if opts.Runner == nil {
		opts.Runner = ExecRunner{}
	}
	if opts.MaxConffilePackages <= 0 {
		opts.MaxConffilePackages = 200
	}
	statusPath := filepath.Join(opts.Root, "var", "lib", "dpkg", "status")
	if info, err := os.Stat(statusPath); err == nil && info.Mode().IsRegular() {
		pkgs, warnings, err := parseDPKGStatus(ctx, statusPath, opts.Match)
		if err != nil {
			ev.Warnings = append(ev.Warnings, "packages: dpkg metadata unreadable")
		} else {
			ev.Packages = pkgs
			ev.Warnings = append(ev.Warnings, warnings...)
			ev.Manager = "dpkg"
			ev.Available = true
			return ev
		}
	}
	if !opts.AllowCommandFallback {
		ev.Warnings = append(ev.Warnings, "packages: no supported package database")
		return ev
	}
	if err := ctx.Err(); err != nil {
		ev.Warnings = append(ev.Warnings, "packages: canceled")
		return ev
	}
	out, err := opts.Runner.Run(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n")
	if err != nil {
		ev.Warnings = append(ev.Warnings, "packages: rpm metadata unavailable")
		return ev
	}
	ev.Manager = "rpm"
	ev.Available = true
	byName := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		name, version, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok || name == "" {
			continue
		}
		byName[name] = version
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	queried := 0
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			ev.Warnings = append(ev.Warnings, "packages: canceled during rpm conffile query")
			break
		}
		pkg := Package{Name: name, Version: byName[name], Source: "rpm"}
		if opts.Match == nil || opts.Match(name) {
			if queried < opts.MaxConffilePackages && safeRPMName(name) {
				queried++
				if confOut, qerr := opts.Runner.Run(ctx, "rpm", "-qc", name); qerr == nil {
					pkg.Conffiles = parseLinePaths(confOut)
				}
			}
		}
		ev.Packages = append(ev.Packages, pkg)
	}
	if queried >= opts.MaxConffilePackages {
		ev.Warnings = append(ev.Warnings, fmt.Sprintf("packages: rpm conffile query limit reached (%d)", opts.MaxConffilePackages))
	}
	return ev
}

func parseDPKGStatus(ctx context.Context, path string, match func(string) bool) ([]Package, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 128<<20))
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	var out []Package
	var warnings []string
	fields := map[string][]string{}
	current := ""
	flush := func() {
		if len(fields) == 0 {
			return
		}
		name := firstField(fields, "Package")
		version := firstField(fields, "Version")
		status := firstField(fields, "Status")
		installed := strings.HasSuffix(status, " installed") && !strings.Contains(status, "not-installed")
		if name != "" && installed && (match == nil || match(name)) {
			conffiles := []string{}
			if vals, ok := fields["Conffiles"]; ok {
				for _, v := range vals {
					v = strings.TrimSpace(v)
					if v == "" {
						continue
					}
					p := strings.Fields(v)[0]
					if strings.HasPrefix(p, "/") {
						conffiles = append(conffiles, p)
					}
				}
			}
			sort.Strings(conffiles)
			out = append(out, Package{Name: name, Version: version, Source: "dpkg", Conffiles: dedupeStrings(conffiles)})
		}
		fields = map[string][]string{}
		current = ""
	}
	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return out, warnings, err
		}
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if current != "" {
				fields[current] = append(fields[current], strings.TrimSpace(line))
			}
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		current = key
		if val != "" {
			fields[key] = append(fields[key], strings.TrimSpace(val))
		}
	}
	if err := sc.Err(); err != nil {
		return out, warnings, err
	}
	flush()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, warnings, nil
}

func firstField(fields map[string][]string, key string) string {
	if vals := fields[key]; len(vals) > 0 {
		return strings.TrimSpace(vals[0])
	}
	return ""
}

func parseLinePaths(data []byte) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, line := range strings.Split(string(data), "\n") {
		p := strings.TrimSpace(line)
		if strings.HasPrefix(p, "/") && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func safeRPMName(name string) bool {
	if name == "" || strings.HasPrefix(name, "-") {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && !strings.ContainsRune("._+:-@", r) {
			return false
		}
	}
	return true
}
