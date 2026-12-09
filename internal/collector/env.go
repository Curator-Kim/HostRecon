package collector

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"hostrecon/internal/fsutil"
	"hostrecon/internal/secret"
)

// EnvOptions scopes environment collection.
type EnvOptions struct {
	Root         string
	Runner       Runner
	Enabled      bool
	Reveal       bool
	CollectProcs bool
	MaxProcesses int
	MaxValueLen  int
	MaxVariables int
	Match        func(name string) bool
}

// CollectEnvironment reads the HostRecon process environment and, optionally,
// /proc/<pid>/environ for rule-matched processes. Values are redacted by name
// unless opts.Reveal is true. It never reads command lines.
func CollectEnvironment(ctx context.Context, opts EnvOptions) EnvEvidence {
	ev := EnvEvidence{Variables: []EnvVariable{}, Warnings: []string{}}
	if !opts.Enabled {
		return ev
	}
	if opts.Root == "" {
		opts.Root = string(filepath.Separator)
	}
	if opts.MaxProcesses <= 0 {
		opts.MaxProcesses = 4096
	}
	if opts.MaxValueLen <= 0 {
		opts.MaxValueLen = secret.DefaultMaxValueBytes
	}
	if opts.MaxVariables <= 0 {
		opts.MaxVariables = 4096
	}
	ev.Available = true
	seen := map[string]bool{}
	add := func(name, value, source string) {
		if len(ev.Variables) >= opts.MaxVariables {
			if !containsWarning(ev.Warnings, "environment: variable limit reached") {
				ev.Warnings = append(ev.Warnings, "environment: variable limit reached")
			}
			return
		}
		name = strings.TrimSpace(name)
		if name == "" || strings.ContainsRune(name, 0) || fsutil.HasControl(name) || len(name) > 256 {
			return
		}
		key := source + "\x00" + name
		if seen[key] {
			return
		}
		seen[key] = true
		sensitive := secret.SensitiveEnvName(name)
		if fsutil.HasControl(value) {
			value = strings.Map(func(r rune) rune {
				if r < 0x20 || r == 0x7f {
					return '?'
				}
				return r
			}, value)
		}
		val, truncated, _ := secret.EnvValue(value, sensitive, opts.Reveal, opts.MaxValueLen)
		ev.Variables = append(ev.Variables, EnvVariable{
			Name: name, Value: val, Source: source, Sensitive: sensitive, Truncated: truncated,
		})
	}

	for _, kv := range os.Environ() {
		name, value, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		add(name, value, "self")
	}

	if opts.CollectProcs && runtime.GOOS == "linux" {
		procDir := filepath.Join(opts.Root, "proc")
		entries, err := os.ReadDir(procDir)
		if err != nil {
			ev.Warnings = append(ev.Warnings, "environment: process environ unavailable")
		} else {
			count := 0
			for _, entry := range entries {
				if err := ctx.Err(); err != nil {
					ev.Warnings = append(ev.Warnings, "environment: canceled while reading process environ")
					break
				}
				if !entry.IsDir() {
					continue
				}
				if _, err := strconv.Atoi(entry.Name()); err != nil {
					continue
				}
				count++
				if count > opts.MaxProcesses {
					ev.Warnings = append(ev.Warnings, "environment: process limit reached")
					break
				}
				pidDir := filepath.Join(procDir, entry.Name())
				name := readSmallText(filepath.Join(pidDir, "comm"), 256)
				if name == "" {
					continue
				}
				if opts.Match != nil && !opts.Match(name) {
					continue
				}
				data, err := os.ReadFile(filepath.Join(pidDir, "environ"))
				if err != nil {
					continue
				}
				source := "pid:" + entry.Name() + ":" + name
				for _, kv := range strings.Split(string(data), "\x00") {
					n, v, ok := strings.Cut(kv, "=")
					if !ok {
						continue
					}
					add(n, v, source)
				}
			}
		}
	}

	sort.Slice(ev.Variables, func(i, j int) bool {
		if ev.Variables[i].Source != ev.Variables[j].Source {
			return ev.Variables[i].Source < ev.Variables[j].Source
		}
		return ev.Variables[i].Name < ev.Variables[j].Name
	})
	return ev
}

func containsWarning(in []string, want string) bool {
	for _, v := range in {
		if v == want {
			return true
		}
	}
	return false
}
