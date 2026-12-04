package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ServicesOptions scopes local service/process metadata collection.
type ServicesOptions struct {
	Root         string
	Runner       Runner
	Systemctl    bool
	MaxProcesses int
}

// CollectServices reads systemd running-unit names when enabled and /proc
// process identity. It never reads /proc/<pid>/cmdline or environ.
func CollectServices(ctx context.Context, opts ServicesOptions) ServiceEvidence {
	ev := ServiceEvidence{RunningUnits: []string{}, Processes: []Process{}, Warnings: []string{}}
	if opts.Root == "" {
		opts.Root = string(filepath.Separator)
	}
	if opts.MaxProcesses <= 0 {
		opts.MaxProcesses = 4096
	}
	if opts.Runner == nil {
		opts.Runner = ExecRunner{}
	}
	if opts.Systemctl {
		out, err := opts.Runner.Run(ctx, "systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager", "--plain")
		if err != nil {
			ev.Warnings = append(ev.Warnings, "services: systemd metadata unavailable")
		} else {
			ev.SystemdAvailable = true
			seen := map[string]bool{}
			for _, line := range strings.Split(string(out), "\n") {
				fields := strings.Fields(line)
				if len(fields) == 0 {
					continue
				}
				name := fields[0]
				if !strings.HasSuffix(name, ".service") || seen[name] {
					continue
				}
				seen[name] = true
				ev.RunningUnits = append(ev.RunningUnits, name)
			}
			sort.Strings(ev.RunningUnits)
		}
	}
	procDir := filepath.Join(opts.Root, "proc")
	entries, err := os.ReadDir(procDir)
	if err != nil {
		ev.Warnings = append(ev.Warnings, "services: process metadata unavailable")
		return ev
	}
	ev.ProcessesAvailable = true
	seen := map[string]bool{}
	count := 0
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			ev.Warnings = append(ev.Warnings, "services: canceled while reading process metadata")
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
			ev.Warnings = append(ev.Warnings, fmt.Sprintf("services: process limit reached (%d)", opts.MaxProcesses))
			break
		}
		pidDir := filepath.Join(procDir, entry.Name())
		name := readSmallText(filepath.Join(pidDir, "comm"), 256)
		if name == "" {
			continue
		}
		exe, _ := os.Readlink(filepath.Join(pidDir, "exe"))
		key := name + "\x00" + exe
		if seen[key] {
			continue
		}
		seen[key] = true
		ev.Processes = append(ev.Processes, Process{Name: name, Executable: exe})
	}
	sort.Slice(ev.Processes, func(i, j int) bool {
		if ev.Processes[i].Name == ev.Processes[j].Name {
			return ev.Processes[i].Executable < ev.Processes[j].Executable
		}
		return ev.Processes[i].Name < ev.Processes[j].Name
	})
	return ev
}

func readSmallText(path string, limit int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// ErrNoProcessMetadata marks a non-fatal missing proc filesystem.
var ErrNoProcessMetadata = errors.New("no process metadata")
