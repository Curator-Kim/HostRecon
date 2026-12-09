//go:build windows

package collector

import (
	"context"
)

// CollectServices reads running Windows service names through sc.exe and
// process names through tasklist.exe. Fixed executables and independent
// arguments are used; no shell command is constructed.
func CollectServices(ctx context.Context, opts ServicesOptions) ServiceEvidence {
	ev := ServiceEvidence{RunningUnits: []string{}, Processes: []Process{}, Warnings: []string{}}
	if opts.Runner == nil {
		opts.Runner = ExecRunner{}
	}
	if out, err := opts.Runner.Run(ctx, "sc.exe", "query", "type=", "service", "state=", "running"); err != nil {
		ev.Warnings = append(ev.Warnings, "services: Windows service query unavailable")
	} else {
		ev.SystemdAvailable = true
		ev.RunningUnits = parseWindowsServices(out)
	}
	if out, err := opts.Runner.Run(ctx, "tasklist.exe", "/FO", "CSV", "/NH"); err != nil {
		ev.Warnings = append(ev.Warnings, "services: tasklist unavailable")
	} else {
		ev.ProcessesAvailable = true
		processes, err := parseWindowsTasklist(out)
		if err != nil {
			ev.Warnings = append(ev.Warnings, "services: tasklist output unreadable")
		} else {
			ev.Processes = processes
		}
	}
	if len(ev.Warnings) == 0 {
		ev.Warnings = []string{}
	}
	return ev
}
