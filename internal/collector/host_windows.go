//go:build windows

package collector

import (
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"

	"hostrecon/internal/model"
)

var windowsVersionPattern = regexp.MustCompile(`(?i)\[Version\s+([^\]]+)\]`)

// CollectHost reads Windows identity through fixed local commands and Go
// runtime metadata. It never reads registry secrets.
func CollectHost(root string, noHostname bool) HostEvidence {
	ev := HostEvidence{Host: model.HostInfo{
		OS:           "windows",
		Distribution: "Windows",
		Architecture: runtime.GOARCH,
	}}
	out, err := exec.Command("cmd.exe", "/c", "ver").Output()
	if err != nil {
		ev.Warnings = append(ev.Warnings, "host: Windows version query unavailable")
	} else if m := windowsVersionPattern.FindStringSubmatch(string(out)); len(m) == 2 {
		ev.Host.DistributionVersion = strings.TrimSpace(m[1])
		ev.Host.Kernel = "Windows " + strings.TrimSpace(m[1])
	}
	if !noHostname {
		if name, err := os.Hostname(); err == nil {
			ev.Host.Hostname = name
		}
	}
	if ev.Warnings == nil {
		ev.Warnings = []string{}
	}
	return ev
}
