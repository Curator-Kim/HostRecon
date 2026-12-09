//go:build linux

package collector

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"hostrecon/internal/model"
)

// CollectHost reads basic platform files only.
func CollectHost(root string, noHostname bool) HostEvidence {
	ev := HostEvidence{Host: model.HostInfo{
		OS:           runtime.GOOS,
		Architecture: runtime.GOARCH,
	}}
	base := root
	if base == "" {
		base = string(filepath.Separator)
	}
	releasePath := filepath.Join(base, "etc", "os-release")
	if _, err := os.Stat(releasePath); err != nil {
		alt := filepath.Join(base, "usr", "lib", "os-release")
		if _, altErr := os.Stat(alt); altErr == nil {
			releasePath = alt
		}
	}
	if data, err := readLimited(releasePath, 1<<20); err == nil {
		fields := parseOSRelease(string(data))
		if fields["NAME"] != "" {
			ev.Host.Distribution = fields["NAME"]
		} else if fields["ID"] != "" {
			ev.Host.Distribution = fields["ID"]
		}
		ev.Host.DistributionVersion = fields["VERSION_ID"]
	} else {
		ev.Warnings = append(ev.Warnings, "host: os-release unavailable")
	}
	kernelPath := filepath.Join(base, "proc", "sys", "kernel", "osrelease")
	if data, err := readLimited(kernelPath, 4096); err == nil {
		ev.Host.Kernel = firstNonEmptyLine(string(data))
	} else {
		ev.Warnings = append(ev.Warnings, "host: kernel release unavailable")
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

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

func parseOSRelease(data string) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		out[strings.TrimSpace(key)] = val
	}
	return out
}

func firstNonEmptyLine(data string) string {
	for _, line := range strings.Split(data, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			return s
		}
	}
	return ""
}
