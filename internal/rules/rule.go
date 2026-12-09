// Package rules loads and validates declarative, non-executable software rules.
package rules

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"hostrecon/internal/fsutil"
)

// SchemaVersion is the supported rule schema.
const SchemaVersion = 1

// Supported categories.
var Categories = map[string]bool{
	"web_server": true,
	"database":   true,
	"middleware": true,
	"system":     true,
	"container":  true,
}

var supportedPlatforms = map[string]bool{
	"linux":   true,
	"windows": true,
}

// Rule is the declarative discovery contract. Unknown YAML fields are rejected
// by the loader, including any attempt to add command/script fields.
type Rule struct {
	SchemaVersion   int      `yaml:"schema_version"`
	ID              string   `yaml:"id"`
	Name            string   `yaml:"name"`
	Category        string   `yaml:"category"`
	Platforms       []string `yaml:"platforms"`
	ServiceNames    []string `yaml:"service_names,omitempty"`
	PackageNames    []string `yaml:"package_names,omitempty"`
	ProcessNames    []string `yaml:"process_names,omitempty"`
	DefaultConfigs  []string `yaml:"default_configs,omitempty"`
	ConfigPatterns  []string `yaml:"config_patterns,omitempty"`
	ConfigFilenames []string `yaml:"config_filenames,omitempty"`

	Source string `yaml:"-"`
	File   string `yaml:"-"`
}

var (
	idPattern      = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)
	servicePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+@:* -]*$`)
	processPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+@:-]*$`)
	pkgPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+*@:-]*$`)
	filenamePatt   = regexp.MustCompile(`^[A-Za-z0-9.][A-Za-z0-9._+*@:-]*$`)
)

// Validate checks a rule and normalizes list values.
func (r *Rule) Validate() error {
	if r.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported schema_version %d", r.SchemaVersion)
	}
	if !idPattern.MatchString(r.ID) {
		return fmt.Errorf("invalid id %q", r.ID)
	}
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if fsutil.HasControl(r.ID) || fsutil.HasControl(r.Name) {
		return fmt.Errorf("id/name contains control characters")
	}
	if len(r.Name) > 200 {
		return fmt.Errorf("name is too long")
	}
	if !Categories[r.Category] {
		return fmt.Errorf("unsupported category %q", r.Category)
	}
	if len(r.Platforms) == 0 {
		return fmt.Errorf("platforms is required")
	}
	for _, p := range r.Platforms {
		if !supportedPlatforms[strings.ToLower(p)] {
			return fmt.Errorf("unsupported platform %q", p)
		}
	}
	if len(r.DefaultConfigs)+len(r.ConfigPatterns)+len(r.ConfigFilenames) == 0 {
		return fmt.Errorf("at least one config path or filename is required")
	}
	if len(r.DefaultConfigs) > 128 || len(r.ConfigPatterns) > 64 || len(r.ConfigFilenames) > 64 {
		return fmt.Errorf("rule list exceeds per-rule limits")
	}
	r.ServiceNames = dedupe(r.ServiceNames)
	r.PackageNames = dedupe(r.PackageNames)
	r.ProcessNames = dedupe(r.ProcessNames)
	r.DefaultConfigs = dedupe(r.DefaultConfigs)
	r.ConfigPatterns = dedupe(r.ConfigPatterns)
	r.ConfigFilenames = dedupe(r.ConfigFilenames)

	for _, s := range r.ServiceNames {
		if len(s) > 256 || fsutil.HasControl(s) || !servicePattern.MatchString(s) {
			return fmt.Errorf("invalid service name %q", s)
		}
	}
	for _, p := range r.PackageNames {
		if len(p) > 256 || fsutil.HasControl(p) || !pkgPattern.MatchString(p) || strings.Contains(p, "**") {
			return fmt.Errorf("invalid package pattern %q", p)
		}
	}
	for _, p := range r.ProcessNames {
		if len(p) > 256 || fsutil.HasControl(p) || !processPattern.MatchString(p) {
			return fmt.Errorf("invalid process name %q", p)
		}
	}
	for _, p := range r.DefaultConfigs {
		clean, err := validateConfigPath(p)
		if err != nil {
			return fmt.Errorf("default_configs %q: %w", p, err)
		}
		if strings.ContainsAny(clean, "*?[") {
			return fmt.Errorf("default_configs %q must not contain glob characters", p)
		}
		if fsutil.IsSensitivePath(clean) {
			return fmt.Errorf("default_configs %q is a credential/backup/database-like path", p)
		}
	}
	for _, p := range r.ConfigPatterns {
		var err error
		if isWindowsAbsPath(p) {
			err = validateWindowsPattern(p)
		} else {
			_, err = fsutil.CleanPattern(p)
		}
		if err != nil {
			return fmt.Errorf("config_patterns %q: %w", p, err)
		}
		if fsutil.IsSensitivePath(p) {
			return fmt.Errorf("config_patterns %q targets a credential/backup/database-like path", p)
		}
		// Patterns must be anchored under a system/application config tree or an
		// explicitly supplied scan directory at discovery time. Relative or root
		// patterns are rejected here.
		if p == "/" || p == "/*" || p == "/**" {
			return fmt.Errorf("config_patterns %q is too broad", p)
		}
	}
	for _, f := range r.ConfigFilenames {
		if len(f) > 255 || fsutil.HasControl(f) || strings.ContainsAny(f, "/\\") || f == "." || f == ".." || !filenamePatt.MatchString(f) || strings.Contains(f, "**") {
			return fmt.Errorf("invalid config_filenames entry %q", f)
		}
		if fsutil.IsSensitiveFileForScan(f, true) {
			return fmt.Errorf("config_filenames %q looks sensitive", f)
		}
	}
	return nil
}

func validateConfigPath(p string) (string, error) {
	if p == "" || strings.ContainsRune(p, 0) {
		return "", fmt.Errorf("empty path")
	}
	if len(p) > 4096 {
		return "", fmt.Errorf("path is too long")
	}
	if fsutil.HasControl(p) {
		return "", fmt.Errorf("path contains control characters")
	}
	if isWindowsAbsPath(p) {
		norm := strings.ReplaceAll(p, "\\", "/")
		clean := path.Clean(norm)
		if clean != norm {
			return "", fmt.Errorf("path must be clean")
		}
		parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
		for _, part := range parts {
			if part == ".." {
				return "", fmt.Errorf("path traversal is not allowed")
			}
		}
		if len(parts) < 2 {
			return "", fmt.Errorf("root path is not a config file")
		}
		return p, nil
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("path must be absolute")
	}
	clean := path.Clean(p)
	if clean != p {
		return "", fmt.Errorf("path must be clean")
	}
	for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		if part == ".." {
			return "", fmt.Errorf("path traversal is not allowed")
		}
	}
	if clean == "/" {
		return "", fmt.Errorf("root path is not a config file")
	}
	return clean, nil
}

func validateWindowsPattern(p string) error {
	if p == "" || len(p) > 4096 || fsutil.HasControl(p) {
		return fmt.Errorf("invalid Windows pattern")
	}
	for _, ch := range p {
		switch ch {
		case '?', '[', ']', '{', '}', '`', '$', ';', '|', '&', '>', '<', '(', ')':
			return fmt.Errorf("unsupported pattern character %q", ch)
		}
	}
	if strings.Contains(p, "**") {
		return fmt.Errorf("recursive glob is not allowed")
	}
	norm := strings.ReplaceAll(p, "\\", "/")
	for _, part := range strings.Split(norm, "/") {
		if part == ".." {
			return fmt.Errorf("pattern traversal is not allowed")
		}
	}
	return nil
}

func isWindowsAbsPath(p string) bool {
	if len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return strings.HasPrefix(p, `\\`)
}

// SupportsOS reports whether a rule is enabled for goos.
func (r Rule) SupportsOS(goos string) bool {
	for _, p := range r.Platforms {
		if strings.EqualFold(p, goos) {
			return true
		}
	}
	return false
}

func dedupe(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// MatchesPackage reports whether a package identity matches a rule pattern.
func (r Rule) MatchesPackage(name string) bool {
	name = strings.ToLower(name)
	for _, p := range r.PackageNames {
		if ok, _ := path.Match(strings.ToLower(p), name); ok {
			return true
		}
	}
	return false
}

// MatchesService compares normalized unit names with and without ".service".
func (r Rule) MatchesService(name string) bool {
	want := normalizeService(name)
	for _, pattern := range r.ServiceNames {
		pattern = normalizeService(pattern)
		if ok, _ := path.Match(pattern, want); ok {
			return true
		}
	}
	return false
}

func normalizeService(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimSuffix(name, ".service")
	return name
}

// MatchesProcess compares package-declared process names and executable base
// names. No command line is inspected.
func (r Rule) MatchesProcess(name, executable string) bool {
	candidates := []string{name, path.Base(executable)}
	for _, c := range candidates {
		c = strings.ToLower(strings.TrimSpace(c))
		c = strings.TrimSuffix(c, ".exe")
		if c == "" || c == "." || c == "/" {
			continue
		}
		for _, p := range r.ProcessNames {
			if strings.TrimSuffix(strings.ToLower(p), ".exe") == c {
				return true
			}
		}
	}
	return false
}

// MatchesFilename reports whether a scanned base name is associated with this
// rule. Only explicit filenames are used, never broad config extensions.
func (r Rule) MatchesFilename(name string) bool {
	for _, pattern := range r.ConfigFilenames {
		if ok, _ := path.Match(strings.ToLower(pattern), strings.ToLower(name)); ok {
			return true
		}
	}
	return false
}

// BaseConfigNames returns non-wildcard base names from defaults for diagnostic
// and fixture purposes.
func (r Rule) BaseConfigNames() []string {
	seen := map[string]bool{}
	out := []string{}
	for _, p := range r.DefaultConfigs {
		b := path.Base(p)
		if !seen[b] {
			seen[b] = true
			out = append(out, b)
		}
	}
	sort.Strings(out)
	return out
}
