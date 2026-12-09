// Package secret performs explicitly enabled, bounded extraction of
// secret-like values from already discovered configuration files. It never
// walks directories and never reads files outside the caller-provided set.
package secret

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

const (
	// DefaultMaxFileBytes bounds a single configuration read.
	DefaultMaxFileBytes = 256 * 1024
	// DefaultMaxValueBytes bounds one extracted value.
	DefaultMaxValueBytes = 1024
	// DefaultMaxFindings bounds total findings across a scan.
	DefaultMaxFindings = 500
	// DefaultMaxFiles bounds candidate files examined.
	DefaultMaxFiles = 2000
)

// Finding is a single extracted value with its location and kind.
type Finding struct {
	Path      string
	Line      int
	Kind      string
	Key       string
	Value     string
	Truncated bool
}

// Result summarizes extraction work.
type Result struct {
	Findings     []Finding
	FilesScanned int
	FilesRead    int
	Truncated    bool
	LimitReached bool
	Warnings     []string
}

// Options bounds extraction. Enabled must be set by an explicit CLI flag.
type Options struct {
	Enabled      bool
	MaxFileBytes int64
	MaxValueLen  int
	MaxFindings  int
	MaxFiles     int
}

// DefaultOptions returns the documented limits with extraction disabled.
func DefaultOptions() Options {
	return Options{
		MaxFileBytes: DefaultMaxFileBytes,
		MaxValueLen:  DefaultMaxValueBytes,
		MaxFindings:  DefaultMaxFindings,
		MaxFiles:     DefaultMaxFiles,
	}
}

var (
	// YAML/TOML/INI/properties: key = value or key: value.
	kvPattern = regexp.MustCompile(`^\s*(?:export\s+)?["']?([A-Za-z_][A-Za-z0-9_.-]{0,127})["']?\s*[:=]\s*(.*)$`)
	// JSON: "key": "value".
	jsonPattern = regexp.MustCompile(`^\s*"([A-Za-z_][A-Za-z0-9_.-]{0,127})"\s*:\s*"([^"]*)"\s*,?\s*$`)
	// XML: <key>value</key>.
	xmlPattern = regexp.MustCompile(`^\s*<([A-Za-z_][A-Za-z0-9_.-]{0,127})>\s*([^<]*)\s*</`)
	// URL userinfo.
	urlUserinfo = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://([^/\s:@]+):([^@\s/]+)@`)
)

// SensitiveKey reports whether a key name denotes a secret-like setting.
func SensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	exact := map[string]bool{
		"secret": true, "token": true, "passwd": true,
		"key": true, "apikey": true, "api_key": true, "api-key": true,
		"accesskey": true, "access_key": true, "access-key": true,
		"secretkey": true, "secret_key": true, "secret-key": true,
		"privatekey": true, "private_key": true, "private-key": true,
		"credential": true, "credentials": true, "auth": true,
	}
	if exact[k] {
		return true
	}
	for _, marker := range []string{
		"password", "passwd", "secret", "token", "api_key", "apikey",
		"api-key", "access_key", "accesskey", "access-key",
		"private_key", "privatekey", "private-key", "client_secret",
		"clientsecret", "client-secret", "auth_token", "authtoken",
		"auth-token", "bearer", "credential", "signing_key", "encryption_key",
	} {
		if strings.Contains(k, marker) {
			return true
		}
	}
	if k == "pwd" {
		// PWD is conventionally the current working directory.
		return false
	}
	if strings.HasSuffix(k, "_pwd") || strings.HasSuffix(k, "-pwd") || strings.HasSuffix(k, ".pwd") {
		return true
	}
	if strings.HasSuffix(k, "_key") || strings.HasSuffix(k, "-key") || strings.HasSuffix(k, ".key") {
		return true
	}
	return false
}

// SensitiveEnvName reports whether an environment variable name is secret-like.
func SensitiveEnvName(name string) bool {
	return SensitiveKey(name)
}

var placeholderValues = map[string]bool{
	"changeme": true, "change_me": true, "change-me": true, "example": true,
	"placeholder": true, "your_password": true, "your-password": true,
	"your_token": true, "your-token": true, "xxx": true, "***": true,
	"******": true, "redacted": true, "null": true, "none": true,
	"true": true, "false": true,
}

// CredentialLike reports whether a primary value would plausibly be a real
// credential rather than a literal, placeholder, path, or boolean. It is used
// to avoid masking every variable whose name merely ends in "_key".
func CredentialLike(key, value string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	v := strings.TrimSpace(value)
	if v == "" {
		return false
	}
	if placeholderValues[strings.ToLower(v)] {
		return false
	}
	if strings.HasPrefix(v, "${") || strings.HasPrefix(v, "$(") {
		return false
	}
	if _, ok := placeholderValues[k]; ok {
		return false
	}
	lower := strings.ToLower(k)
	if strings.Contains(lower, "enabled") || strings.Contains(lower, "verify") ||
		strings.Contains(lower, "header") || strings.HasSuffix(lower, "_file") ||
		strings.HasSuffix(lower, "_path") {
		return false
	}
	// Values that are plainly filesystem paths or URLs without embedded
	// credentials are references, not secrets.
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "\\") {
		return false
	}
	return true
}

// ExtractFile reads at most MaxFileBytes of one regular file and returns
// key/value findings for sensitive keys. It never follows symlinks.
func ExtractFile(path string, opts Options) ([]Finding, error) {
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = DefaultMaxFileBytes
	}
	if opts.MaxValueLen <= 0 {
		opts.MaxValueLen = DefaultMaxValueBytes
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, os.ErrInvalid
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, opts.MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	return Extract(data, opts), nil
}

// Extract parses bytes and returns findings. Values are trimmed of quotes and
// comments; empty values and obvious placeholders are skipped.
func Extract(data []byte, opts Options) []Finding {
	if opts.MaxValueLen <= 0 {
		opts.MaxValueLen = DefaultMaxValueBytes
	}
	var out []Finding
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if len(line) > 64*1024 {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if m := jsonPattern.FindStringSubmatch(line); m != nil {
			key, val := m[1], m[2]
			if SensitiveKey(key) {
				out = addFinding(out, seen, "", lineNo, "config_value", key, val, opts)
			}
			continue
		}
		if m := xmlPattern.FindStringSubmatch(line); m != nil {
			key, val := m[1], m[2]
			if SensitiveKey(key) {
				out = addFinding(out, seen, "", lineNo, "config_value", key, val, opts)
			}
			continue
		}
		if m := kvPattern.FindStringSubmatch(line); m != nil {
			key, val := m[1], m[2]
			if SensitiveKey(key) {
				out = addFinding(out, seen, "", lineNo, "config_value", key, val, opts)
			}
		}
		for _, m := range urlUserinfo.FindAllStringSubmatch(line, 8) {
			out = addFinding(out, seen, "", lineNo, "url_userinfo", "userinfo", m[2], opts)
		}
	}
	return out
}

func addFinding(dst []Finding, seen map[string]bool, path string, line int, kind, key, raw string, opts Options) []Finding {
	val, truncated := cleanValue(raw, opts.MaxValueLen)
	if val == "" || isPlaceholder(val) || !CredentialLike(key, val) {
		return dst
	}
	if kind == "config_value" && strings.Contains(strings.ToLower(key), "key") && strings.HasPrefix(val, "-----BEGIN") {
		kind = "private_key_block"
	}
	dedupeKey := kind + "\x00" + key + "\x00" + val
	if seen[dedupeKey] {
		return dst
	}
	seen[dedupeKey] = true
	return append(dst, Finding{Path: path, Line: line, Kind: kind, Key: key, Value: val, Truncated: truncated})
}

func cleanValue(raw string, max int) (string, bool) {
	v := strings.TrimSpace(raw)
	v = strings.TrimSuffix(v, ",")
	v = strings.TrimSpace(v)
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
	}
	// Strip unquoted trailing comments for INI/properties-like files.
	if idx := strings.Index(v, " #"); idx >= 0 {
		v = v[:idx]
	}
	if idx := strings.Index(v, " //"); idx >= 0 {
		v = v[:idx]
	}
	v = strings.TrimSpace(v)
	truncated := false
	if len(v) > max {
		v = v[:max]
		truncated = true
	}
	return v, truncated
}

func isPlaceholder(v string) bool {
	l := strings.ToLower(v)
	switch l {
	case "", "changeme", "change_me", "change-me", "example", "placeholder",
		"your_password", "your-password", "your_token", "your-token",
		"xxx", "***", "******", "redacted", "null", "none", "true", "false":
		return true
	}
	return strings.HasPrefix(l, "${") || strings.HasPrefix(l, "$(") || (strings.HasPrefix(l, "<") && strings.HasSuffix(l, ">"))
}

// EnvValue masks a sensitive environment value unless reveal is true. The
// returned truncated flag reports length clipping and masked reports that a
// secret-like value was withheld.
func EnvValue(value string, sensitive, reveal bool, max int) (*string, bool, bool) {
	if max <= 0 {
		max = DefaultMaxValueBytes
	}
	truncated := false
	if len(value) > max {
		value = value[:max]
		truncated = true
	}
	if sensitive && !reveal {
		return nil, truncated, true
	}
	v := value
	return &v, truncated, false
}

// SortFindings orders by path, line, kind, and key for stable output.
func SortFindings(in []Finding) {
	sort.Slice(in, func(i, j int) bool {
		if in[i].Path != in[j].Path {
			return in[i].Path < in[j].Path
		}
		if in[i].Line != in[j].Line {
			return in[i].Line < in[j].Line
		}
		if in[i].Kind != in[j].Kind {
			return in[i].Kind < in[j].Kind
		}
		return in[i].Key < in[j].Key
	})
}
