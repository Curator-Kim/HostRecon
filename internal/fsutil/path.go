// Package fsutil implements scope-bounded, read-only path inspection.
package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Check states distinguish absence from failure and out-of-scope checks.
const (
	CheckOK         = "ok"
	CheckNotFound   = "not_found"
	CheckPermission = "permission_denied"
	CheckWrongType  = "wrong_type"
	CheckSymlink    = "symlink_skipped"
	CheckOutOfScope = "out_of_scope"
	CheckUnchecked  = "unchecked"
)

// Resolver maps host-absolute display paths to an optional fixture root.
type Resolver struct {
	root string
}

// NewResolver validates root and returns a path resolver.
func NewResolver(root string) (*Resolver, error) {
	if root == "" {
		root = string(filepath.Separator)
	}
	if strings.ContainsRune(root, 0) {
		return nil, fmt.Errorf("root contains NUL")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	abs = filepath.Clean(abs)
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("root %q: %w", abs, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("root %q is not a directory", abs)
	}
	return &Resolver{root: abs}, nil
}

// Root returns the cleaned real root directory.
func (r *Resolver) Root() string { return r.root }

// HasControl reports control characters that can corrupt terminal or log
// output. They are rejected or sanitized at trust boundaries.
func HasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// Normalize validates an absolute host path and returns its cleaned form.
func Normalize(display string) (string, error) {
	if display == "" {
		return "", fmt.Errorf("empty path")
	}
	if len(display) > 4096 {
		return "", fmt.Errorf("path is too long")
	}
	if HasControl(display) {
		return "", fmt.Errorf("path contains control characters")
	}
	if !filepath.IsAbs(display) {
		return "", fmt.Errorf("path %q is not absolute", display)
	}
	clean := filepath.Clean(display)
	if clean == "." || clean == ".." {
		return "", fmt.Errorf("invalid path %q", display)
	}
	return clean, nil
}

// Real maps a display path under the fixture root.
func (r *Resolver) Real(display string) (string, error) {
	clean, err := Normalize(display)
	if err != nil {
		return "", err
	}
	if isVolumeRoot(r.root) {
		return clean, nil
	}
	rel := strings.TrimPrefix(clean, string(filepath.Separator))
	return filepath.Join(r.root, rel), nil
}

// Display maps a real path under the fixture root back to host notation.
func (r *Resolver) Display(realPath string) string {
	abs, err := filepath.Abs(realPath)
	if err != nil {
		return filepath.ToSlash(realPath)
	}
	abs = filepath.Clean(abs)
	if isVolumeRoot(r.root) {
		return filepath.Clean(abs)
	}
	rel, err := filepath.Rel(r.root, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(abs)
	}
	if rel == "." {
		return "/"
	}
	return filepath.ToSlash(filepath.Join(string(filepath.Separator), rel))
}

// IsWithin reports path == root or path is below root, using component bounds.
func IsWithin(path, root string) bool {
	if root == "" {
		return false
	}
	path = filepath.Clean(path)
	root = filepath.Clean(root)
	if strings.EqualFold(path, root) {
		return true
	}
	if isVolumeRoot(root) {
		sep := string(filepath.Separator)
		return strings.HasPrefix(strings.ToLower(path), strings.ToLower(root)) || strings.HasPrefix(path, sep)
	}
	if filepath.VolumeName(root) != "" {
		return strings.HasPrefix(strings.ToLower(path), strings.ToLower(root+string(filepath.Separator)))
	}
	return strings.HasPrefix(path, root+string(filepath.Separator))
}

// WithinAny reports whether path is within one of the roots.
func WithinAny(path string, roots []string) bool {
	for _, root := range roots {
		if IsWithin(path, root) {
			return true
		}
	}
	return false
}

// TopLevelForbidden prevents explicit scans of virtual, device, boot, private
// home, and volatile data trees. Explicit application directories elsewhere are
// still permitted.
func TopLevelForbidden(display string) bool {
	clean, err := Normalize(display)
	if err != nil {
		return true
	}
	if clean == "/" || isVolumeRoot(clean) {
		return true
	}
	slash := filepath.ToSlash(clean)
	parts := strings.Split(strings.TrimPrefix(slash, "/"), "/")
	if len(parts) == 0 {
		return true
	}
	top := parts[0]
	forbidden := map[string]bool{
		"proc": true, "sys": true, "dev": true, "run": true, "boot": true,
		"home": true, "root": true, "var": false,
	}
	if forbidden[top] {
		return true
	}
	if top == "var" && len(parts) >= 2 {
		switch parts[1] {
		case "lib", "log", "cache", "lock", "spool", "tmp", "backups":
			return true
		}
	}
	return false
}

// ExcludedDirName applies fixed exclusions for private, credential, backup,
// generated, and virtual content names at any depth.
func ExcludedDirName(name string) bool {
	switch strings.ToLower(name) {
	case ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".git",
		".config", ".local", ".m2", ".gradle", ".cargo", ".rustup",
		"node_modules", "vendor", "lost+found", "backups", "backup",
		".cache", "cache", "snap", "proc", "sys", "dev",
		"tmp", "temp", "log", "logs", "private", "secrets", "credentials",
		"windows", "system32", "syswow64", "winsxs", "$recycle.bin",
		"recovery", "system volume information":
		return true
	}
	return false
}

// IsSensitiveFile rejects names that commonly hold credentials, databases,
// backups, editor state, or examples. The scanner never reads content.
func IsSensitiveFile(name string) bool {
	lower := strings.ToLower(name)
	base := strings.ToLower(filepath.Base(name))
	if strings.HasPrefix(base, ".") || strings.HasPrefix(base, "#") || strings.HasSuffix(base, "~") {
		return true
	}
	if base == ".env" || strings.HasSuffix(base, ".env") || strings.Contains(base, ".env.") {
		return true
	}
	for _, marker := range []string{
		"id_rsa", "id_ed25519", "id_ecdsa", "authorized_keys", "known_hosts",
		"shadow", "gshadow", "debian.cnf", "pgpass", "htpasswd", "smbpasswd",
	} {
		if base == marker {
			return true
		}
	}
	for _, suffix := range []string{
		".bak", ".backup", ".old", ".orig", ".swp", ".tmp", ".temp",
		".dist", ".example", ".sample", ".default", ".dpkg-dist",
		".rpmnew", ".rpmsave", ".disabled", ".key", ".pem", ".p12", ".pfx",
		".crt", ".cer", ".der", ".jks", ".keystore", ".sqlite", ".sqlite3",
		".db", ".sql", ".dump", ".log", ".evtx", ".reg",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	for _, marker := range []string{"credential", "secret", "token", "password", "passwd", "private_key"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// IsSensitivePath applies sensitive-name checks to every path component. It is
// used for rules, package conffiles, and any host-absolute metadata path.
func IsSensitivePath(display string) bool {
	clean := filepath.ToSlash(display)
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == "." {
			continue
		}
		if ExcludedDirName(part) || IsSensitiveFile(part) {
			return true
		}
	}
	return false
}

// IsHiddenName reports whether a base name is a dotfile other than "."/"..".
func IsHiddenName(name string) bool {
	base := filepath.Base(name)
	return strings.HasPrefix(base, ".") && base != "." && base != ".."
}

// IsHiddenConfigCandidate recognizes dotfile config names that are useful for
// explicit hidden-file discovery. This only allows path discovery; content
// extraction still requires --allow-sensitive.
func IsHiddenConfigCandidate(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	if base == ".env" || strings.HasPrefix(base, ".env.") || base == ".htaccess" || base == ".editorconfig" {
		return true
	}
	switch base {
	case ".npmrc", ".yarnrc", ".babelrc", ".eslintrc", ".prettierrc",
		".dockerignore", ".gitignore", ".config", ".properties":
		return true
	}
	if strings.HasPrefix(base, ".") {
		return IsConfigCandidate(strings.TrimPrefix(base, "."))
	}
	return false
}

// IsSensitiveFileForScan applies path exclusion for a scan that may include
// hidden files. Credential, key, backup, database, and log names remain
// excluded even when hidden discovery is enabled.
func IsSensitiveFileForScan(name string, includeHidden bool) bool {
	if !IsHiddenName(name) {
		return IsSensitiveFile(name)
	}
	if !includeHidden {
		return true
	}
	base := strings.ToLower(filepath.Base(name))
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return false
	}
	for _, marker := range []string{
		"id_rsa", "id_ed25519", "id_ecdsa", "authorized_keys", "known_hosts",
		"shadow", "gshadow", "debian.cnf", "pgpass", "htpasswd", "smbpasswd",
		"netrc", "git-credentials",
	} {
		if base == "."+marker || base == marker || strings.Contains(base, marker) {
			return true
		}
	}
	for _, suffix := range []string{
		".bak", ".backup", ".old", ".orig", ".swp", ".tmp", ".temp",
		".dist", ".example", ".sample", ".default", ".dpkg-dist",
		".rpmnew", ".rpmsave", ".disabled", ".key", ".pem", ".p12", ".pfx",
		".crt", ".cer", ".der", ".jks", ".keystore", ".sqlite", ".sqlite3",
		".db", ".sql", ".dump", ".log", ".evtx", ".reg",
	} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	for _, marker := range []string{"credential", "private_key", "secret_key"} {
		if strings.Contains(base, marker) {
			return true
		}
	}
	return false
}

// ConfigNameMatcherForScan is the scanner whitelist with optional hidden-file
// support.
func ConfigNameMatcherForScan(name string, includeHidden bool) bool {
	if IsSensitiveFileForScan(name, includeHidden) {
		return false
	}
	if IsHiddenName(name) {
		return includeHidden && IsHiddenConfigCandidate(name)
	}
	return IsConfigCandidate(name)
}

// IsConfigCandidate uses a positive extension/name whitelist rather than a
// suffix blacklist as the only protection.
func IsConfigCandidate(name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "caddyfile", "config", "server.properties", "zoo.cfg",
		"application.properties", "daemon.json", "hosts", "resolv.conf":
		return true
	}
	for _, ext := range []string{".conf", ".config", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".properties", ".xml", ".json"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// CheckResult contains metadata only. It never includes file content.
type CheckResult struct {
	Display     string
	Normalized  string
	Real        string
	Exists      *bool
	Readable    *bool
	Permissions *string
	State       string
	Reason      string
	Regular     bool
}

func boolPtr(v bool) *bool { return &v }

// CheckRegular inspects a path with Lstat and never reads file bytes. Final
// symlinks are skipped; parent symlinks are accepted only if their resolved
// target remains under one of the authorized real roots.
func (r *Resolver) CheckRegular(display string, allowedRoots []string) CheckResult {
	res := CheckResult{Display: filepath.ToSlash(display), State: CheckUnchecked}
	clean, err := Normalize(display)
	if err != nil {
		res.State = CheckOutOfScope
		res.Reason = "invalid_path"
		return res
	}
	res.Normalized = clean
	if !WithinAny(clean, allowedRoots) {
		res.State = CheckOutOfScope
		res.Reason = "outside_authorized_scope"
		return res
	}
	realPath, err := r.Real(clean)
	if err != nil {
		res.State = CheckOutOfScope
		res.Reason = "resolver_failure"
		return res
	}
	res.Real = realPath

	info, err := os.Lstat(realPath)
	if err != nil {
		res.Exists = boolPtr(false)
		switch {
		case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
			res.State = CheckNotFound
			res.Reason = "not_found"
		case errors.Is(err, os.ErrPermission), errors.Is(err, syscall.EACCES):
			res.Exists = nil
			res.State = CheckPermission
			res.Reason = "permission_denied"
		default:
			res.Exists = nil
			res.State = CheckUnchecked
			res.Reason = "stat_failed"
		}
		return res
	}
	res.Exists = boolPtr(true)
	if info.Mode()&os.ModeSymlink != 0 {
		res.State = CheckSymlink
		res.Reason = "final_symlink_not_followed"
		return res
	}
	perm := fmt.Sprintf("%04o", info.Mode().Perm())
	res.Permissions = &perm
	if !info.Mode().IsRegular() {
		res.State = CheckWrongType
		res.Reason = "not_regular_file"
		return res
	}

	// Confirm that parent symlinks did not move the candidate outside scope.
	if resolved, err := filepath.EvalSymlinks(realPath); err == nil {
		if !r.withinRealAllowed(resolved, allowedRoots) {
			res.State = CheckOutOfScope
			res.Reason = "resolved_outside_authorized_scope"
			return res
		}
	} else if errors.Is(err, syscall.ELOOP) {
		res.State = CheckSymlink
		res.Reason = "symlink_loop"
		return res
	}

	res.Regular = true
	res.State = CheckOK
	res.Readable = checkReadable(realPath)
	return res
}

func (r *Resolver) withinRealAllowed(realPath string, allowedRoots []string) bool {
	realPath = filepath.Clean(realPath)
	root := r.root
	if !IsWithin(realPath, root) {
		return false
	}
	if root == string(filepath.Separator) {
		return WithinAny(filepath.ToSlash(realPath), allowedRoots)
	}
	for _, display := range allowedRoots {
		realRoot, err := r.Real(display)
		if err != nil {
			continue
		}
		if resolvedRoot, err := filepath.EvalSymlinks(realRoot); err == nil {
			realRoot = resolvedRoot
		}
		if IsWithin(realPath, realRoot) {
			return true
		}
	}
	return false
}
