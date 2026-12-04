package rules

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"go.yaml.in/yaml/v3"
)

//go:embed builtin/*.yaml
var builtinFS embed.FS

const (
	defaultMaxFileSize = 256 * 1024
	defaultMaxRules    = 500
	defaultMaxFiles    = 200
)

// LoadOptions controls built-in and external rule loading.
type LoadOptions struct {
	Dir           string
	AllowOverride bool
	MaxFileSize   int64
	MaxRules      int
}

// LoadResult contains loaded rules and source accounting.
type LoadResult struct {
	Rules      []Rule
	Builtin    int
	External   int
	Overridden []string
	Warnings   []string
}

// Load loads embedded rules and, optionally, a directory of external rules.
func Load(opts LoadOptions) (LoadResult, error) {
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = defaultMaxFileSize
	}
	if opts.MaxRules <= 0 {
		opts.MaxRules = defaultMaxRules
	}
	var out LoadResult
	byID := map[string]Rule{}

	builtinFiles, err := fs.Glob(builtinFS, "builtin/*.yaml")
	if err != nil {
		return out, fmt.Errorf("enumerate built-in rules: %w", err)
	}
	sort.Strings(builtinFiles)
	if len(builtinFiles) == 0 {
		return out, fmt.Errorf("no built-in rules embedded")
	}
	for _, name := range builtinFiles {
		data, err := builtinFS.ReadFile(name)
		if err != nil {
			return out, fmt.Errorf("read built-in rule %s: %w", name, err)
		}
		r, err := decodeOne(data, name, "builtin")
		if err != nil {
			return out, err
		}
		if err := r.Validate(); err != nil {
			return out, fmt.Errorf("built-in rule %s: %w", name, err)
		}
		if prev, ok := byID[r.ID]; ok {
			return out, fmt.Errorf("duplicate rule id %q in %s and %s", r.ID, prev.File, r.File)
		}
		byID[r.ID] = r
		out.Builtin++
	}

	if opts.Dir != "" {
		info, err := os.Lstat(opts.Dir)
		if err != nil {
			return out, fmt.Errorf("rules directory: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return out, fmt.Errorf("rules path %q is a symlink; use the resolved directory", opts.Dir)
		}
		if !info.IsDir() {
			return out, fmt.Errorf("rules path %q is not a directory", opts.Dir)
		}
		dirFile, err := os.Open(opts.Dir)
		if err != nil {
			return out, fmt.Errorf("read rules directory: %w", err)
		}
		defer dirFile.Close()
		var names []string
		totalEntries := 0
		for {
			entries, readErr := dirFile.ReadDir(128)
			for _, entry := range entries {
				totalEntries++
				if totalEntries > 10000 {
					return out, fmt.Errorf("external rule directory entry limit exceeded (10000)")
				}
				if entry.IsDir() {
					continue
				}
				ext := strings.ToLower(filepath.Ext(entry.Name()))
				if ext != ".yaml" && ext != ".yml" {
					continue
				}
				if len(names) >= defaultMaxFiles {
					return out, fmt.Errorf("external rule file limit exceeded (%d)", defaultMaxFiles)
				}
				names = append(names, entry.Name())
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				return out, fmt.Errorf("read rules directory: %w", readErr)
			}
		}
		sort.Strings(names)
		files := 0
		for _, name := range names {
			path := filepath.Join(opts.Dir, name)
			linkInfo, err := os.Lstat(path)
			if err != nil {
				return out, fmt.Errorf("inspect rule %s: %w", name, err)
			}
			if linkInfo.Mode()&os.ModeSymlink != 0 {
				out.Warnings = append(out.Warnings, fmt.Sprintf("external rule symlink skipped: %s", name))
				continue
			}
			if !linkInfo.Mode().IsRegular() {
				out.Warnings = append(out.Warnings, fmt.Sprintf("external rule non-regular file skipped: %s", name))
				continue
			}
			files++
			f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				return out, fmt.Errorf("open rule %s: %w", name, err)
			}
			info, statErr := f.Stat()
			if statErr != nil {
				f.Close()
				return out, fmt.Errorf("inspect rule %s: %w", name, statErr)
			}
			if !info.Mode().IsRegular() {
				f.Close()
				out.Warnings = append(out.Warnings, fmt.Sprintf("external rule non-regular file skipped: %s", name))
				continue
			}
			if info.Size() > opts.MaxFileSize {
				f.Close()
				return out, fmt.Errorf("rule file %s exceeds %d bytes", name, opts.MaxFileSize)
			}
			data, readErr := io.ReadAll(io.LimitReader(f, opts.MaxFileSize+1))
			f.Close()
			if readErr != nil {
				return out, fmt.Errorf("read rule %s: %w", name, readErr)
			}
			if int64(len(data)) > opts.MaxFileSize {
				return out, fmt.Errorf("rule file %s exceeds %d bytes", name, opts.MaxFileSize)
			}
			r, err := decodeOne(data, path, "external")
			if err != nil {
				return out, err
			}
			if err := r.Validate(); err != nil {
				return out, fmt.Errorf("external rule %s: %w", path, err)
			}
			if prev, ok := byID[r.ID]; ok {
				if !opts.AllowOverride {
					return out, fmt.Errorf("rule id conflict %q between %s and %s", r.ID, prev.File, r.File)
				}
				if prev.Source == "external" {
					out.Warnings = append(out.Warnings, fmt.Sprintf("external rule %q overrides earlier external rule %s", r.ID, prev.File))
				} else {
					out.Overridden = append(out.Overridden, r.ID)
				}
			}
			byID[r.ID] = r
			out.External++
		}
		if files == 0 {
			out.Warnings = append(out.Warnings, "external rule directory contains no .yaml/.yml files")
		}
	}

	if len(byID) > opts.MaxRules {
		return out, fmt.Errorf("rule count %d exceeds limit %d", len(byID), opts.MaxRules)
	}
	out.Rules = make([]Rule, 0, len(byID))
	for _, r := range byID {
		out.Rules = append(out.Rules, r)
	}
	sort.Slice(out.Rules, func(i, j int) bool { return out.Rules[i].ID < out.Rules[j].ID })
	sort.Strings(out.Overridden)
	if out.Warnings == nil {
		out.Warnings = []string{}
	}
	return out, nil
}

func decodeOne(data []byte, file, source string) (Rule, error) {
	var r Rule
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		if errors.Is(err, io.EOF) {
			return r, fmt.Errorf("rule file %s is empty", file)
		}
		return r, fmt.Errorf("parse rule %s: %w", file, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return r, fmt.Errorf("rule file %s contains multiple YAML documents", file)
		}
		return r, fmt.Errorf("parse trailing rule content %s: %w", file, err)
	}
	r.Source = source
	r.File = file
	return r, nil
}

// LoadBuiltin is a convenience wrapper used by tests and --list-rules.
func LoadBuiltin() (LoadResult, error) { return Load(LoadOptions{}) }

// IDSet returns a set of rule IDs.
func IDSet(rs []Rule) map[string]bool {
	out := make(map[string]bool, len(rs))
	for _, r := range rs {
		out[r.ID] = true
	}
	return out
}
