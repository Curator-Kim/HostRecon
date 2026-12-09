package fsutil

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"

	"hostrecon/internal/model"
)

// WalkedFile is a regular file discovered within an explicit scan root.
type WalkedFile struct {
	Display     string
	Normalized  string
	Name        string
	Size        int64
	Permissions *string
	Readable    *bool
}

var (
	permCache sync.Map // os.FileMode -> *string
	trueBool  = true
	falseBool = false
)

func sharedBool(v bool) *bool {
	if v {
		return &trueBool
	}
	return &falseBool
}

func permissionString(mode os.FileMode) *string {
	perm := mode.Perm()
	if cached, ok := permCache.Load(perm); ok {
		return cached.(*string)
	}
	s := fmt.Sprintf("%04o", perm)
	actual, _ := permCache.LoadOrStore(perm, &s)
	return actual.(*string)
}

// WalkOptions scopes a bounded directory walk.
type WalkOptions struct {
	Resolver      *Resolver
	Root          string
	Depth         int
	Budget        *model.Budget
	Include       func(name string) bool
	IncludeHidden bool
	OnExcluded    func(path, reason string)
	OnFile        func(WalkedFile)
}

// WalkResult reports discovered files and degradation.
type WalkResult struct {
	Files             []WalkedFile
	Visited           int
	LimitHit          bool
	PermissionDenials int
	Warnings          []string
	Canceled          bool
}

var errBudget = errors.New("entry budget exhausted")

// Walk inspects regular files under Root without following symlinks, crossing
// mount points, opening file content, or blocking on special files.
func Walk(ctx context.Context, opts WalkOptions) WalkResult {
	var out WalkResult
	if opts.Resolver == nil {
		out.Warnings = append(out.Warnings, "walker: missing resolver")
		return out
	}
	root, err := opts.Resolver.Real(opts.Root)
	if err != nil {
		out.Warnings = append(out.Warnings, "walker: invalid root")
		return out
	}
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			out.PermissionDenials++
			out.Warnings = append(out.Warnings, fmt.Sprintf("walker: permission denied at %s", opts.Root))
		} else {
			out.Warnings = append(out.Warnings, fmt.Sprintf("walker: root unavailable at %s", opts.Root))
		}
		return out
	}
	if filepath.Clean(rootReal) != filepath.Clean(root) {
		out.Warnings = append(out.Warnings, fmt.Sprintf("walker: scan root resolved through a symlink, skipped: %s", opts.Root))
		return out
	}
	rootInfo, err := os.Stat(rootReal)
	if err != nil || !rootInfo.IsDir() {
		out.Warnings = append(out.Warnings, fmt.Sprintf("walker: root is not a directory: %s", opts.Root))
		return out
	}
	rootDev, hasDev := deviceID(rootInfo)

	var walk func(displayDir, realDir string, depth int) error
	walk = func(displayDir, realDir string, depth int) error {
		if err := ctx.Err(); err != nil {
			out.Canceled = true
			return err
		}
		dirFile, err := os.Open(realDir)
		if err != nil {
			if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) {
				out.PermissionDenials++
				out.Warnings = append(out.Warnings, fmt.Sprintf("walker: permission denied at %s", displayDir))
			} else {
				out.Warnings = append(out.Warnings, fmt.Sprintf("walker: unreadable directory %s", displayDir))
			}
			return nil
		}
		defer dirFile.Close()
		for {
			entries, readErr := dirFile.ReadDir(256)
			for _, entry := range entries {
				if err := ctx.Err(); err != nil {
					out.Canceled = true
					return err
				}
				if opts.Budget != nil && !opts.Budget.Consume(1) {
					out.LimitHit = true
					return errBudget
				}
				out.Visited++
				name := entry.Name()
				if HasControl(name) {
					out.Warnings = append(out.Warnings, fmt.Sprintf("walker: skipped unsafe filename in %s", displayDir))
					continue
				}
				display := filepath.ToSlash(filepath.Join(displayDir, name))
				realPath := filepath.Join(realDir, name)
				info, err := entry.Info()
				if err != nil {
					if errors.Is(err, os.ErrPermission) {
						out.PermissionDenials++
					}
					continue
				}
				mode := info.Mode()
				if mode&os.ModeSymlink != 0 {
					continue
				}
				if mode.IsDir() {
					if IsHiddenName(name) && !opts.IncludeHidden {
						reportExcluded(opts, display, "hidden_directory")
						continue
					}
					if ExcludedDirName(name) {
						reportExcluded(opts, display, "excluded_directory")
						continue
					}
					if hasDev {
						if dev, ok := deviceID(info); ok && dev != rootDev {
							out.Warnings = append(out.Warnings, fmt.Sprintf("walker: skipped mount boundary at %s", display))
							continue
						}
					}
					if depth >= opts.Depth {
						continue
					}
					if err := walk(display, realPath, depth+1); err != nil {
						return err
					}
					continue
				}
				if !mode.IsRegular() {
					continue
				}
				if IsSensitiveFileForScan(name, opts.IncludeHidden) {
					reportExcluded(opts, display, "sensitive_file")
					continue
				}
				if opts.Include != nil && !opts.Include(name) {
					reportExcluded(opts, display, "not_a_config_candidate")
					continue
				}
				wf := WalkedFile{
					Display:     display,
					Normalized:  display,
					Name:        name,
					Size:        info.Size(),
					Permissions: permissionString(mode),
				}
				if err := syscall.Access(realPath, 4 /* R_OK */); err == nil {
					wf.Readable = sharedBool(true)
				} else if errors.Is(err, syscall.EACCES) {
					wf.Readable = sharedBool(false)
				}
				if opts.OnFile != nil {
					opts.OnFile(wf)
				} else {
					out.Files = append(out.Files, wf)
				}
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				if errors.Is(readErr, os.ErrPermission) || errors.Is(readErr, syscall.EACCES) {
					out.PermissionDenials++
					out.Warnings = append(out.Warnings, fmt.Sprintf("walker: permission denied at %s", displayDir))
				} else {
					out.Warnings = append(out.Warnings, fmt.Sprintf("walker: unreadable directory %s", displayDir))
				}
				break
			}
		}
		return nil
	}

	err = walk(filepath.ToSlash(opts.Root), rootReal, 1)
	if errors.Is(err, errBudget) || out.Canceled {
		// Partial results are valid.
	} else if err != nil {
		out.Warnings = append(out.Warnings, "walker: traversal stopped")
	}
	sort.Slice(out.Files, func(i, j int) bool { return out.Files[i].Display < out.Files[j].Display })
	if out.Files == nil {
		out.Files = []WalkedFile{}
	}
	if out.Warnings == nil {
		out.Warnings = []string{}
	}
	return out
}

func reportExcluded(opts WalkOptions, path, reason string) {
	if opts.OnExcluded != nil {
		opts.OnExcluded(path, reason)
	}
}

func deviceID(info os.FileInfo) (uint64, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Dev), true
}

// ConfigNameMatcher reports whether a base name is a supported config candidate.
func ConfigNameMatcher(name string) bool {
	return !IsSensitiveFile(name) && IsConfigCandidate(name)
}

// CleanPattern rejects traversal and shell-sensitive glob syntax.
func CleanPattern(pattern string) (string, error) {
	if pattern == "" || strings.ContainsRune(pattern, 0) {
		return "", fmt.Errorf("empty pattern")
	}
	if len(pattern) > 4096 || HasControl(pattern) {
		return "", fmt.Errorf("pattern is too long or contains control characters")
	}
	if !filepath.IsAbs(pattern) {
		return "", fmt.Errorf("pattern is not absolute")
	}
	if strings.Contains(pattern, "**") {
		return "", fmt.Errorf("recursive glob is not allowed")
	}
	for _, ch := range pattern {
		switch ch {
		case '?', '[', ']', '{', '}', '`', '$', '\n', '\r', '\t', ';', '|', '&', '>', '<', '(', ')':
			return "", fmt.Errorf("unsupported pattern character %q", ch)
		}
	}
	clean := filepath.Clean(pattern)
	if clean == "." || clean == ".." || strings.Contains(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("pattern traversal is not allowed")
	}
	return clean, nil
}
