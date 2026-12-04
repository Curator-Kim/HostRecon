package fsutil

import (
	"context"
	"path/filepath"
	"sort"

	"hostrecon/internal/model"
)

// GlobExpandResult is a bounded glob expansion result.
type GlobExpandResult struct {
	Paths    []string
	Warnings []string
	LimitHit bool
}

// ExpandGlob expands one validated absolute pattern, capped per pattern and
// charged against the shared entry budget.
func ExpandGlob(ctx context.Context, resolver *Resolver, pattern string, perPatternMax int, budget *model.Budget) GlobExpandResult {
	var out GlobExpandResult
	if perPatternMax <= 0 {
		perPatternMax = 256
	}
	clean, err := CleanPattern(pattern)
	if err != nil {
		out.Warnings = append(out.Warnings, "glob: rejected unsafe pattern")
		return out
	}
	realPattern, err := resolver.Real(clean)
	if err != nil {
		out.Warnings = append(out.Warnings, "glob: pattern outside resolver")
		return out
	}
	matches, err := filepath.Glob(realPattern)
	if err != nil {
		out.Warnings = append(out.Warnings, "glob: expansion failed")
		return out
	}
	sort.Strings(matches)
	for _, match := range matches {
		if err := ctx.Err(); err != nil {
			return out
		}
		if budget != nil && !budget.Consume(1) {
			out.LimitHit = true
			break
		}
		if len(out.Paths) >= perPatternMax {
			out.LimitHit = true
			break
		}
		out.Paths = append(out.Paths, resolver.Display(match))
	}
	if out.Paths == nil {
		out.Paths = []string{}
	}
	return out
}
