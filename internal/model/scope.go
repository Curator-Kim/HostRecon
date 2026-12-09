package model

import "time"

// Scope is the single source of truth for execution limits and authorization.
// Collectors must not widen it independently.
type Scope struct {
	Mode            string
	Root            string
	ScanDirs        []string
	Depth           int
	MaxFiles        int
	Workers         int
	Timeout         time.Duration
	IncludePackages bool
	ScanEnabled     bool
	NoHostname      bool
	Targets         []string
	ConfigOnly      bool
	CollectEnv      bool
	HiddenFiles     bool
	AllowSensitive  bool
}

// Budget tracks directory entries and glob expansions against one shared cap.
type Budget struct {
	Max     int
	Used    int
	Hit     bool
	Limited bool
}

// Consume records n units. It returns false when the request would exceed Max.
// A zero Max means no global entry budget (the mode design still applies
// per-pattern caps in the discovery package).
func (b *Budget) Consume(n int) bool {
	if n < 0 {
		n = 0
	}
	if b.Max <= 0 {
		b.Used += n
		return true
	}
	if b.Used+n > b.Max {
		b.Hit = true
		b.Used = b.Max
		return false
	}
	b.Used += n
	return true
}

// Reached reports whether the budget has been exhausted.
func (b *Budget) Reached() bool {
	return b.Max > 0 && b.Used >= b.Max
}
