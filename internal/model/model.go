// Package model contains the stable, field-whitelisted report model.
package model

const (
	// SchemaVersion is the JSON report schema version.
	SchemaVersion = "1.1"
	// ToolVersion is the HostRecon release version.
	ToolVersion = "0.2.0"
)

// Execution modes.
const (
	ModeQuick    = "quick"
	ModeStandard = "standard"
	ModeDeep     = "deep"
)

// Runtime status values for a software instance.
const (
	RuntimeRunning   = "running"
	RuntimeInstalled = "installed"
	RuntimeStopped   = "stopped"
	RuntimeUnknown   = "unknown"
)

// Configuration discovery status values.
const (
	StatusActive     = "active"
	StatusReferenced = "referenced"
	StatusInstalled  = "installed"
	StatusCandidate  = "candidate"
	StatusUnknown    = "unknown"
)

// Evidence type values. These identify why a path was considered without
// carrying raw command lines or configuration contents.
const (
	EvidenceDefaultRule      = "default_rule"
	EvidenceConfigPattern    = "config_pattern"
	EvidencePackageConffile  = "package_conffile"
	EvidencePackageInstalled = "package_installed"
	EvidenceServiceUnit      = "service_unit"
	EvidenceProcess          = "process"
	EvidenceDirectoryScan    = "directory_scan"
)

// Collector status values.
const (
	CollectorCompleted = "completed"
	CollectorSkipped   = "skipped"
	CollectorDegraded  = "degraded"
	CollectorFailed    = "failed"
)

// Report is the JSON 1.1 report contract.
type Report struct {
	SchemaVersion     string             `json:"schema_version"`
	ToolVersion       string             `json:"tool_version"`
	Mode              string             `json:"mode"`
	Complete          bool               `json:"complete"`
	Host              HostInfo           `json:"host"`
	Environment       []EnvVariable      `json:"environment"`
	Software          []SoftwareInstance `json:"software"`
	Unassociated      []ConfigFile       `json:"unassociated_configs"`
	Excluded          []ExcludedPath     `json:"excluded_paths"`
	SensitiveFindings []SensitiveFinding `json:"sensitive_findings"`
	SensitiveScan     SensitiveScan      `json:"sensitive_scan"`
	Coverage          Coverage           `json:"coverage"`
}

// HostInfo contains only basic identity and platform metadata.
type HostInfo struct {
	OS                  string `json:"os"`
	Distribution        string `json:"distribution,omitempty"`
	DistributionVersion string `json:"distribution_version,omitempty"`
	Kernel              string `json:"kernel,omitempty"`
	Architecture        string `json:"architecture"`
	Hostname            string `json:"hostname,omitempty"`
}

// SoftwareInstance is one rule-backed software identity. Different rules stay
// distinct even when they share a conventional path.
type SoftwareInstance struct {
	InstanceID    string        `json:"instance_id"`
	RuleID        string        `json:"rule_id"`
	Name          string        `json:"name"`
	Category      string        `json:"category"`
	Version       *string       `json:"version"`
	RuntimeStatus string        `json:"runtime_status"`
	Executable    *string       `json:"executable"`
	ServiceNames  []string      `json:"service_names"`
	PackageNames  []string      `json:"package_names"`
	ConfigFiles   []ConfigFile  `json:"config_files"`
	Environment   []EnvVariable `json:"environment"`
	Warnings      []string      `json:"warnings,omitempty"`
}

// ConfigFile describes a path candidate. Exists and Readable are nullable
// because an unprivileged process may be unable to determine them.
type ConfigFile struct {
	Path           string     `json:"path"`
	NormalizedPath string     `json:"normalized_path"`
	Exists         *bool      `json:"exists"`
	Readable       *bool      `json:"readable"`
	Permissions    *string    `json:"permissions"`
	CheckStatus    string     `json:"check_status"`
	Status         string     `json:"status"`
	Confidence     int        `json:"confidence"`
	Evidence       []Evidence `json:"evidence"`
}

// EnvVariable is one environment variable collected from the HostRecon process
// or a rule-matched service process. Value is nil when redacted.
type EnvVariable struct {
	Name      string  `json:"name"`
	Value     *string `json:"value"`
	Source    string  `json:"source"`
	Sensitive bool    `json:"sensitive"`
	Truncated bool    `json:"truncated"`
}

// ExcludedPath records a path skipped by scanner policy and why. Only paths
// under explicit --scan-dir roots are listed.
type ExcludedPath struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// SensitiveFinding is one explicitly requested secret-like value extracted from
// a discovered configuration file. Content is read only with --allow-sensitive.
type SensitiveFinding struct {
	Path      string `json:"path"`
	Line      int    `json:"line"`
	Kind      string `json:"kind"`
	Key       string `json:"key,omitempty"`
	Value     string `json:"value"`
	Truncated bool   `json:"truncated"`
}

// SensitiveScan reports bounded, opt-in configuration content extraction.
type SensitiveScan struct {
	Enabled      bool `json:"enabled"`
	FilesScanned int  `json:"files_scanned"`
	FilesRead    int  `json:"files_read"`
	Findings     int  `json:"findings"`
	Truncated    bool `json:"truncated"`
	LimitReached bool `json:"limit_reached"`
}

// Evidence is a small, explainable reason for a path or software association.
type Evidence struct {
	Type   string `json:"type"`
	RuleID string `json:"rule_id,omitempty"`
	Source string `json:"source,omitempty"`
	Note   string `json:"note,omitempty"`
}

// Coverage records actual scope and degradation. It does not claim complete
// host coverage.
type Coverage struct {
	Collectors []CollectorStatus `json:"collectors"`
	LimitsHit  []string          `json:"limits_hit"`
	Warnings   []string          `json:"warnings"`
}

// CollectorStatus is a module-level execution outcome.
type CollectorStatus struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// ConfigOnly returns a copy containing only software/configuration identity
// and coverage fields. Runtime status is retained because it qualifies paths.
func (r Report) ConfigOnly() Report {
	out := r
	out.Host = HostInfo{
		OS:           r.Host.OS,
		Distribution: r.Host.Distribution,
		Architecture: r.Host.Architecture,
	}
	out.Software = make([]SoftwareInstance, 0, len(r.Software))
	for _, sw := range r.Software {
		cp := sw
		cp.Executable = nil
		cp.ServiceNames = []string{}
		cp.PackageNames = []string{}
		cp.ConfigFiles = cloneConfigs(sw.ConfigFiles)
		cp.Environment = []EnvVariable{}
		out.Software = append(out.Software, cp)
	}
	out.Unassociated = cloneConfigs(r.Unassociated)
	out.Excluded = append([]ExcludedPath(nil), r.Excluded...)
	out.Environment = []EnvVariable{}
	out.SensitiveFindings = append([]SensitiveFinding(nil), r.SensitiveFindings...)
	return out
}

func cloneConfigs(in []ConfigFile) []ConfigFile {
	if in == nil {
		return []ConfigFile{}
	}
	out := make([]ConfigFile, len(in))
	copy(out, in)
	for i := range out {
		out[i].Evidence = append([]Evidence(nil), in[i].Evidence...)
	}
	return out
}
