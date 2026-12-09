// Package collector defines collector contracts and metadata-only evidence.
package collector

import (
	"context"
	"io"
	"os/exec"

	"hostrecon/internal/model"
)

// Runner executes one fixed local executable with independent arguments. It is
// never used with a shell and never returns command output in reports.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner is the production runner with stderr discarded.
type ExecRunner struct{}

// Run executes a local command. Callers must provide fixed commands and args.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stderr = io.Discard
	return cmd.Output()
}

// ServicesOptions scopes local service/process metadata collection.
type ServicesOptions struct {
	Root         string
	Runner       Runner
	Systemctl    bool
	MaxProcesses int
}

// ServiceEvidence contains running unit names and deduplicated process
// identity. No command line or environment is captured.
type ServiceEvidence struct {
	RunningUnits       []string
	Processes          []Process
	Warnings           []string
	SystemdAvailable   bool
	ProcessesAvailable bool
}

// Process is a metadata-only process identity.
type Process struct {
	Name       string
	Executable string
}

// Package is installed package metadata plus registered conffile paths for
// packages that match the loaded rule set.
type Package struct {
	Name      string
	Version   string
	Source    string
	Conffiles []string
}

// PackageEvidence is package collector output.
type PackageEvidence struct {
	Packages  []Package
	Warnings  []string
	Manager   string
	Available bool
}

// HostEvidence is basic platform identity.
type HostEvidence struct {
	Host     model.HostInfo
	Warnings []string
}

// EnvEvidence is environment metadata collected under an explicit opt-in.
type EnvEvidence struct {
	Variables []EnvVariable
	Warnings  []string
	Available bool
}

// EnvVariable is one environment variable with an optional redacted value.
// Name is always preserved; Value is nil for sensitive variables unless reveal
// was explicitly enabled.
type EnvVariable struct {
	Name      string
	Value     *string
	Source    string
	Sensitive bool
	Truncated bool
}
