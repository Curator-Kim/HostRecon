package output

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"hostrecon/internal/model"
)

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiRed    = "\x1b[31m"
	ansiBright = "\x1b[91m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
	ansiGray   = "\x1b[90m"
)

// TerminalOptions controls presentation only.
type TerminalOptions struct {
	Color bool
}

type palette struct{ enabled bool }

func (p palette) wrap(code, s string) string {
	if !p.enabled {
		return s
	}
	return code + s + ansiReset
}

func (p palette) header(s string) string    { return p.wrap(ansiBold+ansiCyan, s) }
func (p palette) sensitive(s string) string { return p.wrap(ansiBold+ansiBright, s) }
func (p palette) dim(s string) string       { return p.wrap(ansiGray, s) }
func (p palette) warn(s string) string      { return p.wrap(ansiYellow, s) }
func (p palette) failed(s string) string    { return p.wrap(ansiBold+ansiRed, s) }

func (p palette) status(s string) string {
	switch s {
	case "completed", "running", "active":
		return p.wrap(ansiGreen, s)
	case "degraded", "installed", "candidate", "unknown", "skipped":
		return p.wrap(ansiYellow, s)
	case "failed":
		return p.wrap(ansiBold+ansiRed, s)
	default:
		return s
	}
}

// IsTerminal reports whether w is a character device, used for --color=auto.
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// WriteTerminal renders a grouped human-readable report without color.
func WriteTerminal(w io.Writer, r model.Report) error {
	return WriteTerminalWithOptions(w, r, TerminalOptions{})
}

// WriteTerminalWithOptions renders the terminal report with optional ANSI
// color. Sensitive environment lines and findings are highlighted.
func WriteTerminalWithOptions(w io.Writer, r model.Report, opts TerminalOptions) error {
	r = Normalize(r)
	p := palette{enabled: opts.Color}
	bw := bufio.NewWriter(w)
	defer bw.Flush()

	status := "COMPLETE"
	if !r.Complete {
		status = "PARTIAL"
	}
	fmt.Fprintf(bw, "%s  mode=%s  %s\n",
		p.header("HostRecon "+safeText(r.ToolVersion)), safeText(r.Mode), p.status(status))
	host := safeText(r.Host.OS)
	if r.Host.Distribution != "" {
		host += " " + safeText(r.Host.Distribution)
	}
	if r.Host.DistributionVersion != "" {
		host += " " + safeText(r.Host.DistributionVersion)
	}
	host += " " + r.Host.Architecture
	if r.Host.Kernel != "" {
		host += " kernel=" + safeText(r.Host.Kernel)
	}
	if r.Host.Hostname != "" {
		host += " host=" + safeText(r.Host.Hostname)
	}
	fmt.Fprintf(bw, "Host: %s\n\n", host)

	printEnvironment(bw, "Sensitive environment", r.Environment, p)
	for _, sw := range r.Software {
		printEnvironment(bw, "Sensitive environment: "+sw.RuleID, sw.Environment, p)
	}

	fmt.Fprintf(bw, "%s (%d)\n", p.header("Software"), len(r.Software))
	if len(r.Software) == 0 {
		fmt.Fprintln(bw, "  (no matching software instances in the selected scope)")
	}
	for _, sw := range r.Software {
		fmt.Fprintf(bw, "  [%s] %s (%s) runtime=%s\n",
			p.header(safeText(sw.RuleID)), safeText(sw.Name), safeText(sw.Category), p.status(safeText(sw.RuntimeStatus)))
		if sw.Version != nil {
			fmt.Fprintf(bw, "    version: %s\n", safeText(*sw.Version))
		}
		if sw.Executable != nil {
			fmt.Fprintf(bw, "    executable: %s\n", safeText(*sw.Executable))
		}
		if len(sw.ServiceNames) > 0 {
			fmt.Fprintf(bw, "    services: %s\n", safeText(strings.Join(sw.ServiceNames, ", ")))
		}
		if len(sw.PackageNames) > 0 {
			fmt.Fprintf(bw, "    packages: %s\n", safeText(strings.Join(sw.PackageNames, ", ")))
		}
		if len(sw.ConfigFiles) == 0 {
			fmt.Fprintln(bw, "    configs: (none discovered)")
			continue
		}
		fmt.Fprintln(bw, "    configs:")
		tw := tabwriter.NewWriter(bw, 2, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "      PATH\tSTATUS\tCONF\tEXISTS\tREADABLE\tPERMS\tCHECK")
		for _, c := range sw.ConfigFiles {
			fmt.Fprintf(tw, "      %s\t%s\t%d\t%s\t%s\t%s\t%s\n",
				safeText(c.Path), safeText(c.Status), c.Confidence, boolText(c.Exists), boolText(c.Readable), safeText(ptrText(c.Permissions)), safeText(c.CheckStatus))
		}
		tw.Flush()
	}
	if len(r.Unassociated) > 0 {
		fmt.Fprintf(bw, "\n%s (%d)\n", p.header("Unassociated configs"), len(r.Unassociated))
		for _, c := range r.Unassociated {
			fmt.Fprintf(bw, "  %s status=%s confidence=%d exists=%s readable=%s\n",
				safeText(c.Path), p.status(safeText(c.Status)), c.Confidence, boolText(c.Exists), boolText(c.Readable))
		}
	}
	if len(r.Excluded) > 0 {
		fmt.Fprintf(bw, "\n%s (%d)\n", p.header("Excluded paths"), len(r.Excluded))
		for _, e := range r.Excluded {
			fmt.Fprintf(bw, "  %s (%s)\n", p.dim(safeText(e.Path)), safeText(e.Reason))
		}
	}
	if r.SensitiveScan.Enabled {
		fmt.Fprintf(bw, "\n%s (%d; files_read=%d)\n",
			p.header("Sensitive findings"), len(r.SensitiveFindings), r.SensitiveScan.FilesRead)
		for _, f := range r.SensitiveFindings {
			note := ""
			if f.Truncated {
				note = " (truncated)"
			}
			if f.Key != "" {
				fmt.Fprintf(bw, "  %s:%d %s %s=%s%s\n",
					p.warn(safeText(f.Path)), f.Line, safeText(f.Kind),
					p.sensitive(safeText(f.Key)), p.sensitive(safeText(f.Value)), note)
			} else {
				fmt.Fprintf(bw, "  %s:%d %s value=%s%s\n",
					p.warn(safeText(f.Path)), f.Line, safeText(f.Kind), p.sensitive(safeText(f.Value)), note)
			}
		}
	}
	fmt.Fprintf(bw, "\n%s\n", p.header("Coverage"))
	for _, c := range r.Coverage.Collectors {
		if c.Reason != "" {
			fmt.Fprintf(bw, "  %s: %s (%s)\n", safeText(c.Name), p.status(safeText(c.Status)), safeText(c.Reason))
		} else {
			fmt.Fprintf(bw, "  %s: %s\n", safeText(c.Name), p.status(safeText(c.Status)))
		}
	}
	if len(r.Coverage.LimitsHit) > 0 {
		fmt.Fprintf(bw, "  %s: %s\n", p.warn("limits"), safeText(strings.Join(r.Coverage.LimitsHit, ", ")))
	}
	if len(r.Coverage.Warnings) > 0 {
		fmt.Fprintf(bw, "  %s:\n", p.warn("warnings"))
		for _, warning := range r.Coverage.Warnings {
			fmt.Fprintf(bw, "    - %s\n", safeText(warning))
		}
	}
	return nil
}

func safeText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

func boolText(v *bool) string {
	if v == nil {
		return "unknown"
	}
	if *v {
		return "true"
	}
	return "false"
}

func ptrText(v *string) string {
	if v == nil {
		return "-"
	}
	return *v
}

func printEnvironment(w io.Writer, title string, vars []model.EnvVariable, p palette) {
	sensitive := make([]model.EnvVariable, 0, len(vars))
	for _, v := range vars {
		if v.Sensitive {
			sensitive = append(sensitive, v)
		}
	}
	if len(sensitive) == 0 {
		return
	}
	sort.Slice(sensitive, func(i, j int) bool {
		if sensitive[i].Source != sensitive[j].Source {
			return sensitive[i].Source < sensitive[j].Source
		}
		return sensitive[i].Name < sensitive[j].Name
	})
	fmt.Fprintf(w, "%s (%d)\n", p.header(title), len(sensitive))
	for _, v := range sensitive {
		value := "<masked>"
		if v.Value != nil {
			value = safeText(*v.Value)
		}
		if v.Truncated {
			value += " (truncated)"
		}
		fmt.Fprintf(w, "  %s = %s  [%s]\n",
			p.sensitive(safeText(v.Name)), p.sensitive(value), safeText(v.Source))
	}
	fmt.Fprintln(w)
}
