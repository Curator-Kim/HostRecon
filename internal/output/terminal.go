package output

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"hostrecon/internal/model"
)

// WriteTerminal renders a grouped human-readable report.
func WriteTerminal(w io.Writer, r model.Report) error {
	r = Normalize(r)
	bw := bufio.NewWriter(w)
	defer bw.Flush()
	status := "COMPLETE"
	if !r.Complete {
		status = "PARTIAL"
	}
	fmt.Fprintf(bw, "HostRecon %s  mode=%s  %s\n", safeText(r.ToolVersion), safeText(r.Mode), status)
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

	fmt.Fprintf(bw, "Software (%d)\n", len(r.Software))
	if len(r.Software) == 0 {
		fmt.Fprintln(bw, "  (no matching software instances in the selected scope)")
	}
	for _, sw := range r.Software {
		fmt.Fprintf(bw, "  [%s] %s (%s) runtime=%s\n", safeText(sw.RuleID), safeText(sw.Name), safeText(sw.Category), safeText(sw.RuntimeStatus))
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
		for _, c := range sw.ConfigFiles {
			if len(c.Evidence) == 0 {
				continue
			}
			parts := make([]string, 0, len(c.Evidence))
			for _, e := range c.Evidence {
				parts = append(parts, evidenceText(e))
			}
			fmt.Fprintf(bw, "      evidence %s: %s\n", safeText(c.Path), safeText(strings.Join(parts, "; ")))
		}
	}
	if len(r.Unassociated) > 0 {
		fmt.Fprintf(bw, "\nUnassociated configs (%d)\n", len(r.Unassociated))
		for _, c := range r.Unassociated {
			fmt.Fprintf(bw, "  %s status=%s confidence=%d exists=%s readable=%s\n", safeText(c.Path), safeText(c.Status), c.Confidence, boolText(c.Exists), boolText(c.Readable))
		}
	}
	fmt.Fprintln(bw, "\nCoverage")
	for _, c := range r.Coverage.Collectors {
		if c.Reason != "" {
			fmt.Fprintf(bw, "  %s: %s (%s)\n", safeText(c.Name), safeText(c.Status), safeText(c.Reason))
		} else {
			fmt.Fprintf(bw, "  %s: %s\n", safeText(c.Name), safeText(c.Status))
		}
	}
	if len(r.Coverage.LimitsHit) > 0 {
		fmt.Fprintf(bw, "  limits: %s\n", safeText(strings.Join(r.Coverage.LimitsHit, ", ")))
	}
	if len(r.Coverage.Warnings) > 0 {
		fmt.Fprintln(bw, "  warnings:")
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

func evidenceText(e model.Evidence) string {
	parts := []string{e.Type}
	if e.RuleID != "" {
		parts = append(parts, "rule="+e.RuleID)
	}
	if e.Source != "" {
		parts = append(parts, "source="+e.Source)
	}
	if e.Note != "" {
		parts = append(parts, "note="+e.Note)
	}
	return strings.Join(parts, ",")
}
