package output

import (
	"bufio"
	"fmt"
	"io"
	"sort"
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

	printEnvironment(bw, "Environment", r.Environment)
	hasSoftwareEnv := false
	for _, sw := range r.Software {
		if len(sw.Environment) > 0 {
			hasSoftwareEnv = true
			break
		}
	}
	if hasSoftwareEnv {
		for _, sw := range r.Software {
			if len(sw.Environment) == 0 {
				continue
			}
			printEnvironment(bw, "Environment: "+sw.RuleID, sw.Environment)
		}
	}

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
	}
	if len(r.Unassociated) > 0 {
		fmt.Fprintf(bw, "\nUnassociated configs (%d)\n", len(r.Unassociated))
		for _, c := range r.Unassociated {
			fmt.Fprintf(bw, "  %s status=%s confidence=%d exists=%s readable=%s\n", safeText(c.Path), safeText(c.Status), c.Confidence, boolText(c.Exists), boolText(c.Readable))
		}
	}
	if len(r.Excluded) > 0 {
		fmt.Fprintf(bw, "\nExcluded paths (%d)\n", len(r.Excluded))
		for _, e := range r.Excluded {
			fmt.Fprintf(bw, "  %s (%s)\n", safeText(e.Path), safeText(e.Reason))
		}
	}
	if r.SensitiveScan.Enabled {
		fmt.Fprintf(bw, "\nSensitive findings (%d; files_read=%d)\n", len(r.SensitiveFindings), r.SensitiveScan.FilesRead)
		for _, f := range r.SensitiveFindings {
			note := ""
			if f.Truncated {
				note = " (truncated)"
			}
			if f.Key != "" {
				fmt.Fprintf(bw, "  %s:%d %s key=%s value=%s%s\n", safeText(f.Path), f.Line, safeText(f.Kind), safeText(f.Key), safeText(f.Value), note)
			} else {
				fmt.Fprintf(bw, "  %s:%d %s value=%s%s\n", safeText(f.Path), f.Line, safeText(f.Kind), safeText(f.Value), note)
			}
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

func printEnvironment(w io.Writer, title string, vars []model.EnvVariable) {
	if len(vars) == 0 {
		return
	}
	vars = append([]model.EnvVariable(nil), vars...)
	sort.Slice(vars, func(i, j int) bool {
		if vars[i].Source != vars[j].Source {
			return vars[i].Source < vars[j].Source
		}
		return vars[i].Name < vars[j].Name
	})
	fmt.Fprintf(w, "%s (%d)\n", title, len(vars))
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "  NAME\tVALUE\tSOURCE\tSENSITIVE")
	for _, v := range vars {
		value := "<masked>"
		if v.Value != nil {
			value = safeText(*v.Value)
		}
		if v.Truncated {
			value += " (truncated)"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", safeText(v.Name), value, safeText(v.Source), boolValue(v.Sensitive))
	}
	tw.Flush()
	fmt.Fprintln(w)
}

func boolValue(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
