// Package output renders reports. It consumes only whitelisted report fields.
package output

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"

	"hostrecon/internal/model"
)

// Normalize ensures arrays serialize as [] rather than null.
func Normalize(r model.Report) model.Report {
	if r.Software == nil {
		r.Software = []model.SoftwareInstance{}
	}
	if r.Environment == nil {
		r.Environment = []model.EnvVariable{}
	}
	if r.Unassociated == nil {
		r.Unassociated = []model.ConfigFile{}
	}
	if r.Excluded == nil {
		r.Excluded = []model.ExcludedPath{}
	}
	if r.SensitiveFindings == nil {
		r.SensitiveFindings = []model.SensitiveFinding{}
	}
	if r.Coverage.Collectors == nil {
		r.Coverage.Collectors = []model.CollectorStatus{}
	}
	if r.Coverage.LimitsHit == nil {
		r.Coverage.LimitsHit = []string{}
	}
	if r.Coverage.Warnings == nil {
		r.Coverage.Warnings = []string{}
	}
	for i := range r.Software {
		if r.Software[i].ServiceNames == nil {
			r.Software[i].ServiceNames = []string{}
		}
		if r.Software[i].PackageNames == nil {
			r.Software[i].PackageNames = []string{}
		}
		if r.Software[i].ConfigFiles == nil {
			r.Software[i].ConfigFiles = []model.ConfigFile{}
		}
		if r.Software[i].Environment == nil {
			r.Software[i].Environment = []model.EnvVariable{}
		}
		for j := range r.Software[i].ConfigFiles {
			if r.Software[i].ConfigFiles[j].Evidence == nil {
				r.Software[i].ConfigFiles[j].Evidence = []model.Evidence{}
			}
		}
	}
	for i := range r.Unassociated {
		if r.Unassociated[i].Evidence == nil {
			r.Unassociated[i].Evidence = []model.Evidence{}
		}
	}
	return r
}

type streamWriter struct {
	w   *bufio.Writer
	err error
}

func (s *streamWriter) raw(text string) {
	if s.err != nil {
		return
	}
	_, s.err = s.w.WriteString(text)
}

func (s *streamWriter) value(v any) {
	if s.err != nil {
		return
	}
	data, err := json.Marshal(v)
	if err != nil {
		s.err = err
		return
	}
	_, s.err = s.w.Write(data)
}

func (s *streamWriter) array(name string, count int, each func(int) any) {
	s.raw(`,` + quote(name) + `:[`)
	for i := 0; i < count; i++ {
		if i > 0 {
			s.raw(",")
		}
		s.value(each(i))
	}
	s.raw("]")
}

func quote(s string) string {
	data, _ := json.Marshal(s)
	return string(data)
}

// WriteJSON streams the report instead of materializing the whole document in
// memory. This keeps large unassociated candidate lists within bounded RSS.
func WriteJSON(w io.Writer, report model.Report) error {
	report = Normalize(report)
	bw := bufio.NewWriterSize(w, 64*1024)
	s := &streamWriter{w: bw}
	s.raw("{")
	s.raw(`"schema_version":`)
	s.value(report.SchemaVersion)
	s.raw(`,"tool_version":`)
	s.value(report.ToolVersion)
	s.raw(`,"mode":`)
	s.value(report.Mode)
	s.raw(`,"complete":`)
	s.value(report.Complete)
	s.raw(`,"host":`)
	s.value(report.Host)
	s.array("environment", len(report.Environment), func(i int) any { return report.Environment[i] })
	s.array("software", len(report.Software), func(i int) any { return report.Software[i] })
	s.array("unassociated_configs", len(report.Unassociated), func(i int) any { return report.Unassociated[i] })
	s.array("excluded_paths", len(report.Excluded), func(i int) any { return report.Excluded[i] })
	s.array("sensitive_findings", len(report.SensitiveFindings), func(i int) any { return report.SensitiveFindings[i] })
	s.raw(`,"sensitive_scan":`)
	s.value(report.SensitiveScan)
	s.raw(`,"coverage":`)
	s.value(report.Coverage)
	s.raw("}\n")
	if s.err != nil {
		return s.err
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("flush json: %w", err)
	}
	return nil
}
