package collector

import (
	"encoding/csv"
	"sort"
	"strings"
)

// parseWindowsServices extracts SERVICE_NAME values from sc.exe output.
func parseWindowsServices(out []byte) []string {
	seen := map[string]bool{}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToUpper(line), "SERVICE_NAME:") {
			continue
		}
		name := strings.TrimSpace(line[len("SERVICE_NAME:"):])
		key := strings.ToLower(name)
		if name == "" || seen[key] {
			continue
		}
		seen[key] = true
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// parseWindowsTasklist extracts unique image names from tasklist CSV output.
func parseWindowsTasklist(out []byte) ([]Process, error) {
	reader := csv.NewReader(strings.NewReader(string(out)))
	records, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var processes []Process
	for _, record := range records {
		if len(record) < 2 {
			continue
		}
		name := strings.TrimSpace(record[0])
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		processes = append(processes, Process{Name: name})
	}
	sort.Slice(processes, func(i, j int) bool {
		return strings.ToLower(processes[i].Name) < strings.ToLower(processes[j].Name)
	})
	return processes, nil
}
