package rules

import "testing"

func TestBuiltinRulesLoad(t *testing.T) {
	res, err := LoadBuiltin()
	if err != nil {
		t.Fatalf("LoadBuiltin: %v", err)
	}
	if len(res.Rules) < 30 {
		t.Fatalf("got %d rules, want at least 30", len(res.Rules))
	}
	seen := map[string]bool{}
	for _, r := range res.Rules {
		if seen[r.ID] {
			t.Fatalf("duplicate id %s", r.ID)
		}
		seen[r.ID] = true
		if r.Source != "builtin" {
			t.Fatalf("%s source = %q", r.ID, r.Source)
		}
	}
}
