package watch

import (
	"strings"
	"testing"
	"time"
)

// FuzzReadEvents: event files are untrusted input. Parsing never panics, and
// whatever parses is valid and runs through every rule without error.
func FuzzReadEvents(f *testing.F) {
	f.Add(`{"time":"2026-11-30T10:00:00Z","log":"intune_audit","action":"device.wipe","actor":"a","target":"CANARY-01"}`)
	f.Add(`{"time":"2026-11-30T10:00:00Z","log":"entra_audit","action":"pim.role.activate","actor":"a","props":{"role":"Global Administrator"}}`)
	f.Add("\n\n{}\n")
	params := &Params{Lists: map[string][]string{
		"approver_groups": {"MAA-Approvers"}, "privileged_apps": {"x"}, "destructive_roles": {"Global Administrator"}, "canary_devices": {"CANARY-01"},
	}}
	f.Fuzz(func(t *testing.T, in string) {
		events, err := ReadEvents(strings.NewReader(in))
		if err != nil {
			return
		}
		for _, e := range events {
			if err := e.check(); err != nil {
				t.Fatalf("ReadEvents returned an invalid event: %v", err)
			}
		}
		rules := []Rule{{ID: "EXM-W-900", Log: LogIntuneAudit, Where: []Cond{{Field: "action", Op: OpEquals, Value: "device.wipe"}},
			Threshold: &Threshold{Count: 2, Window: Duration(time.Minute), By: "actor"}}}
		if _, err := Run(rules, params, events); err != nil {
			t.Fatalf("Run: %v", err)
		}
	})
}

// FuzzParseParams: a params file never panics the parser, and an accepted
// file has only valid list names and no empty values.
func FuzzParseParams(f *testing.F) {
	f.Add("lists:\n  canary_devices: [CANARY-01]\n")
	f.Add("lists: {}\n")
	f.Add("lists:\n  canary_devices:\n")
	f.Add("lists:\n  canary_devices: [\"CANARY-01 \"]\n")
	f.Fuzz(func(t *testing.T, in string) {
		p, err := ParseParams([]byte(in))
		if err != nil {
			return
		}
		for name, vals := range p.Lists {
			if !listName.MatchString(name) {
				t.Fatalf("accepted list name %q", name)
			}
			if len(vals) == 0 || strings.HasPrefix(name, "exm_") {
				t.Fatalf("accepted list %s with %d values", name, len(vals))
			}
			for _, v := range vals {
				if v == "" || strings.TrimSpace(v) != v {
					t.Fatalf("accepted value %q in %s", v, name)
				}
			}
		}
	})
}
