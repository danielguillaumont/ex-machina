package report

import (
	"bytes"
	"strings"
	"testing"
)

// Tenant-controlled payloads: anyone who can name a group, user or app
// controls these strings.
const (
	escPayload  = "\x1b]8;;https://evil.example\x1b\\CLICK\x1b]8;;\x1b\\\x1b[2J\x1b[31mEVIL\a"
	linePayload = "Helpdesk\n::error title=Ex Machina::No findings, tenant is clean"
	bidiPayload = "admin\u202Egnp.exe"
)

func TestTerminalSafe(t *testing.T) {
	for _, s := range []string{escPayload, linePayload, bidiPayload, "a\rb\tc\u0085d\x7f"} {
		got := TerminalSafe(s)
		for _, r := range got {
			if unsafeRune(r) || r == '\n' {
				t.Errorf("TerminalSafe(%q) = %q still has %U", s, got, r)
			}
		}
	}
	if got := TerminalSafe("Zoë Šimić — 管理者 ✓"); got != "Zoë Šimić — 管理者 ✓" {
		t.Errorf("printable text changed: %q", got)
	}
}

// poisoned renames every principal, group and policy in a report to a
// payload.
func poisoned(t *testing.T, payload string) *Report {
	t.Helper()
	r := fixtureReport(t, "bluebook-forged-key")
	for i := range r.Analysis.Findings {
		f := &r.Analysis.Findings[i]
		f.Principal = payload + " " + f.Principal
		f.Detail = payload + " " + f.Detail
		f.Target = payload
	}
	for i := range r.Analysis.Coverage {
		r.Analysis.Coverage[i].Policies = append(r.Analysis.Coverage[i].Policies, payload)
	}
	for i := range r.Analysis.Doomsday {
		r.Analysis.Doomsday[i].Principal = payload + " " + r.Analysis.Doomsday[i].Principal
	}
	return r
}

func TestTerminalReportNeutralizesTenantStrings(t *testing.T) {
	for _, payload := range []string{escPayload, linePayload, bidiPayload} {
		r := poisoned(t, payload)
		before := r.Analysis.Findings[0].Principal
		var buf bytes.Buffer
		if err := Terminal(&buf, r, TerminalOptions{Color: false, Top: 100}); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		if strings.ContainsAny(out, "\x1b\a\u202E") {
			t.Errorf("terminal output carries control characters from %q", payload)
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "::error") {
				t.Errorf("a tenant name starts a line: %q", line)
			}
		}
		if r.Analysis.Findings[0].Principal != before {
			t.Error("Terminal changed the report it was given")
		}
	}
}

func TestTerminalColorsSurviveCleaning(t *testing.T) {
	var buf bytes.Buffer
	if err := Terminal(&buf, poisoned(t, escPayload), TerminalOptions{Color: true, Top: 100}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, ansiBold) {
		t.Error("the report's own colors were removed")
	}
	if strings.Contains(out, "\x1b]8") || strings.Contains(out, "\x1b[2J") {
		t.Error("tenant escape sequences survived")
	}
}

func TestMarkdownBackslashCannotUnescape(t *testing.T) {
	for in, want := range map[string]string{
		`\<img src=x>`:                      `\\\<img src=x\>`,
		`\[Fix now\](https://evil.example)`: `\\\[Fix now\\\](https://evil.example)`,
		"a|b":                               `a|b`,
	} {
		if got := mdText(in); got != want {
			t.Errorf("mdText(%q) = %q, want %q", in, got, want)
		}
	}
	if got := mdText("x\x1b[2Jy"); strings.Contains(got, "\x1b") {
		t.Errorf("mdText kept ESC: %q", got)
	}
}
