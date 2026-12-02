package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

// TestEveryListedFormatRenders: --format help text and validation come from
// Formats and DiffFormats, so every listed format must render, and an
// unknown one must fail naming the valid ones.
func TestEveryListedFormatRenders(t *testing.T) {
	r := fixtureReport(t, "bluebook-small")
	for _, f := range Formats {
		var buf bytes.Buffer
		if err := Render(&buf, r, f, false); err != nil || buf.Len() == 0 {
			t.Errorf("Render(%s): %d bytes, %v", f, buf.Len(), err)
		}
	}
	err := Render(&bytes.Buffer{}, r, "pdf", false)
	if err == nil || !strings.Contains(err.Error(), strings.Join(Formats, ", ")) {
		t.Errorf("Render(pdf) = %v, want an error listing %v", err, Formats)
	}
	d := forgedDiff(t)
	for _, f := range DiffFormats {
		var buf bytes.Buffer
		if err := RenderDiff(&buf, d, f, false); err != nil || buf.Len() == 0 {
			t.Errorf("RenderDiff(%s): %d bytes, %v", f, buf.Len(), err)
		}
	}
	if err := RenderDiff(&bytes.Buffer{}, d, "html", false); err == nil {
		t.Error("RenderDiff(html) succeeded; the diff has no HTML format")
	}
}

func ptr(n int) *int { return &n }

// TestPrincipalChangeText: the one-line summary of a principal change
// names every part that moved, and only those.
func TestPrincipalChangeText(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    PrincipalChange
		want string
	}{
		{"added", PrincipalChange{Change: ChangeAdded, New: &Reach{Devices: 40, Personal: 4, Brake: "none"}},
			"0 -> 40 devices (0 -> 4 personal), brake none"},
		{"removed", PrincipalChange{Change: ChangeRemoved, Old: &Reach{Devices: 40, Brake: "maa"}},
			"40 -> 0 devices"},
		{"brake", PrincipalChange{Change: ChangeChanged, Old: &Reach{Devices: 9, Brake: "maa"}, New: &Reach{Devices: 9, Brake: "none"}},
			"9 -> 9 devices, brake maa -> none"},
		{"second key", PrincipalChange{Change: ChangeChanged, Old: &Reach{Devices: 9, Brake: "maa", SecondKey: "add"},
			New: &Reach{Devices: 12, Brake: "maa", SecondKey: ""}},
			`9 -> 12 devices, second key "add" -> ""`},
	} {
		if got := principalText(tc.c); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestFindingChangeText: a changed finding lists severity and counts that
// moved; a count that was not reported before shows as "-".
func TestFindingChangeText(t *testing.T) {
	c := FindingChange{
		Finding: findings.Finding{Severity: "critical", Devices: ptr(120), Personal: ptr(3)},
		Old:     FindingWas{Severity: "high", Devices: nil, Personal: ptr(3)},
	}
	if got, want := changeText(c), "severity high -> critical, devices - -> 120"; got != want {
		t.Errorf("changeText = %q, want %q", got, want)
	}
	c.Old = FindingWas{Severity: "critical", Devices: ptr(120), Personal: ptr(1)}
	if got, want := changeText(c), "personal 1 -> 3"; got != want {
		t.Errorf("changeText = %q, want %q", got, want)
	}
}

// TestSeverityRank: catalog severities in order; anything else sorts last.
func TestSeverityRank(t *testing.T) {
	if SeverityRank("critical") >= SeverityRank("high") || SeverityRank("high") >= SeverityRank("low") {
		t.Error("severities out of order")
	}
	if SeverityRank("bogus") <= SeverityRank("low") || SeverityRank("") != SeverityRank("bogus") {
		t.Error("unknown severities do not sort last")
	}
}
