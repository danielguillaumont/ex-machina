package report

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// demoSVG is the README's demo image: the terminal output of
//
//	exmachina stryker-test --replay fixtures/bluebook-forged-key
//
// rendered from the same deterministic report as the golden files. It is
// regenerated with `go test ./internal/report -run TestDemoSVG -update`,
// and this test fails when the committed image no longer matches the
// output, so the README never shows a stale run.
var demoSVG = filepath.Join("..", "..", "docs", "img", "stryker-test.svg")

const demoCommand = "$ exmachina stryker-test --replay fixtures/bluebook-forged-key"

func TestDemoSVG(t *testing.T) {
	var b bytes.Buffer
	if err := Terminal(&b, fixtureReport(t, "bluebook-forged-key"), TerminalOptions{Color: true}); err != nil {
		t.Fatal(err)
	}
	// The forged second key and the doomsday list; the full output
	// continues with coverage and every finding.
	out := b.String()
	if i := strings.Index(out, "FOUR EYES COVERAGE"); i > 0 {
		out = out[:strings.LastIndex(out[:i], "\n")+1] // also drops the heading's color code
	}
	lines := append([]string{demoCommand, ""}, strings.Split(strings.TrimRight(out, "\n "), "\n")...)
	lines = append(lines, "", "... Four Eyes coverage and all 41 findings follow; exmachina-report.html has the rest.")
	got := renderSVG(lines)
	if *update {
		if err := os.WriteFile(demoSVG, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(demoSVG)
	if err != nil {
		t.Fatalf("%v (run: go test ./internal/report -run TestDemoSVG -update)", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got) {
		t.Error("docs/img/stryker-test.svg is out of date; run: go test ./internal/report -run TestDemoSVG -update")
	}
}

// Terminal colors (GitHub dark palette), keyed by the SGR codes the
// terminal renderer uses.
var svgColors = map[string]string{"31": "#ff7b72", "32": "#3fb950", "33": "#d29922", "36": "#39c5cf"}

const (
	svgFg       = "#e6edf3"
	svgBg       = "#0d1117"
	svgCharW    = 8.4 // advance of a 14px monospace character
	svgLineH    = 18
	svgPad      = 16
	svgTitleBar = 28
)

// renderSVG draws ANSI-colored lines as a terminal window. Only the SGR
// codes the terminal renderer emits are understood: 0, 1, 31, 32, 33, 36.
func renderSVG(lines []string) []byte {
	cols := 0
	for _, l := range lines {
		cols = max(cols, len([]rune(stripANSI(l))))
	}
	w := int(float64(cols)*svgCharW) + 2*svgPad
	h := svgTitleBar + svgPad + len(lines)*svgLineH + svgPad
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img" aria-labelledby="t d">`+"\n", w, h, w, h)
	b.WriteString(`<title id="t">exmachina stryker-test on the BlueBook forged-key fixture</title>` + "\n")
	b.WriteString(`<desc id="d">Terminal output: two principals can wipe devices and forge the Multi Admin Approval second key; the doomsday list ranks BlueBook Autopatch first with 100 of 100 devices and no brake.</desc>` + "\n")
	fmt.Fprintf(&b, `<rect width="%d" height="%d" rx="8" fill="%s"/>`+"\n", w, h, svgBg)
	for i, c := range []string{"#ff5f56", "#ffbd2e", "#27c93f"} {
		fmt.Fprintf(&b, `<circle cx="%d" cy="14" r="5" fill="%s"/>`+"\n", 18+i*16, c)
	}
	fmt.Fprintf(&b, `<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace" font-size="14" fill="%s" style="white-space:pre">`+"\n", svgFg)
	for i, l := range lines {
		y := svgTitleBar + svgPad + i*svgLineH + 12
		fmt.Fprintf(&b, `<text x="%d" y="%d" xml:space="preserve">%s</text>`+"\n", svgPad, y, ansiToTspans(l))
	}
	b.WriteString("</g>\n</svg>\n")
	return []byte(b.String())
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			for i < len(s) && s[i] != 'm' {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func ansiToTspans(s string) string {
	var b strings.Builder
	bold, color := false, ""
	var run strings.Builder
	flush := func() {
		if run.Len() == 0 {
			return
		}
		text := xmlEscape(run.String())
		run.Reset()
		if !bold && color == "" {
			b.WriteString(text)
			return
		}
		b.WriteString("<tspan")
		if color != "" {
			fmt.Fprintf(&b, ` fill="%s"`, color)
		}
		if bold {
			b.WriteString(` font-weight="bold"`)
		}
		b.WriteString(">" + text + "</tspan>")
	}
	for i := 0; i < len(s); i++ {
		if s[i] != 0x1b {
			run.WriteByte(s[i])
			continue
		}
		end := strings.IndexByte(s[i:], 'm')
		if end < 0 {
			break
		}
		flush()
		for _, code := range strings.Split(strings.TrimPrefix(s[i:i+end], "\x1b["), ";") {
			switch code {
			case "0", "":
				bold, color = false, ""
			case "1":
				bold = true
			default:
				color = svgColors[code]
			}
		}
		i += end
	}
	flush()
	return b.String()
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// TestTerminalFitsWidth: the terminal report is laid out for 100 columns
// (the README image depends on it), so no line may be longer.
func TestTerminalFitsWidth(t *testing.T) {
	for _, name := range fixtureNames(t) {
		var b bytes.Buffer
		if err := Terminal(&b, fixtureReport(t, name), TerminalOptions{Hint: "hint line"}); err != nil {
			t.Fatal(err)
		}
		checkWidth(t, name, b.String())
	}
	var d bytes.Buffer
	if err := DiffTerminal(&d, forgedDiff(t), false); err != nil {
		t.Fatal(err)
	}
	checkWidth(t, "diff", d.String())
}

func checkWidth(t *testing.T, name, out string) {
	t.Helper()
	for i, l := range strings.Split(out, "\n") {
		if n := len([]rune(l)); n > width {
			t.Errorf("%s line %d has %d columns: %q", name, i+1, n, l)
		}
	}
}
