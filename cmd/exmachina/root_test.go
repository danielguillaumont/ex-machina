package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestVersion(t *testing.T) {
	code, out, _ := runCLI(t, "version")
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}
	if !strings.HasPrefix(out, "exmachina ") {
		t.Errorf("version output = %q, want prefix %q", out, "exmachina ")
	}
}

func TestHelpListsEveryCommand(t *testing.T) {
	code, out, _ := runCLI(t, "--help")
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}
	for _, c := range []string{"auth", "collect", "analyze", "report", "export", "diff", "stryker-test", "fixtures", "version"} {
		if !strings.Contains(out, c) {
			t.Errorf("help output missing command %q", c)
		}
	}
	if !strings.Contains(out, "read-only") {
		t.Errorf("help output should state that Session 1 is read-only")
	}
}

func TestGlobalFlagValidation(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"bad auth", []string{"--auth", "password", "version"}, "--auth"},
		{"zero threshold", []string{"--threshold", "0", "version"}, "--threshold"},
		{"threshold over 100", []string{"--threshold", "101", "version"}, "--threshold"},
		{"bad log level", []string{"--log-level", "loud", "version"}, "--log-level"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, errOut := runCLI(t, tt.args...)
			if code != exitUsage {
				t.Errorf("exit code = %d, want %d", code, exitUsage)
			}
			if !strings.Contains(errOut, tt.want) {
				t.Errorf("stderr = %q, want mention of %q", errOut, tt.want)
			}
		})
	}
}

func TestValidGlobalFlags(t *testing.T) {
	for _, mode := range validAuthModes {
		code, _, errOut := runCLI(t, "--auth", mode, "--threshold", "25", "--log-level", "debug", "--no-color", "version")
		if code != exitOK {
			t.Errorf("--auth %s: exit code = %d, stderr = %q", mode, code, errOut)
		}
	}
}

func TestUnknownCommandIsUsageError(t *testing.T) {
	code, _, _ := runCLI(t, "launch-missiles")
	if code != exitUsage {
		t.Errorf("exit code = %d, want %d", code, exitUsage)
	}
}

func TestArgumentCountIsEnforced(t *testing.T) {
	code, _, _ := runCLI(t, "diff", "only-one.exm.db")
	if code != exitUsage {
		t.Errorf("exit code = %d, want %d", code, exitUsage)
	}
}

func TestCodeFor(t *testing.T) {
	tests := []struct {
		err  error
		want int
	}{
		{nil, exitOK},
		{errors.New("plain"), exitUsage},
		{withCode(exitFindings, nil), exitFindings},
		{withCode(exitPartial, errors.New("collector failed")), exitPartial},
	}
	for _, tt := range tests {
		if got := codeFor(tt.err); got != tt.want {
			t.Errorf("codeFor(%v) = %d, want %d", tt.err, got, tt.want)
		}
	}
}

func TestStubCommandsExplainMilestone(t *testing.T) {
	code, _, errOut := runCLI(t, "diff", "a.exm.db", "b.exm.db")
	if code != exitUsage {
		t.Errorf("exit code = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(errOut, "not implemented yet") {
		t.Errorf("stderr = %q, want a not-implemented message", errOut)
	}
}
