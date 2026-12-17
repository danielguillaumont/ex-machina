package findings

import (
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/model"
)

func TestRunsOn(t *testing.T) {
	cases := []struct {
		c    model.Capability
		os   string
		want bool
	}{
		{model.CapRunRemediation, "Windows", true},
		{model.CapRunRemediation, "macOS", false},
		{model.CapRunPlatformScript, "windows", true},
		{model.CapRunPlatformScript, "iOS", false},
		{model.CapRunShellScript, "macOS", true},
		{model.CapRunShellScript, "Windows", false},
		{model.CapDeployApp, "iOS", true},
	}
	for _, c := range cases {
		if got := runsOn(c.c, c.os); got != c.want {
			t.Errorf("runsOn(%s, %s) = %v, want %v", c.c, c.os, got, c.want)
		}
	}
}

func TestCodeVerbAndList(t *testing.T) {
	if got := codeVerb([]model.Capability{model.CapRunRemediation, model.CapDeployApp}); got != "run scripts and deploy apps on" {
		t.Errorf("codeVerb = %q", got)
	}
	if got := codeVerb([]model.Capability{model.CapDeployApp}); got != "deploy apps to" {
		t.Errorf("codeVerb = %q", got)
	}
	if got := list([]string{"A", "B", "C"}); got != "A, B and C" {
		t.Errorf("list = %q", got)
	}
}
