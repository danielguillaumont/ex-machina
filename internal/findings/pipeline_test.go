package findings

import (
	"path/filepath"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

func TestPipelineSeverity(t *testing.T) {
	snap := fixtureSnapshot(t, filepath.Join(fixturesRoot, "bluebook-small"))
	fs := derive(t, snap, 10)
	for principal, want := range map[string]string{"BlueBook Autopatch": "critical", "BlueBook Packaging": "medium"} {
		f := find(fs, ReachPipeline, principal, "")
		if f == nil || f.Severity != want {
			t.Errorf("%s: EXM-R-011 = %+v, want severity %s", principal, f, want)
		}
	}

	// Raise the threshold so Autopatch has no EXM-R-001: a weak gate is
	// then high.
	if f := find(derive(t, snap, 100.1), ReachPipeline, "BlueBook Autopatch", ""); f == nil || f.Severity != "high" {
		t.Errorf("without EXM-R-001: %+v, want high", f)
	}

	// A snapshot without federated credentials (schema 2) has none.
	snap.FederatedCredentials = nil
	if f := find(derive(t, snap, 10), ReachPipeline, "BlueBook Autopatch", ""); f != nil {
		t.Errorf("no credentials collected: %+v", f)
	}
}

func TestPipelineIgnoresOtherTenantsApps(t *testing.T) {
	snap := fixtureSnapshot(t, filepath.Join(fixturesRoot, "bluebook-small"))
	// Drop Autopatch's registration: the credential belongs to an
	// application object this tenant no longer lists.
	var apps []store.Application
	for _, a := range snap.Applications {
		if a.DisplayName != "BlueBook Autopatch" {
			apps = append(apps, a)
		}
	}
	snap.Applications = apps
	if f := find(derive(t, snap, 10), ReachPipeline, "BlueBook Autopatch", ""); f != nil {
		t.Errorf("finding for an app registered elsewhere: %+v", f)
	}
}
