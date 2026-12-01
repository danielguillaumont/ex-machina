package bluebook

import (
	"reflect"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/collect"
)

// TestExclusionsRoundTrip renders a fixture's MAA exclusions, parses the
// file with the collector's parser, and resolves it against the rendered
// policies: the result must equal the snapshot oracle.
func TestExclusionsRoundTrip(t *testing.T) {
	spec, err := ParseSpec([]byte(`
name: t
domain: t.test
apps:
  - {key: graph, name: Microsoft Graph, app_id: ` + graphAppID + `, app_roles: [X.Read.All]}
  - {key: patch, name: "Patch: automation", registration: true}
groups:
  - {key: approvers, name: Approvers}
maa_policies:
  - {key: wipe, name: Wipe needs approval, type: deviceWipe, approvers: [approvers]}
maa_exclusions:
  - {policy: wipe, app: patch}
`))
	if err != nil {
		t.Fatal(err)
	}
	tn, err := Resolve(spec)
	if err != nil {
		t.Fatal(err)
	}
	files, err := tn.Render()
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := files[ExclusionsFile]
	if !ok || !strings.HasPrefix(string(raw), "# Generated") {
		t.Fatalf("%s not rendered: %q", ExclusionsFile, raw)
	}
	e, err := collect.ParseExclusions(raw)
	if err != nil {
		t.Fatal(err)
	}
	snap := tn.Snapshot()
	got, err := e.Resolve(snap.MAAPolicies, "file:"+ExclusionsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, snap.MAAExclusions) || len(got) != 1 {
		t.Errorf("collected %+v, oracle %+v", got, snap.MAAExclusions)
	}
	if ExclusionsFile != collect.ExclusionsFile {
		t.Errorf("fixture file %q differs from collect's %q", ExclusionsFile, collect.ExclusionsFile)
	}

	spec.MAAExclusions = []MAAExclusionSpec{{Policy: "wipe", App: "nope"}}
	if _, err := Resolve(spec); err == nil {
		t.Error("an exclusion naming an unknown app resolved")
	}
}
