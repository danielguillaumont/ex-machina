package collect

import (
	"reflect"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

const appA = "11111111-2222-3333-4444-555555555555"

func TestParseAndResolveExclusions(t *testing.T) {
	raw := "version: 1\nexclusions:\n" +
		"  - {policy: Wipe needs approval, app_id: " + appA + ", note: patching}\n" +
		"  - {policy: p-app, app_id: " + appA + "}\n" +
		"  - {policy: p-app, app_id: " + appA + "}\n"
	e, err := ParseExclusions([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	policies := []store.MAAPolicy{{ID: "p-wipe", DisplayName: "Wipe needs approval"}, {ID: "p-app", DisplayName: "Apps"}}
	got, err := e.Resolve(policies, "file:maa-exclusions.yaml")
	if err != nil {
		t.Fatal(err)
	}
	want := []store.MAAExclusion{
		{PolicyID: "p-wipe", AppID: appA, Source: "file:maa-exclusions.yaml"},
		{PolicyID: "p-app", AppID: appA, Source: "file:maa-exclusions.yaml"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("resolved %+v, want %+v", got, want)
	}
}

func TestExclusionErrors(t *testing.T) {
	bad := map[string]string{
		"version":       "version: 2\nexclusions: []\n",
		"unknown field": "version: 1\nexclusions:\n  - {policy: p, app_id: " + appA + ", group: g}\n",
		"no policy":     "version: 1\nexclusions:\n  - {app_id: " + appA + "}\n",
		"bad app id":    "version: 1\nexclusions:\n  - {policy: p, app_id: Autopatch}\n",
	}
	for name, raw := range bad {
		if _, err := ParseExclusions([]byte(raw)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	e, err := ParseExclusions([]byte("version: 1\nexclusions:\n  - {policy: Same, app_id: " + appA + "}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Resolve(nil, "x"); err == nil || !strings.Contains(err.Error(), "no access policy") {
		t.Errorf("unknown policy: %v", err)
	}
	twins := []store.MAAPolicy{{ID: "1", DisplayName: "Same"}, {ID: "2", DisplayName: "Same"}}
	if _, err := e.Resolve(twins, "x"); err == nil || !strings.Contains(err.Error(), "use the policy ID") {
		t.Errorf("ambiguous name: %v", err)
	}
}
