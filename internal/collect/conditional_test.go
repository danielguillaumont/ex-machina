package collect

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

func TestCARecord(t *testing.T) {
	// Field names from conditionalAccessPolicy on Microsoft Learn (v1.0):
	// empty lists and null conditions are not set.
	raw := `{
	  "id": "p1", "displayName": "Require MFA for admins", "state": "enabled",
	  "conditions": {
	    "userRiskLevels": [], "signInRiskLevels": [], "platforms": null,
	    "clientAppTypes": ["all"],
	    "locations": {"@odata.type": "#microsoft.graph.conditionalAccessLocations", "includeLocations": ["All"], "excludeLocations": ["AllTrusted"]},
	    "devices": {"@odata.type": "#microsoft.graph.conditionalAccessDevices"},
	    "applications": {"includeApplications": ["All"], "excludeApplications": [], "includeUserActions": [], "includeAuthenticationContextClassReferences": []},
	    "users": {"includeUsers": [], "excludeUsers": ["u9"], "includeGroups": ["g1"], "excludeGroups": [], "includeRoles": ["r1"], "excludeRoles": [], "includeGuestsOrExternalUsers": null}
	  },
	  "grantControls": {"operator": "OR", "builtInControls": ["mfa"], "authenticationStrength": null}
	}`
	var p caPolicy
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	got, err := caRecord(p)
	if err != nil {
		t.Fatal(err)
	}
	want := store.ConditionalAccessPolicy{
		ID: "p1", DisplayName: "Require MFA for admins", State: "enabled",
		ExcludeUsers: []string{"u9"}, IncludeGroups: []string{"g1"}, IncludeRoles: []string{"r1"},
		IncludeApplications: []string{"All"}, ClientAppTypes: []string{"all"},
		OtherConditions: []string{"locations"},
		Operator:        "OR", BuiltInControls: []string{"mfa"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestCARecordStrengthAndAppFilter(t *testing.T) {
	raw := `{"id": "p2", "state": "enabled", "conditions": {
	    "applications": {"includeApplications": ["All"], "applicationFilter": {"mode": "include", "rule": "x"}},
	    "users": {"includeUsers": ["All"]}, "authenticationFlows": {"transferMethods": "deviceCodeFlow"}},
	  "grantControls": {"operator": "AND", "builtInControls": [], "authenticationStrength": {"id": "s1", "displayName": "Phishing-resistant MFA"}}}`
	var p caPolicy
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	got, err := caRecord(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.AuthStrength != "Phishing-resistant MFA" || got.BuiltInControls != nil {
		t.Errorf("grant = %q %v", got.AuthStrength, got.BuiltInControls)
	}
	if want := []string{"applications.applicationFilter", "authenticationFlows"}; !reflect.DeepEqual(got.OtherConditions, want) {
		t.Errorf("other = %v, want %v", got.OtherConditions, want)
	}
}

func TestCARecordBadUsers(t *testing.T) {
	p := caPolicy{ID: "p3", Conditions: map[string]json.RawMessage{"users": json.RawMessage(`{"includeUsers": "All"}`)}}
	if _, err := caRecord(p); err == nil {
		t.Error("includeUsers as a string accepted")
	}
}
