package collect

import (
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

func TestParseAgents(t *testing.T) {
	good := `version: 1
agents:
  - app_id: 11111111-2222-3333-4444-555555555555
    note: Intune MCP server
  - object_id: 66666666-7777-8888-9999-000000000000
  - upn: fleet-bot@contoso.test
`
	a, err := ParseAgents([]byte(good))
	if err != nil || len(a.Agents) != 3 {
		t.Fatalf("good file: %v, %+v", err, a)
	}
	for name, raw := range map[string]string{
		"version 2":       "version: 2\nagents: []\n",
		"unknown key":     "version: 1\nagents:\n  - name: bot\n",
		"no identifier":   "version: 1\nagents:\n  - note: who\n",
		"two identifiers": "version: 1\nagents:\n  - upn: a@b.test\n    object_id: 66666666-7777-8888-9999-000000000000\n",
		"bad app_id":      "version: 1\nagents:\n  - app_id: my-bot\n",
		"bad object_id":   "version: 1\nagents:\n  - object_id: 42\n",
	} {
		if _, err := ParseAgents([]byte(raw)); err == nil {
			t.Errorf("%s: parsed, want an error", name)
		}
	}
}

func TestResolveAgents(t *testing.T) {
	snap := &store.Snapshot{
		ServicePrincipals: []store.ServicePrincipal{
			{ID: "aaaaaaaa-0000-4000-8000-000000000001", AppID: "11111111-2222-3333-4444-555555555555"},
			{ID: "aaaaaaaa-0000-4000-8000-000000000002", AppID: "11111111-2222-3333-4444-666666666666"},
		},
		Users: []store.User{{ID: "bbbbbbbb-0000-4000-8000-000000000001", UserPrincipalName: "fleet-bot@contoso.test"}},
	}
	a := &Agents{Version: 1, Agents: []Agent{
		{AppID: "11111111-2222-3333-4444-555555555555"},
		{ObjectID: "AAAAAAAA-0000-4000-8000-000000000002"},
		{UPN: "Fleet-Bot@contoso.test"},
		{AppID: "11111111-2222-3333-4444-555555555555"}, // duplicate
	}}
	got, err := a.Resolve(snap, "file:agents.yaml")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002", "bbbbbbbb-0000-4000-8000-000000000001"}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i, d := range got {
		if d.PrincipalID != want[i] || d.Source != "file:agents.yaml" {
			t.Errorf("declaration %d = %+v, want %s", i, d, want[i])
		}
	}

	missing := &Agents{Version: 1, Agents: []Agent{{UPN: "gone@contoso.test"}}}
	if _, err := missing.Resolve(snap, "file:agents.yaml"); err == nil || !strings.Contains(err.Error(), "upn gone@contoso.test") {
		t.Errorf("missing agent: err = %v, want one naming the entry", err)
	}
}
