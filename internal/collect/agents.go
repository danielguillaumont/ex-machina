package collect

import (
	"bytes"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

// AgentsFile is the conventional name of the agent allowlist. In replay
// mode, collect reads it from the fixture directory when present.
const AgentsFile = "agents.yaml"

// Agents lists identities the tenant owner knows are AI agents or agent
// automation (for example an MCP server's service principal), when
// Microsoft Entra Agent ID does not mark them. Each entry names one
// principal by exactly one of app_id, object_id or upn:
//
//	version: 1
//	agents:
//	  - app_id: 11111111-2222-3333-4444-555555555555  # service principal, by application (client) ID
//	    note: Intune MCP server                        # optional
//	  - object_id: 66666666-7777-8888-9999-000000000000 # user or service principal, by object ID
//	  - upn: fleet-bot@contoso.com                      # user, by user principal name
type Agents struct {
	Version int     `yaml:"version"`
	Agents  []Agent `yaml:"agents"`
}

// Agent is one declared agent.
type Agent struct {
	AppID    string `yaml:"app_id,omitempty"`
	ObjectID string `yaml:"object_id,omitempty"`
	UPN      string `yaml:"upn,omitempty"`
	Note     string `yaml:"note,omitempty"`
}

func (a Agent) String() string {
	switch {
	case a.AppID != "":
		return "app_id " + a.AppID
	case a.ObjectID != "":
		return "object_id " + a.ObjectID
	}
	return "upn " + a.UPN
}

// ParseAgents reads an agents file strictly.
func ParseAgents(raw []byte) (*Agents, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var a Agents
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("agents: %w", err)
	}
	if a.Version != 1 {
		return nil, fmt.Errorf("agents: version %d not supported (want 1)", a.Version)
	}
	for i, x := range a.Agents {
		set := 0
		for _, v := range []string{x.AppID, x.ObjectID, x.UPN} {
			if v != "" {
				set++
			}
		}
		if set != 1 {
			return nil, fmt.Errorf("agents: entry %d: set exactly one of app_id, object_id or upn", i+1)
		}
		if x.AppID != "" && !appIDRe.MatchString(x.AppID) {
			return nil, fmt.Errorf("agents: entry %d: app_id %q is not an application (client) ID", i+1, x.AppID)
		}
		if x.ObjectID != "" && !appIDRe.MatchString(x.ObjectID) {
			return nil, fmt.Errorf("agents: entry %d: object_id %q is not an object ID", i+1, x.ObjectID)
		}
	}
	return &a, nil
}

// Resolve matches each entry to a collected user or service principal and
// returns the records to store. source says where the list came from. An
// entry that matches nothing is an error: a silently dropped declaration
// would hide an agent's reach (EXM-R-007).
func (a *Agents) Resolve(snap *store.Snapshot, source string) ([]store.AgentDeclaration, error) {
	var out []store.AgentDeclaration
	seen := map[string]bool{}
	for _, x := range a.Agents {
		var ids []string
		for _, sp := range snap.ServicePrincipals {
			if (x.AppID != "" && strings.EqualFold(sp.AppID, x.AppID)) || (x.ObjectID != "" && strings.EqualFold(sp.ID, x.ObjectID)) {
				ids = append(ids, sp.ID)
			}
		}
		for _, u := range snap.Users {
			if (x.ObjectID != "" && strings.EqualFold(u.ID, x.ObjectID)) || (x.UPN != "" && strings.EqualFold(u.UserPrincipalName, x.UPN)) {
				ids = append(ids, u.ID)
			}
		}
		if len(ids) != 1 {
			return nil, fmt.Errorf("agents: %s matches %d collected users or service principals, want 1; fix or remove the entry", x, len(ids))
		}
		if seen[ids[0]] {
			continue
		}
		seen[ids[0]] = true
		out = append(out, store.AgentDeclaration{PrincipalID: ids[0], Source: source})
	}
	return out, nil
}
