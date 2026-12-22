package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// SchemaVersion changes whenever a table or column changes. A table added in
// a later version carries a `since` tag, so older snapshots still open: the
// table reads as empty and the hash is computed as it was when sealed.
// Snapshots from a newer version, or with a changed column, are refused
// rather than misread.
//
// Version 2 added conditional_access_policies (ADR-024). Version 3 added
// federated_credentials (ADR-028). Version 4 added pim_role_policies
// (ADR-029). Version 5 added sign_in_activity (ADR-030). Version 6 added
// entra_role_permissions (ADR-032). Version 7 added
// maa_approval_requests (ADR-033).
const SchemaVersion = 8

// MinSchemaVersion is the oldest snapshot version this build reads.
const MinSchemaVersion = 1

// Snapshot is the full content of a .exm.db file, in memory. Its fields are
// the schema: each field tagged `table:"name"` becomes one table, in field
// order, with columns from the record type's `db` tags.
type Snapshot struct {
	Users                 []User                    `table:"users"`
	Groups                []Group                   `table:"groups"`
	GroupMembers          []GroupMember             `table:"group_members"`
	Owners                []Owner                   `table:"owners"`
	ServicePrincipals     []ServicePrincipal        `table:"service_principals"`
	Applications          []Application             `table:"applications"`
	AppRoles              []AppRole                 `table:"app_roles"`
	AppRoleAssignments    []AppRoleAssignment       `table:"app_role_assignments"`
	OAuth2Grants          []OAuth2Grant             `table:"oauth2_grants"`
	EntraRoleDefinitions  []EntraRoleDefinition     `table:"entra_role_definitions"`
	EntraRoleAssignments  []EntraRoleAssignment     `table:"entra_role_assignments"`
	IntuneRoleDefinitions []IntuneRoleDefinition    `table:"intune_role_definitions"`
	IntuneRoleAssignments []IntuneRoleAssignment    `table:"intune_role_assignments"`
	ScopeTags             []ScopeTag                `table:"scope_tags"`
	ManagedDevices        []ManagedDevice           `table:"managed_devices"`
	EntraDevices          []EntraDevice             `table:"entra_devices"`
	MAAPolicies           []MAAPolicy               `table:"maa_policies"`
	MAAExclusions         []MAAExclusion            `table:"maa_exclusions"`
	AuthMethods           []AuthMethods             `table:"auth_methods"`
	ConditionalAccess     []ConditionalAccessPolicy `table:"conditional_access_policies" since:"2"`
	FederatedCredentials  []FederatedCredential     `table:"federated_credentials" since:"3"`
	PIMRolePolicies       []PIMRolePolicy           `table:"pim_role_policies" since:"4"`
	SignIns               []SignInActivity          `table:"sign_in_activity" since:"5"`
	EntraRolePermissions  []EntraRolePermission     `table:"entra_role_permissions" since:"6"`
	MAARequests           []MAAApprovalRequest      `table:"maa_approval_requests" since:"7"`
	AutopilotDevices      []AutopilotDevice         `table:"autopilot_devices" since:"8"`
	AgentDeclarations     []AgentDeclaration        `table:"agent_declarations"`
	CollectorRuns         []CollectorRun            `table:"collector_runs"`
	TokenAudits           []TokenAudit              `table:"token_audits"`

	// Schema is the version the snapshot was written with. Zero means
	// SchemaVersion. It is not a table.
	Schema int `table:"-"`
}

// schema returns the version used to hash and read the snapshot.
func (s *Snapshot) schema() int {
	if s.Schema == 0 {
		return SchemaVersion
	}
	return s.Schema
}

type colKind int

const (
	colString colKind = iota
	colBool
	colInt
	colStrings
)

type column struct {
	name  string
	field int
	kind  colKind
	pk    bool
}

type tableDef struct {
	name     string
	field    int // index of the slice field in Snapshot
	elem     reflect.Type
	since    int // first schema version with this table
	cols     []column
	pkFields []int // indexes into cols
}

var (
	tablesOnce sync.Once
	tableDefs  []tableDef
)

// tables returns the table definitions derived from Snapshot. It panics only
// on a programming error in the record types, which tests catch.
func tables() []tableDef {
	tablesOnce.Do(func() {
		st := reflect.TypeFor[Snapshot]()
		for i := 0; i < st.NumField(); i++ {
			f := st.Field(i)
			name := f.Tag.Get("table")
			if name == "-" {
				continue
			}
			if name == "" || f.Type.Kind() != reflect.Slice {
				panic(fmt.Sprintf("store: Snapshot field %s needs a table tag and slice type", f.Name))
			}
			td := tableDef{name: name, field: i, elem: f.Type.Elem(), since: 1}
			if v := f.Tag.Get("since"); v != "" {
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 || n > SchemaVersion {
					panic(fmt.Sprintf("store: table %s has bad since tag %q", name, v))
				}
				td.since = n
			}
			for j := 0; j < td.elem.NumField(); j++ {
				ef := td.elem.Field(j)
				tag := ef.Tag.Get("db")
				if tag == "" {
					continue
				}
				parts := strings.Split(tag, ",")
				c := column{name: parts[0], field: j, pk: len(parts) > 1 && parts[1] == "pk"}
				switch {
				case ef.Type.Kind() == reflect.String:
					c.kind = colString
				case ef.Type.Kind() == reflect.Bool:
					c.kind = colBool
				case ef.Type.Kind() == reflect.Int, ef.Type.Kind() == reflect.Int64:
					c.kind = colInt
				case ef.Type.Kind() == reflect.Slice && ef.Type.Elem().Kind() == reflect.String:
					c.kind = colStrings
				default:
					panic(fmt.Sprintf("store: %s.%s has unsupported type %s", td.elem.Name(), ef.Name, ef.Type))
				}
				if c.pk {
					td.pkFields = append(td.pkFields, len(td.cols))
				}
				td.cols = append(td.cols, c)
			}
			if len(td.pkFields) == 0 {
				panic(fmt.Sprintf("store: table %s has no primary key", name))
			}
			tableDefs = append(tableDefs, td)
		}
	})
	return tableDefs
}

// rowValues returns a record's column values in column order, normalized for
// storage: []string becomes JSON text (nil and empty both become "[]").
func (td tableDef) rowValues(rec reflect.Value) []any {
	out := make([]any, len(td.cols))
	for i, c := range td.cols {
		f := rec.Field(c.field)
		switch c.kind {
		case colString:
			out[i] = f.String()
		case colBool:
			out[i] = f.Bool()
		case colInt:
			out[i] = f.Int()
		case colStrings:
			ss, _ := f.Interface().([]string)
			if ss == nil {
				ss = []string{}
			}
			b, _ := json.Marshal(ss)
			out[i] = string(b)
		}
	}
	return out
}

func (td tableDef) pkKey(vals []any) string {
	var sb strings.Builder
	for _, i := range td.pkFields {
		fmt.Fprintf(&sb, "%v\x00", vals[i])
	}
	return sb.String()
}

// Hash returns the SHA-256 of the snapshot's canonical content: every table
// in schema order, rows sorted by primary key, values in column order. It
// ignores metadata such as collection time, so the same tenant state always
// hashes the same.
func (s *Snapshot) Hash() string {
	h := sha256.New()
	v := s.schema()
	fmt.Fprintf(h, "exmachina-snapshot-v%d\n", v)
	sv := reflect.ValueOf(s).Elem()
	for _, td := range tables() {
		if td.since > v {
			continue
		}
		rows := sv.Field(td.field)
		type keyed struct {
			key  string
			vals []any
		}
		ks := make([]keyed, rows.Len())
		for i := range ks {
			v := td.rowValues(rows.Index(i))
			ks[i] = keyed{td.pkKey(v), v}
		}
		sort.Slice(ks, func(a, b int) bool { return ks[a].key < ks[b].key })
		fmt.Fprintf(h, "table %s %d\n", td.name, len(ks))
		for _, k := range ks {
			b, _ := json.Marshal(k.vals)
			h.Write(b)
			h.Write([]byte{'\n'})
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Counts returns the number of rows per table, for logs and reports.
func (s *Snapshot) Counts() map[string]int {
	out := map[string]int{}
	sv := reflect.ValueOf(s).Elem()
	for _, td := range tables() {
		out[td.name] = sv.Field(td.field).Len()
	}
	return out
}
