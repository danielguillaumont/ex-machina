package bluebook

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

const graphAppID = endpoints.MicrosoftGraphAppID

// Object kinds that can be group members, owners or role principals.
const (
	refUser  = "user"
	refGroup = "group"
	refSP    = "servicePrincipal"
)

// ref points at a directory object by kind and ID.
type ref struct {
	Kind string
	ID   string
	Key  string
}

// Tenant is a spec resolved into concrete objects with IDs.
type Tenant struct {
	Spec     *Spec
	TenantID string

	Users       []*User
	Groups      []*Group
	Apps        []*App
	EntraRoles  []*EntraRole
	EntraAssign []*EntraAssignment
	IntuneRoles []*IntuneRole
	IntuneAsgn  []*IntuneAssignment
	ScopeTags   []*ScopeTag
	Devices     []*Device
	MAAPolicies []*MAAPolicy
	// MAAExclusions pairs a policy with an excluded app, in spec order.
	MAAExclusions []MAAExclusion
	// Agents are the declared agents, in spec order.
	Agents []DeclaredAgent
	// CAPolicies are the Conditional Access policies, in spec order.
	CAPolicies []store.ConditionalAccessPolicy
	// AsOf is the replay's collection time (Spec.AsOf).
	AsOf        time.Time
	PIMPolicies []store.PIMRolePolicy
	// MAARequests is the MAA request history (Spec.MAARequests).
	MAARequests []MAARequest
	// Autopilot are the devices registered in Windows Autopilot
	// (Spec.Autopilot).
	Autopilot []*Device

	refs    map[string]ref // key -> object
	devices map[string]*Device
	tags    map[string]*ScopeTag
	roles   map[string]*EntraRole
	iroles  map[string]*IntuneRole
	policy  map[string]*MAAPolicy
	graphSP *App
}

// User is a resolved user.
type User struct {
	Key, ID, UPN, Name               string
	Enabled, Guest, Synced, AgentUsr bool
	// LastSignIn and Created are sign-in activity times (zero: none).
	LastSignIn, Created time.Time
}

// Group is a resolved group.
type Group struct {
	Key, ID, Name          string
	Direct                 []ref     // direct members (users, groups, SPs)
	DirectDevices          []*Device // direct device members
	Owners                 []ref
	RoleAssignable         bool
	MembershipRule         string
	MailEnabled, Unified   bool
	Security               bool
	transitive             []ref
	transitiveDevices      []*Device
	transitiveDevicesReady bool
}

// App is a resolved service principal and optional app registration.
type App struct {
	Key, Name                string
	SPID, AppObjectID, AppID string
	Type, ODataType          string
	Registration             bool
	AppOwners, SPOwners      []ref
	Permissions              []string
	AppRoles                 map[string]string // permission name -> app role ID
	AppRoleOrder             []string
	Keys, Secrets            int
	Enabled                  bool
	Federated                []store.FederatedCredential
}

// EntraRole is a resolved role definition.
type EntraRole struct {
	Key, ID, Name, TemplateID string
	BuiltIn                   bool
	Actions                   []string // custom roles only
}

// EntraAssignment is a resolved directory role assignment.
type EntraAssignment struct {
	ID, PrincipalID, RoleID, Scope string
	Eligible, Activated            bool
}

// IntuneRole is a resolved Intune role definition.
type IntuneRole struct {
	Key, ID, Name string
	BuiltIn       bool
	Actions       []string
}

// IntuneAssignment is a resolved Intune role assignment.
type IntuneAssignment struct {
	Key, ID, Name, RoleID string
	Members, ScopeGroups  []string
	ScopeType             string
	ScopeTagIDs           []string
}

// ScopeTag is a resolved scope tag.
type ScopeTag struct {
	Key, ID, Name string
	BuiltIn       bool
}

// Device is a resolved managed device and its Entra device object.
type Device struct {
	Name, ManagedID, EntraObjectID, DeviceID string
	Owner, OS, Enrollment, UserID            string
	TagIDs                                   []string
}

// MAAExclusion is a resolved MAA exclusion.
type MAAExclusion struct {
	Policy *MAAPolicy
	App    *App
}

// DeclaredAgent is a resolved agents.yaml entry: exactly one of User and
// App is set.
type DeclaredAgent struct {
	User *User
	App  *App
	Note string
}

// MAAPolicy is a resolved MAA policy.
type MAAPolicy struct {
	Key, ID, Name, Type, Platform string
	ApproverIDs                   []string
}

// guid derives a stable, fake GUID for an object in a fixture. The result
// has the RFC 9562 version-5 and variant bits set so it looks like a real ID,
// but it is synthetic.
func guid(fixture, kind, key string) string {
	sum := sha256.Sum256([]byte("bluebook/" + fixture + "/" + kind + "/" + key))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// Resolve expands a spec into a Tenant.
func Resolve(s *Spec) (*Tenant, error) {
	// Each range is capped by Expand, but many ranges together could still
	// ask for billions of names. Count before expanding anything.
	if n := specNames(s); n > MaxNames {
		return nil, fmt.Errorf("bluebook: spec %q expands to more than %d names", s.Name, MaxNames)
	}
	t := &Tenant{
		Spec: s, TenantID: guid(s.Name, "tenant", s.Name),
		refs: map[string]ref{}, devices: map[string]*Device{}, tags: map[string]*ScopeTag{},
		roles: map[string]*EntraRole{}, iroles: map[string]*IntuneRole{}, policy: map[string]*MAAPolicy{},
	}
	t.AsOf = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if s.AsOf != "" {
		at, err := time.Parse(time.RFC3339, s.AsOf)
		if err != nil {
			return nil, fmt.Errorf("bluebook: as_of: %w", err)
		}
		t.AsOf = at.UTC()
	}
	steps := []func() error{t.users, t.groupsShell, t.apps, t.scopeTags, t.devicesAll, t.groupsFill,
		t.entraRoles, t.intuneRoles, t.maa, t.agents, t.conditionalAccess, t.pimPolicies, t.maaRequests, t.autopilot}
	for _, step := range steps {
		if err := step(); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func (t *Tenant) addRef(key, kind, id string) error {
	if _, dup := t.refs[key]; dup {
		return fmt.Errorf("bluebook: duplicate key %q", key)
	}
	t.refs[key] = ref{Kind: kind, ID: id, Key: key}
	return nil
}

func (t *Tenant) lookup(key string) (ref, error) {
	r, ok := t.refs[key]
	if !ok {
		return ref{}, fmt.Errorf("bluebook: unknown key %q", key)
	}
	return r, nil
}

func (t *Tenant) users() error {
	for _, us := range t.Spec.Users {
		keys, vals, err := Expand(us.Key)
		if err != nil {
			return err
		}
		for i, k := range keys {
			name := fill(us.Name, vals[i])
			if name == "" {
				name = k
			}
			u := &User{Key: k, ID: guid(t.Spec.Name, refUser, k), UPN: k + "@" + t.Spec.Domain, Name: name,
				Enabled: !us.Disabled, Guest: us.Guest, Synced: us.Synced, AgentUsr: us.AgentUser}
			created, idle := 400, 1
			if us.CreatedDaysAgo > 0 {
				created = us.CreatedDaysAgo
			}
			if us.IdleDays != nil {
				idle = *us.IdleDays
			}
			u.Created = t.AsOf.AddDate(0, 0, -created)
			if !us.NeverSignedIn {
				u.LastSignIn = t.AsOf.AddDate(0, 0, -idle)
			}
			if err := t.addRef(k, refUser, u.ID); err != nil {
				return err
			}
			t.Users = append(t.Users, u)
		}
	}
	return nil
}

func (t *Tenant) groupsShell() error {
	for _, gs := range t.Spec.Groups {
		g := &Group{Key: gs.Key, ID: guid(t.Spec.Name, refGroup, gs.Key), Name: gs.Name,
			RoleAssignable: gs.RoleAssignable, MembershipRule: gs.MembershipRule,
			MailEnabled: gs.MailEnabled, Unified: gs.Unified, Security: !gs.NotSecurity}
		if g.Name == "" {
			g.Name = gs.Key
		}
		if err := t.addRef(gs.Key, refGroup, g.ID); err != nil {
			return err
		}
		t.Groups = append(t.Groups, g)
	}
	return nil
}

func (t *Tenant) apps() error {
	for _, as := range t.Spec.Apps {
		a := &App{Key: as.Key, Name: as.Name, SPID: guid(t.Spec.Name, "sp", as.Key), AppID: as.AppID,
			Type: as.Type, ODataType: as.ODataType, Registration: as.Registration, Permissions: as.Permissions,
			Keys: as.Keys, Secrets: as.Secrets, Enabled: !as.Disabled, AppRoles: map[string]string{}}
		if a.AppID == "" {
			a.AppID = guid(t.Spec.Name, "appid", as.Key)
		}
		if a.Type == "" {
			a.Type = "Application"
		}
		if a.Registration {
			a.AppObjectID = guid(t.Spec.Name, "application", as.Key)
		}
		if len(as.Federated) > 0 && !a.Registration {
			return fmt.Errorf("bluebook: app %q: federated credentials need registration: true", as.Key)
		}
		for _, f := range as.Federated {
			if (f.Subject == "") == (f.Expression == "") {
				return fmt.Errorf("bluebook: app %q credential %q: set exactly one of subject and expression", as.Key, f.Name)
			}
			aud := f.Audiences
			if aud == nil {
				aud = []string{"api://AzureADTokenExchange"}
			}
			a.Federated = append(a.Federated, store.FederatedCredential{ApplicationID: a.AppObjectID,
				ID: guid(t.Spec.Name, "fic", as.Key+"/"+f.Name), Name: f.Name, Issuer: f.Issuer,
				Subject: f.Subject, MatchingExpression: f.Expression, Audiences: aud})
		}
		for _, r := range as.AppRoles {
			a.AppRoles[r] = guid(t.Spec.Name, "approle", as.Key+"/"+r)
			a.AppRoleOrder = append(a.AppRoleOrder, r)
		}
		if a.AppID == graphAppID {
			t.graphSP = a
		}
		if err := t.addRef(as.Key, refSP, a.SPID); err != nil {
			return err
		}
		t.Apps = append(t.Apps, a)
	}
	// Owners and permissions need every app and user to exist first.
	for i, as := range t.Spec.Apps {
		a := t.Apps[i]
		var err error
		if a.AppOwners, err = t.refList(as.AppOwners); err != nil {
			return err
		}
		if a.SPOwners, err = t.refList(as.SPOwners); err != nil {
			return err
		}
		if len(as.AppOwners) > 0 && !a.Registration {
			return fmt.Errorf("bluebook: app %q has app_owners but no registration", as.Key)
		}
		for _, p := range as.Permissions {
			if t.graphSP == nil || t.graphSP.AppRoles[p] == "" {
				return fmt.Errorf("bluebook: app %q has permission %q, which the Microsoft Graph app does not publish in this spec", as.Key, p)
			}
		}
	}
	return nil
}

func (t *Tenant) refList(keys []string) ([]ref, error) {
	expanded, err := expandAll(keys)
	if err != nil {
		return nil, err
	}
	var out []ref
	for _, k := range expanded {
		r, err := t.lookup(k)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func (t *Tenant) scopeTags() error {
	for _, ss := range t.Spec.ScopeTags {
		st := &ScopeTag{Key: ss.Key, ID: ss.ID, Name: ss.Name, BuiltIn: ss.BuiltIn}
		if st.ID == "" {
			st.ID = guid(t.Spec.Name, "scopetag", ss.Key)
		}
		if _, dup := t.tags[ss.Key]; dup {
			return fmt.Errorf("bluebook: duplicate scope tag %q", ss.Key)
		}
		t.tags[ss.Key] = st
		t.ScopeTags = append(t.ScopeTags, st)
	}
	return nil
}

func (t *Tenant) tagIDs(keys []string) ([]string, error) {
	var out []string
	for _, k := range keys {
		st, ok := t.tags[k]
		if !ok {
			return nil, fmt.Errorf("bluebook: unknown scope tag %q", k)
		}
		out = append(out, st.ID)
	}
	return out, nil
}

func (t *Tenant) devicesAll() error {
	for _, ds := range t.Spec.Devices {
		names, vals, err := Expand(ds.Names)
		if err != nil {
			return err
		}
		tags, err := t.tagIDs(ds.Tags)
		if err != nil {
			return err
		}
		for i, n := range names {
			if _, dup := t.devices[n]; dup {
				return fmt.Errorf("bluebook: duplicate device %q", n)
			}
			d := &Device{Name: n, ManagedID: guid(t.Spec.Name, "manageddevice", n), EntraObjectID: guid(t.Spec.Name, "entradevice", n),
				DeviceID: guid(t.Spec.Name, "deviceid", n), Owner: ds.Owner, OS: ds.OS, Enrollment: ds.Enrollment, TagIDs: tags}
			if d.Owner == "" {
				d.Owner = "company"
			}
			if ds.User != "" {
				r, err := t.lookup(fill(ds.User, vals[i]))
				if err != nil {
					return err
				}
				d.UserID = r.ID
			}
			t.devices[n] = d
			t.Devices = append(t.Devices, d)
		}
	}
	for _, dt := range t.Spec.DeviceTags {
		names, err := expandAll(dt.Names)
		if err != nil {
			return err
		}
		tags, err := t.tagIDs(dt.Tags)
		if err != nil {
			return err
		}
		for _, n := range names {
			d, ok := t.devices[n]
			if !ok {
				return fmt.Errorf("bluebook: device_tags names unknown device %q", n)
			}
			d.TagIDs = tags
		}
	}
	return nil
}

func (t *Tenant) groupsFill() error {
	for i, gs := range t.Spec.Groups {
		g := t.Groups[i]
		var err error
		if g.Direct, err = t.refList(gs.Members); err != nil {
			return err
		}
		if g.Owners, err = t.refList(gs.Owners); err != nil {
			return err
		}
		names, err := expandAll(gs.Devices)
		if err != nil {
			return err
		}
		for _, n := range names {
			d, ok := t.devices[n]
			if !ok {
				return fmt.Errorf("bluebook: group %q names unknown device %q", gs.Key, n)
			}
			g.DirectDevices = append(g.DirectDevices, d)
		}
	}
	byID := map[string]*Group{}
	for _, g := range t.Groups {
		byID[g.ID] = g
	}
	for _, g := range t.Groups {
		if err := g.resolveTransitive(byID, map[string]bool{}); err != nil {
			return err
		}
	}
	return nil
}

// resolveTransitive computes transitive members: direct members plus the
// members of nested groups, without duplicates. Nested groups themselves are
// transitive members too, as in Graph.
func (g *Group) resolveTransitive(byID map[string]*Group, visiting map[string]bool) error {
	if g.transitiveDevicesReady {
		return nil
	}
	if visiting[g.ID] {
		return fmt.Errorf("bluebook: group nesting cycle at %q", g.Key)
	}
	visiting[g.ID] = true
	seen := map[string]bool{}
	seenDev := map[string]bool{}
	add := func(r ref) {
		if !seen[r.ID] {
			seen[r.ID] = true
			g.transitive = append(g.transitive, r)
		}
	}
	addDev := func(d *Device) {
		if !seenDev[d.EntraObjectID] {
			seenDev[d.EntraObjectID] = true
			g.transitiveDevices = append(g.transitiveDevices, d)
		}
	}
	for _, r := range g.Direct {
		add(r)
		if r.Kind == refGroup {
			child := byID[r.ID]
			if err := child.resolveTransitive(byID, visiting); err != nil {
				return err
			}
			for _, cr := range child.transitive {
				add(cr)
			}
			for _, d := range child.transitiveDevices {
				addDev(d)
			}
		}
	}
	for _, d := range g.DirectDevices {
		addDev(d)
	}
	delete(visiting, g.ID)
	g.transitiveDevicesReady = true
	return nil
}

func (t *Tenant) entraRoles() error {
	for _, rs := range t.Spec.EntraRoles {
		if len(rs.Actions) > 0 && !rs.Custom {
			return fmt.Errorf("entra role %s: actions are for custom roles", rs.Key)
		}
		r := &EntraRole{Key: rs.Key, Name: rs.Name, TemplateID: rs.TemplateID, BuiltIn: !rs.Custom, Actions: rs.Actions}
		// Built-in role definitions use their template ID as their ID
		// (docs/research/graph-endpoints.md §3a example).
		r.ID = rs.TemplateID
		if rs.Custom || r.ID == "" {
			r.ID = guid(t.Spec.Name, "entrarole", rs.Key)
			r.TemplateID = r.ID
		}
		t.roles[rs.Key] = r
		t.EntraRoles = append(t.EntraRoles, r)
	}
	for i, as := range t.Spec.EntraAssignments {
		p, err := t.lookup(as.Principal)
		if err != nil {
			return err
		}
		if p.Kind == refGroup && !t.groupByKey(as.Principal).RoleAssignable {
			return fmt.Errorf("bluebook: Entra role assigned to group %q, which is not role-assignable", as.Principal)
		}
		r, ok := t.roles[as.Role]
		if !ok {
			return fmt.Errorf("bluebook: unknown Entra role %q", as.Role)
		}
		scope := as.Scope
		if scope == "" {
			scope = "/"
		}
		t.EntraAssign = append(t.EntraAssign, &EntraAssignment{
			ID: guid(t.Spec.Name, "entraassignment", fmt.Sprint(i)), PrincipalID: p.ID, RoleID: r.ID, Scope: scope,
			Eligible: as.Eligible, Activated: as.Activated,
		})
	}
	return nil
}

func (t *Tenant) groupByKey(key string) *Group {
	for _, g := range t.Groups {
		if g.Key == key {
			return g
		}
	}
	return nil
}

func (t *Tenant) intuneRoles() error {
	for _, rs := range t.Spec.IntuneRoles {
		r := &IntuneRole{Key: rs.Key, ID: guid(t.Spec.Name, "intunerole", rs.Key), Name: rs.Name, BuiltIn: rs.BuiltIn, Actions: rs.Actions}
		t.iroles[rs.Key] = r
		t.IntuneRoles = append(t.IntuneRoles, r)
	}
	for _, as := range t.Spec.IntuneAssignments {
		r, ok := t.iroles[as.Role]
		if !ok {
			return fmt.Errorf("bluebook: unknown Intune role %q", as.Role)
		}
		a := &IntuneAssignment{Key: as.Key, ID: guid(t.Spec.Name, "intuneassignment", as.Key), Name: as.Name, RoleID: r.ID, ScopeType: as.ScopeType}
		if a.ScopeType == "" {
			a.ScopeType = "resourceScope"
		}
		for _, k := range as.Members {
			g := t.groupByKey(k)
			if g == nil {
				return fmt.Errorf("bluebook: Intune assignment %q member %q is not a group", as.Key, k)
			}
			a.Members = append(a.Members, g.ID)
		}
		for _, k := range as.ScopeGroups {
			g := t.groupByKey(k)
			if g == nil {
				return fmt.Errorf("bluebook: Intune assignment %q scope group %q is not a group", as.Key, k)
			}
			a.ScopeGroups = append(a.ScopeGroups, g.ID)
		}
		var err error
		if a.ScopeTagIDs, err = t.tagIDs(as.ScopeTags); err != nil {
			return err
		}
		t.IntuneAsgn = append(t.IntuneAsgn, a)
	}
	return nil
}

func (t *Tenant) maa() error {
	for _, ps := range t.Spec.MAAPolicies {
		p := &MAAPolicy{Key: ps.Key, ID: guid(t.Spec.Name, "maa", ps.Key), Name: ps.Name, Type: ps.Type, Platform: ps.Platform}
		if p.Platform == "" {
			p.Platform = "notApplicable"
		}
		for _, k := range ps.Approvers {
			g := t.groupByKey(k)
			if g == nil {
				return fmt.Errorf("bluebook: MAA policy %q approver %q is not a group", ps.Key, k)
			}
			p.ApproverIDs = append(p.ApproverIDs, g.ID)
		}
		t.policy[ps.Key] = p
		t.MAAPolicies = append(t.MAAPolicies, p)
	}
	for _, x := range t.Spec.MAAExclusions {
		p, a := t.policy[x.Policy], t.appByKey(x.App)
		if p == nil || a == nil {
			return fmt.Errorf("bluebook: MAA exclusion %+v names an unknown policy or app", x)
		}
		t.MAAExclusions = append(t.MAAExclusions, MAAExclusion{Policy: p, App: a})
	}
	return nil
}

func (t *Tenant) agents() error {
	for _, as := range t.Spec.Agents {
		d := DeclaredAgent{App: t.appByKey(as.Principal), Note: as.Note}
		for _, u := range t.Users {
			if u.Key == as.Principal {
				d.User = u
			}
		}
		if (d.User == nil) == (d.App == nil) {
			return fmt.Errorf("bluebook: agent %q is not a user or app key", as.Principal)
		}
		t.Agents = append(t.Agents, d)
	}
	return nil
}

func (t *Tenant) appByKey(key string) *App {
	for _, a := range t.Apps {
		if a.Key == key {
			return a
		}
	}
	return nil
}

// Principal returns the display identifier used in answer keys for a key:
// the UPN of a user, or the display name of a group or app.
func (t *Tenant) Principal(key string) (string, bool) {
	r, ok := t.refs[key]
	if !ok {
		return "", false
	}
	switch r.Kind {
	case refUser:
		for _, u := range t.Users {
			if u.Key == key {
				return u.UPN, true
			}
		}
	case refGroup:
		return t.groupByKey(key).Name, true
	case refSP:
		return t.appByKey(key).Name, true
	}
	return "", false
}
