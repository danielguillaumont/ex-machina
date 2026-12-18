// Package catalog loads and validates the YAML catalogs in /catalogs: which
// Graph app permissions, Intune role permissions and Entra roles grant which
// capabilities and powers, what MAA policy types protect, the scoring
// weights and the finding definitions.
//
// Catalogs are data so they can be reviewed and cited (CLAUDE.md rule 3).
// Every entry must name a source and state when it was verified, or null.
package catalog

import (
	"bytes"
	"fmt"
	"io/fs"
	"math"
	"regexp"
	"slices"
	"sort"

	"go.yaml.in/yaml/v3"

	"github.com/danielguillaumont/ex-machina/catalogs"
	"github.com/danielguillaumont/ex-machina/internal/model"
)

// Power is a way for a principal to gain access it does not hold yet.
type Power string

// Powers. Each maps to an escalation edge in the Reach engine.
const (
	// PowerGrantEntraRole assigns any Entra role, including Global Administrator.
	PowerGrantEntraRole Power = "grant_entra_role"
	// PowerGrantAppPermission grants any Microsoft Graph app permission to a service principal.
	PowerGrantAppPermission Power = "grant_app_permission"
	// PowerGrantIntuneRole assigns any Intune role to an admin group.
	PowerGrantIntuneRole Power = "grant_intune_role"
	// PowerAddAppCredential adds a credential to any app or service principal.
	PowerAddAppCredential Power = "add_app_credential" //nolint:gosec // a power name, not a credential
	// PowerAddOwnedAppCredential adds a credential to apps the holder owns.
	PowerAddOwnedAppCredential Power = "add_owned_app_credential" //nolint:gosec // a power name, not a credential
	// PowerAddGroupMember changes membership of groups that are not role-assignable.
	PowerAddGroupMember Power = "add_group_member"
	// PowerAddSecurityGroupMember changes membership of security groups that are not role-assignable.
	PowerAddSecurityGroupMember Power = "add_security_group_member"
	// PowerAddRoleAssignableGroupMember changes membership of role-assignable groups.
	PowerAddRoleAssignableGroupMember Power = "add_role_assignable_group_member"
	// PowerCreateUser creates a new user account.
	PowerCreateUser Power = "create_user"
	// PowerResetAnyAuthMethod resets passwords and MFA methods of any user.
	PowerResetAnyAuthMethod Power = "reset_any_auth_method"
	// PowerManageMAA changes Multi Admin Approval access policies.
	PowerManageMAA Power = "manage_maa"
)

// Powers lists every power.
var Powers = []Power{PowerGrantEntraRole, PowerGrantAppPermission, PowerGrantIntuneRole, PowerAddAppCredential,
	PowerAddOwnedAppCredential, PowerAddGroupMember, PowerAddSecurityGroupMember, PowerAddRoleAssignableGroupMember,
	PowerCreateUser, PowerResetAnyAuthMethod, PowerManageMAA}

// Valid reports whether p is a known power.
func (p Power) Valid() bool { return slices.Contains(Powers, p) }

// Severities lists finding severities, most severe first.
var Severities = []string{"critical", "high", "medium", "low"}

// Provenance says where a catalog entry comes from.
type Provenance struct {
	Source string `yaml:"source"`
	// Verified is the date (YYYY-MM-DD) the source was checked, or empty
	// when the entry is not verified (null in YAML).
	Verified string `yaml:"verified"`
	Note     string `yaml:"note"`
}

// AppPermission maps a Microsoft Graph application permission.
type AppPermission struct {
	Permission   string             `yaml:"permission"`
	Capabilities []model.Capability `yaml:"capabilities"`
	Powers       []Power            `yaml:"powers"`
	Provenance   `yaml:",inline"`
}

// IntuneRule maps a set of Intune resource actions to one capability or power.
type IntuneRule struct {
	Capability model.Capability `yaml:"capability"`
	Power      Power            `yaml:"power"`
	AllOf      []string         `yaml:"all_of"`
	UI         string           `yaml:"ui"`
	Provenance `yaml:",inline"`
}

// EntraRole maps a built-in Entra role.
type EntraRole struct {
	TemplateID   string             `yaml:"template_id"`
	Name         string             `yaml:"name"`
	Capabilities []model.Capability `yaml:"capabilities"`
	Powers       []Power            `yaml:"powers"`
	Provenance   `yaml:",inline"`
}

// MAAPolicyType says what an MAA policy type protects.
type MAAPolicyType struct {
	PolicyType     string             `yaml:"policy_type"`
	Protects       []model.Capability `yaml:"protects"`
	ProtectsPowers []Power            `yaml:"protects_powers"`
	// Unproven lists capabilities in the same family that the policy type
	// is not proven to cover (EXM-F-007). They get no protection credit.
	Unproven   []Unproven `yaml:"unproven"`
	Provenance `yaml:",inline"`
}

// Unproven is a capability an MAA policy type is not proven to cover, and
// why, in finding-detail wording.
type Unproven struct {
	Capability model.Capability `yaml:"capability"`
	Reason     string           `yaml:"reason"`
}

// Weights are the Reach scoring weights.
type Weights struct {
	BlastShare float64 `yaml:"blast_share"`
	Personal   float64 `yaml:"personal"`
	NoBrake    float64 `yaml:"no_brake"`
	Standing   float64 `yaml:"standing"`
	AppOnly    float64 `yaml:"app_only"`
	Closeness  float64 `yaml:"closeness"`
}

// FindingDef defines a finding ID.
type FindingDef struct {
	ID           string `yaml:"id"`
	Title        string `yaml:"title"`
	Severity     string `yaml:"severity"`
	Experimental bool   `yaml:"experimental"`
	// Roles lists Entra role template IDs the finding is about (EXM-R-005).
	// Each must be in entra_roles.yaml.
	Roles []string `yaml:"roles"`
	// Attack lists the MITRE ATT&CK techniques an attacker can use because
	// of the finding. Each must be in attack.yaml.
	Attack []string `yaml:"attack"`
}

// Catalog is the loaded, validated set of catalogs.
type Catalog struct {
	AppPermissions map[string]AppPermission // by permission name
	IntuneRules    []IntuneRule
	EntraRoles     map[string]EntraRole // by template ID
	MAAPolicyTypes map[string]MAAPolicyType
	Weights        Weights
	Findings       map[string]FindingDef
	// PhishingResistant maps methodsRegistered values to their entries
	// (auth_methods.yaml, EXM-F-014).
	PhishingResistant map[string]AuthMethod
	// CredentialReset says who can reset whose credentials
	// (credential_reset.yaml, EXM-F-017).
	CredentialReset CredentialReset
	// Attack is the ATT&CK data findings map to (attack.yaml).
	Attack Attack
	// DeviceSecrets says who can read LAPS passwords and BitLocker keys
	// (device_secrets.yaml, EXM-R-014), in catalog order.
	DeviceSecrets []DeviceSecret
}

// AuthMethod is a phishing-resistant authentication method, by its Graph
// userRegistrationDetails.methodsRegistered value.
type AuthMethod struct {
	Method     string `yaml:"method"`
	Provenance `yaml:",inline"`
}

// Default loads the catalogs embedded in the binary.
func Default() (*Catalog, error) { return Load(catalogs.FS) }

// Load reads and validates every catalog file in fsys.
func Load(fsys fs.FS) (*Catalog, error) {
	c := &Catalog{AppPermissions: map[string]AppPermission{}, EntraRoles: map[string]EntraRole{},
		MAAPolicyTypes: map[string]MAAPolicyType{}, Findings: map[string]FindingDef{}, PhishingResistant: map[string]AuthMethod{}}
	steps := []struct {
		file string
		load func([]byte) error
	}{
		{"graph_app_permissions.yaml", c.loadAppPermissions},
		{"intune_actions.yaml", c.loadIntune},
		{"entra_roles.yaml", c.loadEntraRoles},
		{"maa_policy_types.yaml", c.loadMAA},
		{"scoring.yaml", c.loadScoring},
		{"attack.yaml", c.loadAttack},
		{"findings.yaml", c.loadFindings},
		{"auth_methods.yaml", c.loadAuthMethods},
		{"credential_reset.yaml", c.loadCredentialReset},
		{"device_secrets.yaml", c.loadDeviceSecrets},
	}
	for _, s := range steps {
		raw, err := fs.ReadFile(fsys, s.file)
		if err != nil {
			return nil, fmt.Errorf("catalog: %w", err)
		}
		if err := s.load(raw); err != nil {
			return nil, fmt.Errorf("catalog %s: %w", s.file, err)
		}
	}
	return c, nil
}

// decode strictly decodes raw into v and checks the version.
func decode(raw []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return err
	}
	var hdr struct {
		Version int `yaml:"version"`
	}
	if err := yaml.Unmarshal(raw, &hdr); err != nil {
		return err
	}
	if hdr.Version != 1 {
		return fmt.Errorf("unsupported version %d", hdr.Version)
	}
	return nil
}

var dateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// requireProvenance checks that every item of the list under key has a
// source and an explicit verified key (a date or null). Decoding into a
// struct cannot tell a missing key from null, so this reads the YAML tree.
func requireProvenance(raw []byte, key string) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if len(doc.Content) == 0 {
		return fmt.Errorf("empty document")
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != key {
			continue
		}
		for n, item := range root.Content[i+1].Content {
			fields := map[string]*yaml.Node{}
			for j := 0; j+1 < len(item.Content); j += 2 {
				fields[item.Content[j].Value] = item.Content[j+1]
			}
			src, ok := fields["source"]
			if !ok || src.Value == "" {
				return fmt.Errorf("%s[%d]: missing source", key, n)
			}
			v, ok := fields["verified"]
			if !ok {
				return fmt.Errorf("%s[%d]: missing verified (a date, or null if unverified)", key, n)
			}
			if v.Tag != "!!null" && !dateRe.MatchString(v.Value) {
				return fmt.Errorf("%s[%d]: verified %q is not a YYYY-MM-DD date or null", key, n, v.Value)
			}
		}
		return nil
	}
	return fmt.Errorf("no %q list", key)
}

func checkCaps(where string, caps []model.Capability, powers []Power) error {
	for _, c := range caps {
		if !c.Valid() {
			return fmt.Errorf("%s: unknown capability %q", where, c)
		}
	}
	for _, p := range powers {
		if !p.Valid() {
			return fmt.Errorf("%s: unknown power %q", where, p)
		}
	}
	return nil
}

var (
	permissionNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*(\.[A-Za-z][A-Za-z0-9-]*)+$`)
	guidRe           = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

func (c *Catalog) loadAppPermissions(raw []byte) error {
	var f struct {
		Version     int             `yaml:"version"`
		Permissions []AppPermission `yaml:"permissions"`
	}
	if err := decode(raw, &f); err != nil {
		return err
	}
	if err := requireProvenance(raw, "permissions"); err != nil {
		return err
	}
	for _, p := range f.Permissions {
		// Names only: permission IDs are resolved at runtime.
		if !permissionNameRe.MatchString(p.Permission) {
			return fmt.Errorf("%q is not a permission name", p.Permission)
		}
		if err := checkCaps(p.Permission, p.Capabilities, p.Powers); err != nil {
			return err
		}
		if len(p.Capabilities)+len(p.Powers) == 0 {
			return fmt.Errorf("%s grants nothing", p.Permission)
		}
		if _, dup := c.AppPermissions[p.Permission]; dup {
			return fmt.Errorf("%s listed twice", p.Permission)
		}
		c.AppPermissions[p.Permission] = p
	}
	return nil
}

func (c *Catalog) loadIntune(raw []byte) error {
	var f struct {
		Version int          `yaml:"version"`
		Rules   []IntuneRule `yaml:"rules"`
	}
	if err := decode(raw, &f); err != nil {
		return err
	}
	if err := requireProvenance(raw, "rules"); err != nil {
		return err
	}
	for i, r := range f.Rules {
		where := fmt.Sprintf("rules[%d]", i)
		if (r.Capability == "") == (r.Power == "") {
			return fmt.Errorf("%s: set exactly one of capability or power", where)
		}
		if len(r.AllOf) == 0 {
			return fmt.Errorf("%s: all_of is empty", where)
		}
		var caps []model.Capability
		var powers []Power
		if r.Capability != "" {
			caps = append(caps, r.Capability)
		} else {
			powers = append(powers, r.Power)
		}
		if err := checkCaps(where, caps, powers); err != nil {
			return err
		}
	}
	c.IntuneRules = f.Rules
	return nil
}

func (c *Catalog) loadEntraRoles(raw []byte) error {
	var f struct {
		Version int         `yaml:"version"`
		Roles   []EntraRole `yaml:"roles"`
	}
	if err := decode(raw, &f); err != nil {
		return err
	}
	if err := requireProvenance(raw, "roles"); err != nil {
		return err
	}
	for _, r := range f.Roles {
		if !guidRe.MatchString(r.TemplateID) || r.Name == "" {
			return fmt.Errorf("role %q: needs a template_id GUID and a name", r.Name)
		}
		if err := checkCaps(r.Name, r.Capabilities, r.Powers); err != nil {
			return err
		}
		if _, dup := c.EntraRoles[r.TemplateID]; dup {
			return fmt.Errorf("%s listed twice", r.TemplateID)
		}
		c.EntraRoles[r.TemplateID] = r
	}
	return nil
}

func (c *Catalog) loadMAA(raw []byte) error {
	var f struct {
		Version     int             `yaml:"version"`
		PolicyTypes []MAAPolicyType `yaml:"policy_types"`
	}
	if err := decode(raw, &f); err != nil {
		return err
	}
	if err := requireProvenance(raw, "policy_types"); err != nil {
		return err
	}
	for _, p := range f.PolicyTypes {
		if err := checkCaps(p.PolicyType, p.Protects, p.ProtectsPowers); err != nil {
			return err
		}
		for _, u := range p.Unproven {
			if !u.Capability.Valid() || u.Reason == "" || slices.Contains(p.Protects, u.Capability) {
				return fmt.Errorf("%s: bad unproven entry %+v (needs a known capability it does not protect, and a reason)", p.PolicyType, u)
			}
		}
		if _, dup := c.MAAPolicyTypes[p.PolicyType]; dup {
			return fmt.Errorf("%s listed twice", p.PolicyType)
		}
		c.MAAPolicyTypes[p.PolicyType] = p
	}
	return nil
}

func (c *Catalog) loadAuthMethods(raw []byte) error {
	var f struct {
		Version           int          `yaml:"version"`
		PhishingResistant []AuthMethod `yaml:"phishing_resistant"`
	}
	if err := decode(raw, &f); err != nil {
		return err
	}
	if err := requireProvenance(raw, "phishing_resistant"); err != nil {
		return err
	}
	for _, m := range f.PhishingResistant {
		if m.Method == "" {
			return fmt.Errorf("phishing_resistant: entry with no method")
		}
		if _, dup := c.PhishingResistant[m.Method]; dup {
			return fmt.Errorf("%s listed twice", m.Method)
		}
		c.PhishingResistant[m.Method] = m
	}
	return nil
}

// IsPhishingResistant reports whether any of the registered methods is
// phishing-resistant.
func (c *Catalog) IsPhishingResistant(methods []string) bool {
	return slices.ContainsFunc(methods, func(m string) bool { _, ok := c.PhishingResistant[m]; return ok })
}

func (c *Catalog) loadScoring(raw []byte) error {
	var f struct {
		Version int     `yaml:"version"`
		Weights Weights `yaml:"weights"`
		Source  string  `yaml:"source"`
	}
	if err := decode(raw, &f); err != nil {
		return err
	}
	w := f.Weights
	all := []float64{w.BlastShare, w.Personal, w.NoBrake, w.Standing, w.AppOnly, w.Closeness}
	sum := 0.0
	for _, x := range all {
		// Written as a positive range check so NaN, for which every
		// comparison is false, is refused too.
		if !(x >= 0 && x <= 1) {
			return fmt.Errorf("weight %v outside [0,1]", x)
		}
		sum += x
	}
	if math.Abs(sum-1) > 1e-9 {
		return fmt.Errorf("weights sum to %v, want 1", sum)
	}
	c.Weights = w
	return nil
}

var findingIDRe = regexp.MustCompile(`^EXM-[RF]-\d{3}$`)

func (c *Catalog) loadFindings(raw []byte) error {
	var f struct {
		Version  int          `yaml:"version"`
		Findings []FindingDef `yaml:"findings"`
	}
	if err := decode(raw, &f); err != nil {
		return err
	}
	for _, d := range f.Findings {
		if !findingIDRe.MatchString(d.ID) || d.Title == "" {
			return fmt.Errorf("finding %q: needs an EXM-[RF]-### id and a title", d.ID)
		}
		if !slices.Contains(Severities, d.Severity) {
			return fmt.Errorf("finding %s: severity %q not in %v", d.ID, d.Severity, Severities)
		}
		for _, r := range d.Roles {
			if _, ok := c.EntraRoles[r]; !ok {
				return fmt.Errorf("finding %s: role %s is not in entra_roles.yaml", d.ID, r)
			}
		}
		if len(d.Attack) == 0 {
			return fmt.Errorf("finding %s: needs at least one ATT&CK technique (attack:)", d.ID)
		}
		for _, t := range d.Attack {
			if _, ok := c.Attack.Techniques[t]; !ok {
				return fmt.Errorf("finding %s: technique %s is not in attack.yaml", d.ID, t)
			}
		}
		if _, dup := c.Findings[d.ID]; dup {
			return fmt.Errorf("%s listed twice", d.ID)
		}
		c.Findings[d.ID] = d
	}
	return nil
}

// IntuneGrants returns the capabilities and powers a role definition with the
// given allowed actions holds, in catalog order without duplicates. Each
// returned item carries the rule that matched.
func (c *Catalog) IntuneGrants(actions []string) (caps []model.Capability, powers []Power) {
	have := map[string]bool{}
	for _, a := range actions {
		have[a] = true
	}
	for _, r := range c.IntuneRules {
		ok := true
		for _, a := range r.AllOf {
			if !have[a] {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if r.Capability != "" && !slices.Contains(caps, r.Capability) {
			caps = append(caps, r.Capability)
		}
		if r.Power != "" && !slices.Contains(powers, r.Power) {
			powers = append(powers, r.Power)
		}
	}
	return caps, powers
}

// Protection returns the MAA policy types that protect capability.
func (c *Catalog) Protection(capability model.Capability) []string {
	var out []string
	for t, p := range c.MAAPolicyTypes {
		if slices.Contains(p.Protects, capability) {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

// Unverified lists catalog entries whose verified field is null, for the
// report's methodology notes.
func (c *Catalog) Unverified() []string {
	var out []string
	for _, p := range c.AppPermissions {
		if p.Verified == "" {
			out = append(out, "app permission "+p.Permission)
		}
	}
	for _, r := range c.IntuneRules {
		if r.Verified == "" {
			out = append(out, "Intune permission "+r.UI)
		}
	}
	for _, r := range c.EntraRoles {
		if r.Verified == "" {
			out = append(out, "Entra role "+r.Name)
		}
	}
	for _, p := range c.MAAPolicyTypes {
		if p.Verified == "" {
			out = append(out, "MAA policy type "+p.PolicyType)
		}
	}
	for _, m := range c.PhishingResistant {
		if m.Verified == "" {
			out = append(out, "auth method "+m.Method)
		}
	}
	for _, r := range c.CredentialReset.Roles {
		if r.Verified == "" {
			out = append(out, "credential reset by role "+r.Name)
		}
	}
	for _, p := range c.CredentialReset.AppPermissions {
		if p.Verified == "" {
			out = append(out, "credential reset by app permission "+p.Permission)
		}
	}
	sort.Strings(out)
	return out
}
