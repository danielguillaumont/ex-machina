package bluebook

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestExpand(t *testing.T) {
	names, vals, err := Expand("BB-{0008..0011}")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"BB-0008", "BB-0009", "BB-0010", "BB-0011"}
	if !reflect.DeepEqual(names, want) || vals[0] != "0008" {
		t.Fatalf("got %v %v", names, vals)
	}
	names, _, _ = Expand("plain")
	if !reflect.DeepEqual(names, []string{"plain"}) {
		t.Fatalf("got %v", names)
	}
	for _, bad := range []string{"x{3..1}", "x{1..2}{3..4}"} {
		if _, _, err := Expand(bad); err == nil {
			t.Errorf("Expand(%q) accepted", bad)
		}
	}
}

func TestGUIDIsStableAndShaped(t *testing.T) {
	a, b := guid("f", "user", "x"), guid("f", "user", "x")
	if a != b {
		t.Fatal("guid not deterministic")
	}
	if a == guid("f", "user", "y") || a == guid("g", "user", "x") {
		t.Fatal("guid collides across keys or fixtures")
	}
	if len(a) != 36 || a[14] != '5' || !strings.ContainsAny(a[19:20], "89ab") {
		t.Fatalf("guid %q is not version-5 shaped", a)
	}
}

func TestAnswerKeyRejectsDuplicatesAndBadIDs(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"dup": "fixture: x\nmust_find:\n  - {id: EXM-R-001, principal: a}\nmust_not_find:\n  - {id: EXM-R-001, principal: a}\n",
		"id":  "fixture: x\nmust_find:\n  - {id: R-1, principal: a}\n",
		"key": "fixture: x\nmust_find:\n  - {id: EXM-R-001, principal: a, devcies: 3}\n",
	}
	for name, body := range cases {
		p := filepath.Join(dir, name+".yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAnswerKey(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestResolveRejectsBadSpecs(t *testing.T) {
	base := "name: t\ndomain: t.test\napps:\n  - {key: graph, name: G, app_id: " + graphAppID + ", app_roles: [A.Read.All]}\n"
	cases := map[string]string{
		"unknown field":    base + "userz: []\n",
		"duplicate key":    base + "users:\n  - {key: a}\n  - {key: a}\n",
		"unknown member":   base + "groups:\n  - {key: g, members: [nobody]}\n",
		"nesting cycle":    base + "groups:\n  - {key: g1, members: [g2]}\n  - {key: g2, members: [g1]}\n",
		"unknown device":   base + "groups:\n  - {key: g, devices: [BB-1]}\n",
		"unpublished perm": base + "  - {key: x, permissions: [Nope.ReadWrite.All]}\n",
		"non-assignable":   base + "users:\n  - {key: u}\ngroups:\n  - {key: g}\nentra_roles:\n  - {key: r, name: R, template_id: 00000000-0000-0000-0000-000000000001}\nentra_assignments:\n  - {principal: g, role: r}\n",
		"unknown tag":      base + "devices:\n  - {names: D-1, tags: [nope]}\n",
		"owners no reg":    base + "users:\n  - {key: u}\n  - {key: x}\n",
		"ca condition":     base + "conditional_access:\n  - {key: p, users: [All], other: [weather]}\n",
		"ca unknown user":  base + "conditional_access:\n  - {key: p, users: [nobody]}\n",
		"ca group as user": base + "groups:\n  - {key: g}\nconditional_access:\n  - {key: p, users: [g]}\n",
		"ca unknown role":  base + "conditional_access:\n  - {key: p, roles: [nope]}\n",
	}
	cases["owners no reg"] = base + "  - {key: x, app_owners: [graph]}\n"
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			spec, err := ParseSpec([]byte(body))
			if err == nil {
				_, err = Resolve(spec)
			}
			if err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestResolveNestingAndDeviceTags(t *testing.T) {
	spec, err := ParseSpec([]byte(`
name: t
domain: t.test
apps:
  - {key: graph, name: Microsoft Graph, app_id: ` + graphAppID + `, app_roles: [X.Read.All]}
users:
  - {key: "u{1..3}", name: "User {}"}
groups:
  - {key: inner, members: [u1, u2]}
  - {key: outer, members: [inner, u2, u3], devices: ["D-{1..3}"]}
scope_tags:
  - {key: default, id: "0", name: Default}
  - {key: eu, name: EU}
devices:
  - {names: "D-{1..4}", tags: [default]}
device_tags:
  - {names: [D-2], tags: [eu]}
`))
	if err != nil {
		t.Fatal(err)
	}
	tn, err := Resolve(spec)
	if err != nil {
		t.Fatal(err)
	}
	outer := tn.groupByKey("outer")
	var keys []string
	for _, r := range outer.transitive {
		keys = append(keys, r.Key)
	}
	// inner, u1, u2 (via inner), u3: u2 appears once.
	if want := []string{"inner", "u1", "u2", "u3"}; !reflect.DeepEqual(keys, want) {
		t.Errorf("outer transitive = %v, want %v", keys, want)
	}
	if len(outer.transitiveDevices) != 3 {
		t.Errorf("outer devices = %d, want 3", len(outer.transitiveDevices))
	}
	if got := tn.devices["D-2"].TagIDs; !reflect.DeepEqual(got, []string{tn.tags["eu"].ID}) {
		t.Errorf("D-2 tags = %v, want EU only", got)
	}
	if got := tn.devices["D-1"].TagIDs; !reflect.DeepEqual(got, []string{"0"}) {
		t.Errorf("D-1 tags = %v, want Default", got)
	}
	if upn, ok := tn.Principal("u1"); !ok || upn != "u1@t.test" {
		t.Errorf("Principal(u1) = %q, %v", upn, ok)
	}
	if tn.Users[0].Name != "User 1" {
		t.Errorf("name template: %q", tn.Users[0].Name)
	}
}

func TestLoadAnswerKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k.yaml")
	body := `fixture: x
fleet: {devices: 10, personal: 2}
must_find:
  - {id: EXM-R-001, principal: a, capability: wipe, devices: 5}
`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := LoadAnswerKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if k.Threshold != 10 || len(k.MustFind) != 1 || *k.MustFind[0].Devices != 5 || k.MustFind[0].Personal != nil {
		t.Fatalf("got %+v", k)
	}
}

// TestExpandRefusesHugeRanges: a range ending at the largest int used to
// loop forever (i++ overflows), and a huge one would exhaust memory.
func TestExpandRefusesHugeRanges(t *testing.T) {
	for _, p := range []string{"D-{0..9223372036854775807}", "D-{1..1000001}"} {
		if _, _, err := Expand(p); err == nil {
			t.Errorf("Expand(%q) = nil error, want a refusal", p)
		}
	}
	if names, _, err := Expand("D-{1..1000000}"); err != nil || len(names) != 1_000_000 {
		t.Errorf("Expand of the largest allowed range: %d names, %v", len(names), err)
	}
}

// Review finding: the size cap did not stop the overflow. A two-value range
// ending at the largest int passed the cap and then looped forever.
func TestExpandRangeEndingAtMaxInt(t *testing.T) {
	p := fmt.Sprintf("D-{%d..%d}", math.MaxInt-1, math.MaxInt)
	names, _, err := Expand(p)
	if err != nil || len(names) != 2 || names[1] != fmt.Sprintf("D-%d", math.MaxInt) {
		t.Fatalf("Expand(%q) = %v, %v", p, names, err)
	}
}

// Review finding: the cap was per range, so many ranges in one spec could
// still ask for billions of names. Resolve counts before expanding.
func TestResolveRefusesHugeSpecs(t *testing.T) {
	s := &Spec{Name: "huge", Domain: "huge.test"}
	for range 3 {
		s.Devices = append(s.Devices, DeviceSpec{Names: "A{0..999999}"})
	}
	if _, err := Resolve(s); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("Resolve of a 3,000,000-name spec: %v", err)
	}
	// Group members count too, not only devices and users.
	s = &Spec{Name: "huge", Domain: "huge.test"}
	for range 3 {
		s.Groups = append(s.Groups, GroupSpec{Key: "g", Members: []string{"u{0..999999}"}})
	}
	if n := specNames(s); n <= MaxNames {
		t.Fatalf("specNames counted %d for 3,000,000 group members", n)
	}
}
