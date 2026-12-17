package findings

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
)

// tier0Admins maps each user who holds a role listed on EXM-R-010, in any
// form (active or eligible, directly or through a group), to those roles'
// display names. Built on first use.
func (d *deriver) tier0Admins() map[string][]string {
	if d.tier0 != nil {
		return d.tier0
	}
	d.tier0 = map[string][]string{}
	roles := d.cat.Findings[ReachTier0Device].Roles
	name := map[string]string{}
	for _, def := range d.snap.EntraRoleDefinitions {
		t := def.TemplateID
		if t == "" {
			t = def.ID
		}
		if slices.Contains(roles, t) {
			name[def.ID] = def.DisplayName
		}
	}
	members := map[string][]string{}
	for _, m := range d.snap.GroupMembers {
		if m.Transitive {
			members[m.GroupID] = append(members[m.GroupID], m.MemberID)
		}
	}
	isUser := map[string]bool{}
	for _, u := range d.snap.Users {
		isUser[u.ID] = true
	}
	for _, a := range d.snap.EntraRoleAssignments {
		n, ok := name[a.RoleDefinitionID]
		if !ok {
			continue
		}
		for _, id := range append([]string{a.PrincipalID}, members[a.PrincipalID]...) {
			if isUser[id] {
				d.tier0[id] = append(d.tier0[id], n)
			}
		}
	}
	for id, ns := range d.tier0 {
		sort.Strings(ns)
		d.tier0[id] = slices.Compact(ns)
	}
	return d.tier0
}

// codeCapabilities run code as SYSTEM on a device: scripts and app
// deployment.
func codeCapabilities() []model.Capability {
	var out []model.Capability
	for _, c := range model.Capabilities {
		if c.IsScript() || c == model.CapDeployApp {
			out = append(out, c)
		}
	}
	return out
}

// EXM-R-010: p can run code, directly, on a device whose primary user holds
// a Tier 0 role. Code running as SYSTEM on that device can take the admin's
// session (Mandiant, 6 Nov 2024). Principals that already hold a Tier 0
// role are left out: they gain nothing. One finding per admin.
func (d *deriver) tier0Device(p *reach.Principal) {
	admins := d.tier0Admins()
	if _, ok := admins[p.ID]; ok || len(admins) == 0 {
		return
	}
	held := map[model.Capability]reach.Set{}
	for _, c := range codeCapabilities() {
		if r := p.Direct[c]; r != nil && r.Devices.Len() > 0 {
			held[c] = r.Devices
		}
	}
	if len(held) == 0 {
		return
	}
	ids := make([]string, 0, len(admins))
	for id := range admins {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, admin := range ids {
		var devices []string
		var caps []model.Capability
		for _, i := range d.res.Fleet.PrimaryDevices(admin) {
			dev := d.res.Fleet.Device(i)
			hit := false
			for _, c := range codeCapabilities() {
				if s, ok := held[c]; ok && s.Has(i) && runsOn(c, dev.OperatingSystem) {
					caps = append(caps, c)
					hit = true
				}
			}
			if hit {
				devices = append(devices, dev.DeviceName)
			}
		}
		if len(devices) == 0 {
			continue
		}
		sort.Strings(devices)
		slices.Sort(caps)
		caps = slices.Compact(caps)
		f := d.forPrincipal(p)
		f.Target, f.Role, f.Devices = d.name(admin), strings.Join(admins[admin], ", "), intp(len(devices))
		for _, c := range caps {
			ps, s := d.paths(p, c, direct)
			f.Paths = append(f.Paths, ps...)
			f.Score = max(f.Score, s)
		}
		f.Detail = fmt.Sprintf("%s can %s %s, the primary device of %s (%s). Code there runs with full rights on the device, where it can take %s's signed-in session and with it the role.",
			p.Name, codeVerb(caps), list(devices), d.name(admin), f.Role, d.name(admin))
		d.add(ReachTier0Device, f)
	}
}

// runsOn reports whether capability c runs code on a device with operating
// system os. Platform scripts and Remediations run on Windows, shell
// scripts on macOS; apps deploy to any platform. Reach itself does not
// model platforms, so this applies only here.
// Sources: https://learn.microsoft.com/intune/intune-service/apps/intune-management-extension
// (PowerShell scripts, Windows), .../fundamentals/remediations (Windows),
// .../apps/macos-shell-scripts (macOS).
func runsOn(c model.Capability, os string) bool {
	os = strings.ToLower(os)
	switch c {
	case model.CapRunPlatformScript, model.CapRunRemediation:
		return strings.HasPrefix(os, "windows")
	case model.CapRunShellScript:
		return strings.HasPrefix(os, "macos")
	}
	return true
}

// codeVerb: "run scripts on", "deploy apps to", or both.
func codeVerb(caps []model.Capability) string {
	scripts := slices.ContainsFunc(caps, model.Capability.IsScript)
	apps := slices.Contains(caps, model.CapDeployApp)
	switch {
	case scripts && apps:
		return "run scripts and deploy apps on"
	case apps:
		return "deploy apps to"
	}
	return "run scripts on"
}

// list joins names: "A", "A and B", "A, B and C".
func list(s []string) string {
	if len(s) == 1 {
		return s[0]
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}
