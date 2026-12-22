package findings

import (
	"fmt"
	"slices"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
)

// rebuildExamples is how many device names EXM-R-015 lists.
const rebuildExamples = 5

// EXM-R-015: company-owned Windows devices that some identity can wipe
// have no Windows Autopilot registration (ADR-036). Autopilot is how a
// wiped Windows device sets itself up again with no one at the desk. The
// finding is tenant-wide and needs Autopilot data: it is derived only when
// the tenant has at least one registration, so a tenant that rebuilds some
// other way is not flagged for not using Autopilot at all.
func (d *deriver) rebuild() {
	if len(d.snap.AutopilotDevices) == 0 {
		return
	}
	byManaged, byEntra := map[string]bool{}, map[string]bool{}
	for _, a := range d.snap.AutopilotDevices {
		if a.ManagedDeviceID != "" {
			byManaged[a.ManagedDeviceID] = true
		}
		if a.AzureADDeviceID != "" {
			byEntra[strings.ToLower(a.AzureADDeviceID)] = true
		}
	}
	var wipeable reach.Set
	holders := 0
	for _, p := range d.res.Principals {
		s := p.Any[model.CapWipe]
		if s.Len() == 0 {
			continue
		}
		holders++
		wipeable = wipeable.Union(s)
	}
	fleet := d.res.Fleet
	var in, missing int
	var names []string
	wipeable.Each(func(i int) {
		dev := fleet.Device(i)
		if dev.OwnerType != "company" || !strings.EqualFold(dev.OperatingSystem, "Windows") {
			return
		}
		in++
		if byManaged[dev.ID] || (dev.AzureADDeviceID != "" && byEntra[strings.ToLower(dev.AzureADDeviceID)]) {
			return
		}
		missing++
		names = append(names, dev.DeviceName)
	})
	if missing == 0 {
		return
	}
	slices.Sort(names)
	examples := names
	if len(examples) > rebuildExamples {
		examples = examples[:rebuildExamples]
	}
	more := ""
	if len(names) > len(examples) {
		more = fmt.Sprintf(" and %d more", len(names)-len(examples))
	}
	f := Finding{Devices: intp(missing), Personal: intp(0)}
	f.Detail = fmt.Sprintf("%d of the %d company-owned Windows devices that %d %s can wipe have no Windows Autopilot registration (%s%s). "+
		"After a wipe, each needs someone to set it up again by hand; Autopilot devices can set themselves up. The tenant has %d Autopilot %s.",
		missing, in, holders, plural(holders, "identity", "identities"), strings.Join(examples, ", "), more,
		len(d.snap.AutopilotDevices), plural(len(d.snap.AutopilotDevices), "registration", "registrations"))
	d.add(ReachNoRebuild, f)
}
