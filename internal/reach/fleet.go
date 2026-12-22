package reach

import (
	"fmt"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Intune role assignment scope types (Graph beta scopeType values, quoted in
// docs/research/permissions.md §4).
const (
	ScopeResource                  = "resourceScope"
	ScopeAllDevices                = "allDevices"
	ScopeAllLicensedUsers          = "allLicensedUsers"
	ScopeAllDevicesAndLicensedUser = "allDevicesAndLicensedUsers"
)

// DefaultScopeTagID is the built-in Default scope tag. Intune adds it to
// every untagged object.
// Confirmed as "0" with isBuiltIn true in a lab tenant on 2026-12-22 (V-009,
// resolved in docs/verify-list.md).
const DefaultScopeTagID = "0"

const ownerPersonal = "personal"

// Fleet indexes the managed devices of a snapshot for set arithmetic.
type Fleet struct {
	devices  []store.ManagedDevice
	all      Set
	personal Set
	byTag    map[string]Set
	byUser   map[string][]int // primary user -> device indexes (a few each; a Set per user would cost fleet/8 bytes)
	withUser Set              // devices that have a primary user
	byGroup  map[string]Set   // group -> device members (transitive)
	users    map[string][]string
	warnings []string
}

// NewFleet indexes snap's managed devices, scope tags and group membership.
func NewFleet(snap *store.Snapshot) *Fleet {
	f := &Fleet{byTag: map[string]Set{}, byUser: map[string][]int{}, byGroup: map[string]Set{}, users: map[string][]string{}}
	f.devices = append(f.devices, snap.ManagedDevices...)
	// Stable order, so device indexes and set output never depend on
	// collection order.
	sort.Slice(f.devices, func(i, j int) bool { return f.devices[i].ID < f.devices[j].ID })

	byDeviceID := map[string]int{}
	for i, d := range f.devices {
		f.all.Add(i)
		if d.OwnerType == ownerPersonal {
			f.personal.Add(i)
		}
		tags := d.ScopeTagIDs
		if len(tags) == 0 {
			tags = []string{DefaultScopeTagID}
		}
		for _, t := range tags {
			s := f.byTag[t]
			s.Add(i)
			f.byTag[t] = s
		}
		if d.UserID != "" {
			f.byUser[d.UserID] = append(f.byUser[d.UserID], i)
			f.withUser.Add(i)
		}
		if d.AzureADDeviceID != "" {
			byDeviceID[d.AzureADDeviceID] = i
		}
	}

	// Group members list Entra device objects by object ID; managed devices
	// carry the Entra deviceId. EntraDevices joins the two.
	// TODO(verify): azureADDeviceId equals device.deviceId (V-010).
	byObject := map[string]int{}
	for _, d := range snap.EntraDevices {
		if i, ok := byDeviceID[d.DeviceID]; ok {
			byObject[d.ID] = i
		}
	}
	unmanaged := 0
	for _, m := range snap.GroupMembers {
		if !m.Transitive {
			continue
		}
		switch m.MemberType {
		case "device":
			i, ok := byObject[m.MemberID]
			if !ok {
				unmanaged++ // an Entra device not managed by Intune
				continue
			}
			s := f.byGroup[m.GroupID]
			s.Add(i)
			f.byGroup[m.GroupID] = s
		case "user":
			f.users[m.GroupID] = append(f.users[m.GroupID], m.MemberID)
		}
	}
	if unmanaged > 0 {
		f.warnings = append(f.warnings, fmt.Sprintf("%d group device memberships point at devices that are not Intune-managed; they are not counted", unmanaged))
	}
	return f
}

// Size returns the number of managed devices.
func (f *Fleet) Size() int { return len(f.devices) }

// PersonalSize returns the number of personal devices.
func (f *Fleet) PersonalSize() int { return f.personal.Len() }

// All returns every device.
func (f *Fleet) All() Set { return f.all }

// Count returns the devices in s and how many of them are personal.
func (f *Fleet) Count(s Set) (devices, personal int) {
	return s.Len(), s.Intersect(f.personal).Len()
}

// Warnings returns notes about data that could not be counted.
func (f *Fleet) Warnings() []string { return f.warnings }

// ForAssignment returns the devices an Intune role assignment reaches
// (docs/methodology.md, "Device counting"; modelled, V-011, V-014, V-015):
//
//	scope: resourceScope -> devices in the scope groups (transitive), plus
//	                        devices whose primary user is in them
//	       allDevices, allDevicesAndLicensedUsers -> every device
//	       allLicensedUsers -> every device with a primary user
//	tags:  if the assignment has scope tags, keep devices that carry at
//	       least one of them (untagged devices carry Default)
func (f *Fleet) ForAssignment(a store.IntuneRoleAssignment) Set {
	var scope Set
	switch a.ScopeType {
	case ScopeAllDevices, ScopeAllDevicesAndLicensedUser:
		scope = f.all
	case ScopeAllLicensedUsers:
		scope = f.withUser
	case ScopeResource, "":
		// Built in place: a new Set per member user made this the largest
		// allocation of a 100,000-device analysis (docs/performance.md).
		for _, g := range a.ResourceScopes {
			scope.UnionWith(f.byGroup[g])
			for _, u := range f.users[g] {
				for _, i := range f.byUser[u] {
					scope.Add(i)
				}
			}
		}
	default:
		// An unknown future scope type: assume the worst and say so.
		f.warnings = append(f.warnings, fmt.Sprintf("Intune role assignment %s has unknown scopeType %q; counted as all devices", a.ID, a.ScopeType))
		scope = f.all
	}
	if len(a.ScopeTagIDs) == 0 {
		return scope
	}
	var tagged Set
	for _, t := range a.ScopeTagIDs {
		tagged.UnionWith(f.byTag[t])
	}
	return scope.Intersect(tagged)
}

// PrimaryDevices returns the indexes of the devices whose primary user is
// userID, in index order.
func (f *Fleet) PrimaryDevices(userID string) []int { return f.byUser[userID] }

// Device returns the device at index i.
func (f *Fleet) Device(i int) store.ManagedDevice { return f.devices[i] }
