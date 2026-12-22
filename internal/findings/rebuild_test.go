package findings

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

func TestRebuild(t *testing.T) {
	base := fixtureSnapshot(t, filepath.Join(fixturesRoot, "bluebook-small"))
	windows := func(snap *store.Snapshot) []store.ManagedDevice {
		var out []store.ManagedDevice
		for _, d := range snap.ManagedDevices {
			if d.OperatingSystem == "Windows" && d.OwnerType == "company" {
				out = append(out, d)
			}
		}
		return out
	}
	for _, tt := range []struct {
		name string
		edit func(snap *store.Snapshot)
		want string // detail prefix; "" means no finding
	}{
		{"every device registered", func(*store.Snapshot) {}, ""},
		{"no Autopilot data", func(s *store.Snapshot) { s.AutopilotDevices = nil }, ""},
		{"two missing", func(s *store.Snapshot) { s.AutopilotDevices = s.AutopilotDevices[2:] }, "2 of the 250 company-owned Windows devices"},
		{"matched by Entra device ID", func(s *store.Snapshot) {
			w := windows(s)
			s.AutopilotDevices = s.AutopilotDevices[:0]
			for i, d := range w {
				a := store.AutopilotDevice{ID: d.ID + "-ap", AzureADDeviceID: strings.ToUpper(d.AzureADDeviceID)}
				if i == 0 {
					a.AzureADDeviceID = ""
				}
				s.AutopilotDevices = append(s.AutopilotDevices, a)
			}
		}, "1 of the 250 company-owned Windows devices"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			snap := *base
			snap.AutopilotDevices = append([]store.AutopilotDevice(nil), base.AutopilotDevices...)
			tt.edit(&snap)
			f := find(derive(t, &snap, 10), ReachNoRebuild, "", "")
			switch {
			case tt.want == "" && f != nil:
				t.Errorf("unexpected finding: %s", f.Detail)
			case tt.want != "" && (f == nil || !strings.HasPrefix(f.Detail, tt.want)):
				t.Errorf("finding = %+v, want detail starting %q", f, tt.want)
			}
		})
	}
}
