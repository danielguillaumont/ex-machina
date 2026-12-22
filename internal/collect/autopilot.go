package collect

import (
	"context"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// autopilotIdentity is the part of a windowsAutopilotDeviceIdentity that Ex
// Machina reads (intune-enrollment-windowsautopilotdeviceidentity, v1.0).
type autopilotIdentity struct {
	ID              string `json:"id"`
	ManagedDeviceID string `json:"managedDeviceId"`
	AADDeviceID     string `json:"azureActiveDirectoryDeviceId"`
	GroupTag        string `json:"groupTag"`
}

// collectAutopilot reads the Windows Autopilot device registrations. It is
// optional: it needs DeviceManagementServiceConfig.Read.All, and without it
// EXM-R-015 is not derived.
func collectAutopilot(ctx context.Context, r *run) (int, error) {
	var recs []any
	err := list(ctx, r, endpoints.AutopilotDevices, func(a autopilotIdentity) error {
		recs = append(recs, store.AutopilotDevice{ID: a.ID, ManagedDeviceID: a.ManagedDeviceID, AzureADDeviceID: a.AADDeviceID, GroupTag: a.GroupTag})
		return nil
	})
	if err != nil {
		return 0, err
	}
	b := r.buffer(ctx)
	return len(recs), finish(b, b.add(recs...))
}
