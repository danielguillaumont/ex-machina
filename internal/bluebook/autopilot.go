package bluebook

import (
	"fmt"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// autopilot resolves Spec.Autopilot to devices.
func (t *Tenant) autopilot() error {
	names, err := expandAll(t.Spec.Autopilot)
	if err != nil {
		return fmt.Errorf("bluebook: autopilot: %w", err)
	}
	for _, n := range names {
		d, ok := t.devices[n]
		if !ok {
			return fmt.Errorf("bluebook: autopilot: unknown device %q", n)
		}
		t.Autopilot = append(t.Autopilot, d)
	}
	return nil
}

func (t *Tenant) autopilotID(d *Device) string { return guid(t.Spec.Name, "autopilot", d.Name) }

// autopilotRecords returns the records the autopilot collector stores.
func (t *Tenant) autopilotRecords() []store.AutopilotDevice {
	out := make([]store.AutopilotDevice, 0, len(t.Autopilot))
	for _, d := range t.Autopilot {
		out = append(out, store.AutopilotDevice{ID: t.autopilotID(d), ManagedDeviceID: d.ManagedID, AzureADDeviceID: d.DeviceID})
	}
	return out
}

func (w *writer) autopilot() {
	if w.t.Spec.Autopilot == nil {
		w.forbidden(endpoints.AutopilotDevices, "DeviceManagementServiceConfig.Read.All not granted")
		return
	}
	items := make([]obj, 0, len(w.t.Autopilot))
	for _, d := range w.t.Autopilot {
		items = append(items, obj{"@odata.type": "#microsoft.graph.windowsAutopilotDeviceIdentity", "id": w.t.autopilotID(d),
			"groupTag": "", "serialNumber": "SN-" + d.Name, "manufacturer": "BlueBook", "model": "Nathan 1",
			"enrollmentState": "enrolled", "azureActiveDirectoryDeviceId": d.DeviceID, "managedDeviceId": d.ManagedID,
			"displayName": d.Name})
	}
	w.list(endpoints.AutopilotDevices, "", items)
}
