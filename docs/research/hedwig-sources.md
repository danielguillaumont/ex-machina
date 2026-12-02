# Hedwig: what Microsoft documents (read 2026-12-02)

Every fact below was read on Microsoft Learn on 2026-12-02. Dates in brackets are each page's own date.

## Graph: remote action state

- `managedDevice.deviceActionResults` exists in v1.0 and beta: "List of ComplexType deviceActionResult objects. This property is read-only." [2024-10-10]
  https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-manageddevice?view=graph-rest-1.0
- `deviceActionResult` has four properties, the same in v1.0 and beta: `actionName` (String), `actionState` (actionState), `startDateTime` and `lastUpdatedDateTime` (DateTimeOffset). [2024-08-01]
  https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-deviceactionresult?view=graph-rest-1.0
- `actionState` values: none, pending, canceled, active, done, failed, notSupported. [2024-08-01]
  https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-actionstate?view=graph-rest-1.0
- **Not documented:** the values of `actionName`. The only example is the placeholder "Action Name value". → V2-002.
- **Not documented:** whether `$select=deviceActionResults` works. The GET page says only that it supports OData query parameters. → V2-002.
- Permissions for `GET managedDevice`: `DeviceManagementManagedDevices.Read.All` (least), or `.ReadWrite.All`. [2024-08-01]
  https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-get?view=graph-rest-1.0
- Beta also has `GET /deviceManagement/remoteActionAudits` (`remoteActionAudit`: `action` of type `remoteAction`, `actionState`, `managedDeviceId`, `initiatedByUserPrincipalName`, `requestDateTime`, and more). `remoteAction` has `factoryReset`, `removeCompanyData` and `delete`, but no member called `wipe` or `retire`. Mapping wipe to `factoryReset` and retire to `removeCompanyData` is an inference from the descriptions; no page states it. [2024-08-01]
  https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-remoteactionaudit?view=graph-rest-beta
  https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-remoteaction?view=graph-rest-beta
  Hedwig does not use this yet. It is beta only, and it would tell us who sent the action. That is a candidate for a later version.
- A wipe or retire can stay "Pending": "Devices don't always report their status back to the Intune service before a reset or removal is started." [2026-03-30]
  https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-management/troubleshoot-device-actions

## Windows: device-side events

- The MDM Admin channel is `Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin`, logged by default. [2025-08-04]
  https://learn.microsoft.com/en-us/windows/client-management/mdm-collect-logs
- The only documented RemoteWipe event is a failure: event 400, "MDM ConfigurationManager: Command failure status", with Provider Name `(RemoteWipe)`, Command Type `(CmdType_Execute)` and CSP URI `(./Vendor/MSFT/RemoteWipe/doWipe)` in the details. [2026-03-30]
  https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-management/remotewipe-fails-sending-dowipe-command
- The RemoteWipe CSP nodes are `doWipe`, `doWipeCloud`, `doWipeCloudPersistProvisionedData`, `doWipeCloudPersistUserData`, `doWipePersistProvisionedData`, `doWipePersistUserData`, `doWipeProtected` and `AutomaticRedeployment`. The page names no event log. [2026-10-14]
  https://learn.microsoft.com/en-us/windows/client-management/mdm/remotewipe-csp
- **Not documented:** a success event for a wipe, a push-button reset or an MDM unenrollment. The unenrollment page documents only the server-side alert 1226. The only enrollment events documented are 75 and 76 (autoenrollment succeeded and failed). → V2-003.
  https://learn.microsoft.com/en-us/windows/client-management/disconnecting-from-mdm-unenrollment
  https://learn.microsoft.com/en-us/windows/client-management/mdm-diagnose-enrollment
