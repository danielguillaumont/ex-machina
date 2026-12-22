# ADR-036: Rebuild readiness (EXM-R-015)

Status: accepted, 2026-12-22

## Context

BUILD_PLAN.md Session 4 (Recover) includes checks that devices can rebuild
themselves after a wipe. Most of Session 4 needs a lab: timed rebuild
drills and signed configuration snapshots. One part needs only a read: which
devices at risk are registered in Windows Autopilot. Graph lists the
registrations at `GET /deviceManagement/windowsAutopilotDeviceIdentities`
(v1.0), with `DeviceManagementServiceConfig.Read.All` as the least
privileged permission (Microsoft Learn, read 2026-12-22).

## Decisions

1. **Optional collector.** `autopilot` is optional. Without the permission
   it is recorded as skipped and EXM-R-015 is not derived. Snapshot schema 8
   adds `autopilot_devices` (ID, managed device ID, Entra device ID, group
   tag). Serial numbers and hardware details are not stored.
2. **Only where Autopilot is in use.** The finding needs at least one
   registration. A tenant with none may rebuild some other way (imaging,
   Windows Backup for Organizations), and flagging every device there
   would be noise. Coverage gaps where Autopilot is in use are a clear,
   fixable signal.
3. **Wipe only.** Retire and delete do not erase the device, so they do
   not leave it needing a rebuild. Devices at risk are the union of the
   wipe reach of every principal, including escalation paths.
4. **Company-owned Windows only.** Autopilot is for Windows, and personal
   devices are not registered.
5. **Medium, modelled.** It makes a wipe last longer; it does not make one
   possible. Registration is not proof that a rebuild works: the profile,
   network and apps can still fail. A Session 4 drill is what would
   measure that.

## Consequences

- `docs/permissions.md` lists one more optional permission.
- The device names in the finding are sorted, and at most 5 are listed.
