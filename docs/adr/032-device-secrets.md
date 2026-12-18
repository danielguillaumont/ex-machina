# ADR-032: Device secrets readers (EXM-R-014)

- Status: accepted
- Date: 2026-12-18

## Context

Every Reach finding so far follows Intune: device actions, scripts, apps
and RBAC. An attacker who can read a device's Windows LAPS password signs
in to it as local administrator without touching Intune. One who can read a
BitLocker recovery key unlocks a stolen disk. Both secrets live in Entra
ID. Intune RBAC scope does not limit who reads them, and Multi Admin
Approval has no policy for them: Learn lists apps, compliance and
configuration policies, device actions, RBAC, scripts and device
categories as what MAA protects.

## Decision

- New catalog `device_secrets.yaml`. For each secret it gives the directory
  action, the Graph application permission and the built-in roles. The
  role lists were read from each role's permission table in the Entra
  permissions reference (MicrosoftDocs `entra-docs`, 2026-12-18): three
  roles read LAPS passwords, seven read BitLocker keys, including Global
  Reader and Security Reader.
- These are not new powers or capabilities. Neither leads to wipe or
  script reach, so the reach engine, its paths and its scores do not
  change. EXM-R-014 resolves holders itself: role assignments (through
  groups too), custom role actions and app permissions.
- Custom roles need their actions. The `entra_roles` collector adds
  `rolePermissions` to its `$select` and stores the actions of custom roles
  only, in a new table `entra_role_permissions` (snapshot schema 6).
  Built-in roles stay in the catalogs, which carry sources. A permission
  with a condition is not counted (Graph: conditions are not supported for
  custom roles; V-034).
- Severity: high for LAPS access without PIM activation, which is local
  admin on every Entra-joined Windows device. Medium for BitLocker keys
  only (they need the device or its disk) or for access that needs
  activation.
- Global Administrators are left out: EXM-R-005 reports them, and listing
  everything they can do adds noise.
- The device count is Intune's Windows devices, as an upper bound. Ex
  Machina does not list which devices have a backed-up password or key:
  that needs `DeviceLocalCredential.ReadBasic.All` and
  `BitlockerKey.ReadBasic.All`, and the finding does not depend on it.

## Consequences

- Role assignments scoped to an administrative unit are not reported. A
  Cloud Device Administrator scoped to an AU reads LAPS passwords for its
  devices, so this undercounts. Modelling AU device membership is a
  separate change.
- A device's registered owner can read its own BitLocker key. That is
  expected and not modelled.
- Intune Administrators now get an EXM-R-014 finding as well as their
  Intune findings. It is the one part of their access that MAA cannot
  cover.
