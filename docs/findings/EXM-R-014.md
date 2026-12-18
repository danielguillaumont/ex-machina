# EXM-R-014: Can read Windows LAPS passwords or BitLocker recovery keys

| | |
|---|---|
| Severity | high |
| Varies | medium when the principal reads only BitLocker keys, or LAPS passwords only after PIM activation |
| Status | derived from Entra role assignments, custom role permissions and Graph app permissions |
| Since | Unreleased |
| ATT&CK | [T1555](https://attack.mitre.org/techniques/T1555/) Credentials from Password Stores, [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Valid Accounts: Local Accounts |

## What it is

A user or app can read device secrets that Microsoft Entra ID stores:

- **Windows LAPS passwords.** The local administrator password of an
  Entra-joined Windows device. Anyone who can sign in to the device with it
  has full control.
- **BitLocker recovery keys.** The key that unlocks a device's encrypted
  disk. Anyone who holds the device or its disk can read its data.

One finding is reported per principal. Its role field names every role or
permission that gives the access.

## Why it matters

Ex Machina's other Reach findings are about Intune: wipe, retire, delete,
scripts and apps. Reading these secrets is a Microsoft Entra directory
action instead. Intune RBAC scope does not limit it. Multi Admin Approval
protects apps, compliance and configuration policies, device actions (wipe,
retire, delete), RBAC, scripts and device categories, as Microsoft Learn
lists them. It has no policy for these reads. A tenant that has locked
down every Intune action with MAA can still hand out local admin on every
Windows device this way.

Learn's role tables show how wide the BitLocker read is. Global Reader and
Security Reader, both read-only roles, can read recovery keys.

## How it is derived

- `catalogs/device_secrets.yaml` lists, for each secret, the directory
  action, the Graph application permission and the built-in roles that hold
  the action. The roles come from each role's permission table in the Entra
  permissions reference (read 2026-12-18):
  - LAPS password (`microsoft.directory/deviceLocalCredentials/password/read`,
    `DeviceLocalCredential.Read.All`): Global Administrator, Intune
    Administrator, Cloud Device Administrator.
  - BitLocker key (`microsoft.directory/bitlockerKeys/key/read`,
    `BitlockerKey.Read.All`): those three, plus Helpdesk Administrator,
    Security Administrator, Security Reader and Global Reader.
- Custom Entra roles count when their `rolePermissions` hold the directory
  action. The `entra_roles` collector reads them with `$select=rolePermissions`
  and stores the actions of custom roles (snapshot schema 6). A permission
  with a condition is not counted.
- Roles held through a group reach the group's transitive members.
- Only tenant-wide role assignments count. A role scoped to an
  administrative unit reaches the devices in that unit, and is not reported.
- Severity is high when the principal can read LAPS passwords without PIM
  activation, and medium otherwise.
- Global Administrators are left out. They can do everything, and EXM-R-005
  reports them. Disabled accounts are left out too.
- The device count is the number of Windows devices Intune manages. It is
  an upper bound: LAPS passwords exist only for Entra-joined devices that
  back them up to Entra ID, and keys only for disks that BitLocker protects.
- `DeviceLocalCredential.ReadBasic.All` and `BitlockerKey.ReadBasic.All`
  return metadata, not secrets, and are not counted.

In `bluebook-small`, mia reads LAPS passwords through the custom role
BlueBook Device Support, and kyoko through Intune Administrator: both are
high. ava (Intune Administrator) and omar (Cloud Device Administrator) are
only eligible, and audrey (Global Reader) and the BlueBook Recovery Portal
app read only BitLocker keys: all four are medium. A Cloud Device
Administrator scoped to an administrative unit and an app with
`BitlockerKey.ReadBasic.All` are not reported.

## How to fix it

- Give LAPS password access through PIM-eligible roles only, with approval.
  Scope Cloud Device Administrator to an administrative unit of the devices
  each team supports.
- Remove Global Reader and Security Reader from people who do not need to
  read recovery keys. Both roles can read them.
- Replace `DeviceLocalCredential.Read.All` and `BitlockerKey.Read.All` on
  apps with the `ReadBasic` permissions when the app needs only metadata.
- Watch the Entra audit log: reading a BitLocker key with `$select=key`
  writes an audit entry.

## References

- Windows LAPS in Microsoft Entra ID (roles, custom role actions): <https://learn.microsoft.com/entra/identity/devices/howto-manage-local-admin-passwords>
- Microsoft Graph, Get deviceLocalCredentialInfo: <https://learn.microsoft.com/graph/api/devicelocalcredentialinfo-get?view=graph-rest-1.0>
- Microsoft Graph, Get bitlockerRecoveryKey: <https://learn.microsoft.com/graph/api/bitlockerrecoverykey-get?view=graph-rest-1.0>
- Microsoft Entra built-in roles: <https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference>
- Multi Admin Approval, protected resources: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
