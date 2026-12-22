# Ex Machina report

> When your defense turns on you.

| | |
|---|---|
| Snapshot | `bluebook-scoped.exm.db` |
| Content hash | `66b8189ea4480c38adfdc89cd97ec27cfd1d5b9cbe3dbaa6ad90d253ebbe38be` |
| Collected | 2026-12-01T00:00:00Z |
| Graph API versions | beta: devices, intune_rbac, maa, maa_requests, scope_tags; v1.0: agent_identities, apps, auth_methods, autopilot, conditional_access, entra_devices, entra_pim, entra_roles, federated_credentials, groups, oauth_grants, pim_policies, sign_ins, users |
| Fleet | 120 devices, 20 personal |
| EXM-R-001 threshold | 10% of the fleet |
| Tool | exmachina v0.0.0-test |
| Findings | 29 (critical 11, high 13, medium 5, low 0) |

## Doomsday list

Every principal that can reach a managed device, by its highest path score. Brake is the top path's MAA protection; 2nd key says whether it can forge (`forge`) or add (`add`) an approver.

| # | Score | Principal | Devices | Personal | Brake | 2nd key | Capabilities | Top path |
|---:|---:|---|---:|---:|---|---|---|---|
| 1 | 100.0 | exmachina-reader | 120 | 20 | none | - | wipe, retire, run_remediation | wipe: exmachina-reader → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph |
| 2 | 87.5 | gary@scoped.bluebook.test | 120 | 20 | none | - | delete | delete: gary@scoped.bluebook.test → MemberOf → Ops-Global → HasIntuneRole → BlueBook Device Delete |
| 3 | 78.4 | olivia@scoped.bluebook.test | 45 | 5 | none | - | wipe, retire | wipe: olivia@scoped.bluebook.test → MemberOf → Ops-North → HasIntuneRole → BlueBook Remote Wipe |
| 4 | 62.3 | nora@scoped.bluebook.test | 40 | 0 | none | - | wipe, retire | wipe: nora@scoped.bluebook.test → MemberOf → Ops-South-AllDevices → HasIntuneRole → BlueBook Remote Wipe |
| 5 | 59.7 | sven@scoped.bluebook.test | 30 | 0 | none | - | wipe, retire | wipe: sven@scoped.bluebook.test → MemberOf → Ops-South → HasIntuneRole → BlueBook Remote Wipe |
| 6 | 59.3 | fred@scoped.bluebook.test | 5 | 5 | none | - | wipe, retire | wipe: fred@scoped.bluebook.test → MemberOf → Ops-Field → HasIntuneRole → BlueBook Remote Wipe |
| 7 | 59.3 | lars@scoped.bluebook.test | 5 | 5 | none | - | wipe, retire | wipe: lars@scoped.bluebook.test → MemberOf → Ops-Licensed → HasIntuneRole → BlueBook Remote Wipe |
| 8 | 51.6 | nina@scoped.bluebook.test | 12 | 0 | none | - | wipe, retire | wipe: nina@scoped.bluebook.test → MemberOf → Ops-Nested → HasIntuneRole → BlueBook Remote Wipe |

## Four Eyes coverage

Multi Admin Approval access policies per capability. `unproven` gets no protection credit (EXM-F-007).

| Capability | Status | Holders | Policies | Not documented | Excluded apps |
|---|---|---:|---|---|---|
| wipe | none | 7 | - | - | - |
| retire | none | 7 | - | - | - |
| delete | none | 1 | - | - | - |
| Windows platform scripts | none | 0 | - | - | - |
| Remediations | none | 1 | - | - | - |
| macOS shell scripts | none | 0 | - | - | - |
| apps | none | 0 | - | - | - |
| Intune RBAC | none | 0 | - | - | - |

## Findings

### EXM-R-001: Principal can wipe / retire / delete \>= threshold % of fleet with no MAA protection

Severity **critical**, 11 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-001.md).

- exmachina-reader can retire 120 of 120 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: exmachina-reader → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- exmachina-reader can wipe 120 of 120 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: exmachina-reader → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- gary@scoped.bluebook.test can delete 120 of 120 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers delete.
  - Path: gary@scoped.bluebook.test → MemberOf → Ops-Global → HasIntuneRole → BlueBook Device Delete
- nina@scoped.bluebook.test can retire 12 of 120 devices (10%), 0 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: nina@scoped.bluebook.test → MemberOf → Ops-Nested → HasIntuneRole → BlueBook Remote Wipe
- nina@scoped.bluebook.test can wipe 12 of 120 devices (10%), 0 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: nina@scoped.bluebook.test → MemberOf → Ops-Nested → HasIntuneRole → BlueBook Remote Wipe
- nora@scoped.bluebook.test can retire 40 of 120 devices (33.3%), 0 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: nora@scoped.bluebook.test → MemberOf → Ops-South-AllDevices → HasIntuneRole → BlueBook Remote Wipe
- nora@scoped.bluebook.test can wipe 40 of 120 devices (33.3%), 0 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: nora@scoped.bluebook.test → MemberOf → Ops-South-AllDevices → HasIntuneRole → BlueBook Remote Wipe
- olivia@scoped.bluebook.test can retire 45 of 120 devices (37.5%), 5 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: olivia@scoped.bluebook.test → MemberOf → Ops-North → HasIntuneRole → BlueBook Remote Wipe
- olivia@scoped.bluebook.test can wipe 45 of 120 devices (37.5%), 5 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: olivia@scoped.bluebook.test → MemberOf → Ops-North → HasIntuneRole → BlueBook Remote Wipe
- sven@scoped.bluebook.test can retire 30 of 120 devices (25%), 0 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: sven@scoped.bluebook.test → MemberOf → Ops-South → HasIntuneRole → BlueBook Remote Wipe
- sven@scoped.bluebook.test can wipe 30 of 120 devices (25%), 0 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: sven@scoped.bluebook.test → MemberOf → Ops-South → HasIntuneRole → BlueBook Remote Wipe

### EXM-F-001: No MAA policy covers device wipe / retire / delete

Severity **high**, 3 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-001.md).

- No Multi Admin Approval access policy covers delete. 1 principal can delete devices without a second administrator's approval.
- No Multi Admin Approval access policy covers retire. 7 principals can retire devices without a second administrator's approval.
- No Multi Admin Approval access policy covers wipe. 7 principals can wipe devices without a second administrator's approval.

### EXM-F-002: No MAA policy covers scripts

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-002.md).

- No Multi Admin Approval access policy covers scripts. 1 principal can deploy Windows platform scripts, Remediations or macOS shell scripts without a second administrator's approval.

### EXM-F-003: No MAA policy covers apps

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-003.md).

- No Multi Admin Approval access policy covers deploy_app. 0 principals can deploy apps without a second administrator's approval.

### EXM-F-004: No MAA policy covers Intune RBAC role changes

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-004.md).

- No Multi Admin Approval access policy covers change_rbac. 0 principals can change Intune roles and role assignments without a second administrator's approval.

### EXM-R-002: App-only identity holds a destructive capability (no human sign-in needed)

Severity **high**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-002.md).

- exmachina-reader is an app-only identity. Anyone holding its credentials can retire 120 devices (20 personal) without signing in.
  - Path: exmachina-reader → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- exmachina-reader is an app-only identity. Anyone holding its credentials can wipe 120 devices (20 personal) without signing in.
  - Path: exmachina-reader → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph

### EXM-R-004: Personal devices fall inside a destructive blast radius

Severity **high**, 5 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-004.md).

- exmachina-reader can wipe, retire or delete 20 personal devices (of 120 devices in reach). Personal devices hold employees' own data.
  - Path: exmachina-reader → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
  - 1 more path in the JSON report.
- fred@scoped.bluebook.test can wipe, retire or delete 5 personal devices (of 5 devices in reach). Personal devices hold employees' own data.
  - Path: fred@scoped.bluebook.test → MemberOf → Ops-Field → HasIntuneRole → BlueBook Remote Wipe
  - 1 more path in the JSON report.
- gary@scoped.bluebook.test can wipe, retire or delete 20 personal devices (of 120 devices in reach). Personal devices hold employees' own data.
  - Path: gary@scoped.bluebook.test → MemberOf → Ops-Global → HasIntuneRole → BlueBook Device Delete
- lars@scoped.bluebook.test can wipe, retire or delete 5 personal devices (of 5 devices in reach). Personal devices hold employees' own data.
  - Path: lars@scoped.bluebook.test → MemberOf → Ops-Licensed → HasIntuneRole → BlueBook Remote Wipe
  - 1 more path in the JSON report.
- olivia@scoped.bluebook.test can wipe, retire or delete 5 personal devices (of 45 devices in reach). Personal devices hold employees' own data.
  - Path: olivia@scoped.bluebook.test → MemberOf → Ops-North → HasIntuneRole → BlueBook Remote Wipe
  - 1 more path in the JSON report.

### EXM-F-005: No MAA policy protects MAA policy changes themselves

Severity **medium**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-005.md).

- The tenant has no Multi Admin Approval access policy, so nothing protects the creation or change of access policies. Intune protects access policy changes automatically once a policy exists.

### EXM-R-006: Intune role assignment scoped to all devices or all users

Severity **medium**, 3 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-006.md).

- The Intune role assignment Delete - All devices gives BlueBook Device Delete (delete) with scope allDevices, which reaches 120 devices (20 personal). Scope it to device groups instead.
- The Intune role assignment Wipe - All devices South tag gives BlueBook Remote Wipe (wipe, retire) with scope allDevices, which reaches 40 devices (0 personal). Scope it to device groups instead.
- The Intune role assignment Wipe - All licensed users gives BlueBook Remote Wipe (wipe, retire) with scope allLicensedUsers, which reaches 5 devices (5 personal). Scope it to device groups instead.

### EXM-R-008: Ex Machina's own token holds write permissions

Severity **medium**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-008.md).

- The identity that collected this snapshot holds write permissions: DeviceManagementManagedDevices.PrivilegedOperations.All. Ex Machina only reads; use an identity with the read permissions in docs/permissions.md.

---

[Methodology](https://github.com/danielguillaumont/ex-machina/blob/main/docs/methodology.md). Read-only. No changes were made to your tenant.
