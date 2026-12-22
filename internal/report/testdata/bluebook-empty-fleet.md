# Ex Machina report

> When your defense turns on you.

| | |
|---|---|
| Snapshot | `bluebook-empty-fleet.exm.db` |
| Content hash | `987de3b518892f88a2a6c6774f10caf50cc3b7194ec7f758b181b648fd91bc0f` |
| Collected | 2026-12-01T00:00:00Z |
| Graph API versions | beta: devices, intune_rbac, maa, maa_requests, scope_tags; v1.0: agent_identities, apps, auth_methods, autopilot, conditional_access, entra_devices, entra_pim, entra_roles, federated_credentials, groups, oauth_grants, pim_policies, sign_ins, users |
| Fleet | 0 devices, 0 personal |
| EXM-R-001 threshold | 10% of the fleet |
| Tool | exmachina v0.0.0-test |
| Findings | 13 (critical 0, high 11, medium 2, low 0) |

## Doomsday list

No principal can reach a managed device.

## Four Eyes coverage

Multi Admin Approval access policies per capability. `unproven` gets no protection credit (EXM-F-007).

| Capability | Status | Holders | Policies | Not documented | Excluded apps |
|---|---|---:|---|---|---|
| wipe | none | 5 | - | - | - |
| retire | none | 5 | - | - | - |
| delete | none | 2 | - | - | - |
| Windows platform scripts | none | 2 | - | - | - |
| Remediations | none | 3 | - | - | - |
| macOS shell scripts | none | 2 | - | - | - |
| apps | none | 2 | - | - | - |
| Intune RBAC | none | 2 | - | - | - |

## Findings

### EXM-F-001: No MAA policy covers device wipe / retire / delete

Severity **high**, 3 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-001.md).

- No Multi Admin Approval access policy covers delete. 2 principals can delete devices without a second administrator's approval. The tenant has no managed devices yet, so this counts every principal that holds the capability: each one reaches the devices enrolled later in its scope.
- No Multi Admin Approval access policy covers retire. 5 principals can retire devices without a second administrator's approval. The tenant has no managed devices yet, so this counts every principal that holds the capability: each one reaches the devices enrolled later in its scope.
- No Multi Admin Approval access policy covers wipe. 5 principals can wipe devices without a second administrator's approval. The tenant has no managed devices yet, so this counts every principal that holds the capability: each one reaches the devices enrolled later in its scope.

### EXM-F-002: No MAA policy covers scripts

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-002.md).

- No Multi Admin Approval access policy covers scripts. 3 principals can deploy Windows platform scripts, Remediations or macOS shell scripts without a second administrator's approval. The tenant has no managed devices yet, so this counts every principal that holds the capability: each one reaches the devices enrolled later in its scope.

### EXM-F-003: No MAA policy covers apps

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-003.md).

- No Multi Admin Approval access policy covers deploy_app. 2 principals can deploy apps without a second administrator's approval. The tenant has no managed devices yet, so this counts every principal that holds the capability: each one reaches the devices enrolled later in its scope.

### EXM-F-004: No MAA policy covers Intune RBAC role changes

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-004.md).

- No Multi Admin Approval access policy covers change_rbac. 2 principals can change Intune roles and role assignments without a second administrator's approval. The tenant has no managed devices yet, so this counts every principal that holds the capability: each one reaches the devices enrolled later in its scope.

### EXM-R-002: App-only identity holds a destructive capability (no human sign-in needed)

Severity **high**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-002.md).

- Device Cleanup is an app-only identity that holds retire. The tenant has no managed devices yet, so it reaches none today, but anyone holding its credentials will be able to retire the devices enrolled later in its scope without signing in.
  - Path: Device Cleanup → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- Device Cleanup is an app-only identity that holds wipe. The tenant has no managed devices yet, so it reaches none today, but anyone holding its credentials will be able to wipe the devices enrolled later in its scope without signing in.
  - Path: Device Cleanup → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph

### EXM-R-005: Standing (non-PIM) Global Admin / Intune Admin assignments

Severity **high**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-005.md).

- kyoko@emptyfleet.bluebook.test holds Intune Administrator permanently. It needs no PIM activation, approval or time limit.
- nathan@emptyfleet.bluebook.test holds Global Administrator permanently. It needs no PIM activation, approval or time limit.

### EXM-R-014: Can read Windows LAPS passwords or BitLocker recovery keys

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-014.md).

- kyoko@emptyfleet.bluebook.test can read Windows LAPS passwords and BitLocker recovery keys through Intune Administrator, for every Windows device joined later (the tenant has none today). Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.

### EXM-F-005: No MAA policy protects MAA policy changes themselves

Severity **medium**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-005.md).

- The tenant has no Multi Admin Approval access policy, so nothing protects the creation or change of access policies. Intune protects access policy changes automatically once a policy exists.

### EXM-R-006: Intune role assignment scoped to all devices or all users

Severity **medium**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-006.md).

- The Intune role assignment Helpdesk - all devices gives Help Desk Operator (wipe, retire) with scope allDevices, which will reach every device enrolled later (the tenant has none today). Scope it to device groups instead.

---

[Methodology](https://github.com/danielguillaumont/ex-machina/blob/main/docs/methodology.md). Read-only. No changes were made to your tenant.
