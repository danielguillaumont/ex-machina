# Ex Machina report

> When your defense turns on you.

| | |
|---|---|
| Snapshot | `bluebook-agents.exm.db` |
| Content hash | `3fc52476646d520c8bf42d2e6fc17abb8224e7c47de53b43e7fcb37924d88912` |
| Collected | 2026-12-01T00:00:00Z |
| Fleet | 40 devices, 10 personal |
| EXM-R-001 threshold | 10% of the fleet |
| Tool | exmachina v0.0.0-test |
| Findings | 23 (critical 5, high 14, medium 4, low 0) |

## Doomsday list

Every principal that can reach a managed device, by its highest path score. Brake is the top path's MAA protection; 2nd key says whether it can forge (`forge`) or add (`add`) an approver.

| # | Score | Principal | Devices | Personal | Brake | 2nd key | Capabilities | Top path |
|---:|---:|---|---:|---:|---|---|---|---|
| 1 | 100.0 | BlueBook Copilot Connector | 40 | 10 | none | - | wipe, retire, run_remediation | retire: BlueBook Copilot Connector → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph |
| 2 | 100.0 | BlueBook Fleet Agent | 40 | 10 | none | - | delete | delete: BlueBook Fleet Agent → HasAppPermission (DeviceManagementManagedDevices.ReadWrite.All) → Microsoft Graph |
| 3 | 100.0 | BlueBook MCP Automation | 40 | 10 | none | - | wipe, retire, run_remediation | wipe: BlueBook MCP Automation → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph |
| 4 | 56.6 | ivy@agents.bluebook.test | 10 | 0 | none | - | retire | retire: ivy@agents.bluebook.test → MemberOf → Ops-Agents → HasIntuneRole → BlueBook Kiosk Retire |

## Four Eyes coverage

Multi Admin Approval access policies per capability. `unproven` gets no protection credit (EXM-F-007).

| Capability | Status | Holders | Policies | Not documented | Excluded apps |
|---|---|---:|---|---|---|
| wipe | covered | 2 | Wipe needs approval | - | BlueBook MCP Automation |
| retire | none | 3 | - | - | - |
| delete | none | 1 | - | - | - |
| Windows platform scripts | none | 0 | - | - | - |
| Remediations | none | 2 | - | - | - |
| macOS shell scripts | none | 0 | - | - | - |
| apps | none | 0 | - | - | - |
| Intune RBAC | none | 0 | - | - | - |

## Findings

### EXM-R-001: Principal can wipe / retire / delete \>= threshold % of fleet with no MAA protection

Severity **critical**, 5 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-001.md).

- BlueBook Copilot Connector can retire 40 of 40 devices (100.0%), 10 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: BlueBook Copilot Connector → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- BlueBook Fleet Agent can delete 40 of 40 devices (100.0%), 10 of them personal, and no Multi Admin Approval policy covers delete.
  - Path: BlueBook Fleet Agent → HasAppPermission (DeviceManagementManagedDevices.ReadWrite.All) → Microsoft Graph
- BlueBook MCP Automation can retire 40 of 40 devices (100.0%), 10 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: BlueBook MCP Automation → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- Excluded from approval: BlueBook MCP Automation can wipe 40 devices (10 personal) with no second approver, because MAA policy "Wipe needs approval" lists it as an exclusion.
  - Path: BlueBook MCP Automation → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- ivy@agents.bluebook.test can retire 10 of 40 devices (25.0%), 0 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: ivy@agents.bluebook.test → MemberOf → Ops-Agents → HasIntuneRole → BlueBook Kiosk Retire

### EXM-F-001: No MAA policy covers device wipe / retire / delete

Severity **high**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-001.md).

- No Multi Admin Approval access policy covers delete. 1 principal can delete devices without a second administrator's approval.
- No Multi Admin Approval access policy covers retire. 3 principals can retire devices without a second administrator's approval.

### EXM-F-002: No MAA policy covers scripts

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-002.md).

- No Multi Admin Approval access policy covers scripts. 2 principals can deploy Windows platform scripts, Remediations or macOS shell scripts without a second administrator's approval.

### EXM-F-003: No MAA policy covers apps

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-003.md).

- No Multi Admin Approval access policy covers deploy_app. 0 principals can deploy apps without a second administrator's approval.

### EXM-F-004: No MAA policy covers Intune RBAC role changes

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-004.md).

- No Multi Admin Approval access policy covers change_rbac. 0 principals can change Intune roles and role assignments without a second administrator's approval.

### EXM-F-006: MAA policy has exclusions (list each excluded object and what it bypasses)

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-006.md).

- BlueBook MCP Automation is excluded from the access policy Wipe needs approval, so its app-only calls bypass approval for wipe. It can wipe 40 devices (10 personal) app-only with no approval.

### EXM-R-002: App-only identity holds a destructive capability (no human sign-in needed)

Severity **high**, 5 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-002.md).

- BlueBook Copilot Connector is an app-only identity. Anyone holding its credentials can retire 40 devices (10 personal) without signing in.
  - Path: BlueBook Copilot Connector → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- BlueBook Copilot Connector is an app-only identity. Anyone holding its credentials can wipe 40 devices (10 personal) without signing in.
  - Path: BlueBook Copilot Connector → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- BlueBook Fleet Agent is an app-only identity. Anyone holding its credentials can delete 40 devices (10 personal) without signing in.
  - Path: BlueBook Fleet Agent → HasAppPermission (DeviceManagementManagedDevices.ReadWrite.All) → Microsoft Graph
- BlueBook MCP Automation is an app-only identity. Anyone holding its credentials can retire 40 devices (10 personal) without signing in.
  - Path: BlueBook MCP Automation → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- BlueBook MCP Automation is an app-only identity. Anyone holding its credentials can wipe 40 devices (10 personal) without signing in.
  - Path: BlueBook MCP Automation → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph

### EXM-R-004: Personal devices fall inside a destructive blast radius

Severity **high**, 3 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-004.md).

- BlueBook Copilot Connector can wipe, retire or delete 10 personal devices (of 40 devices in reach). Personal devices hold employees' own data.
  - Path: BlueBook Copilot Connector → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
  - 1 more path in the JSON report.
- BlueBook Fleet Agent can wipe, retire or delete 10 personal devices (of 40 devices in reach). Personal devices hold employees' own data.
  - Path: BlueBook Fleet Agent → HasAppPermission (DeviceManagementManagedDevices.ReadWrite.All) → Microsoft Graph
- BlueBook MCP Automation can wipe, retire or delete 10 personal devices (of 40 devices in reach). Personal devices hold employees' own data.
  - Path: BlueBook MCP Automation → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
  - 1 more path in the JSON report.

### EXM-R-007: Agent-like identity holds a destructive capability (experimental, labelled)

Severity **medium**, 4 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-007.md).

- BlueBook Fleet Agent is a Microsoft Entra agent identity and can delete 40 of 40 devices (100.0%), 10 of them personal. No Multi Admin Approval policy covers delete.
  - Path: BlueBook Fleet Agent → HasAppPermission (DeviceManagementManagedDevices.ReadWrite.All) → Microsoft Graph
- BlueBook MCP Automation is declared as an agent in agents.yaml and can retire 40 of 40 devices (100.0%), 10 of them personal. No Multi Admin Approval policy covers retire.
  - Path: BlueBook MCP Automation → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- BlueBook MCP Automation is declared as an agent in agents.yaml and can wipe 40 of 40 devices (100.0%), 10 of them personal. No second approver is needed, because MAA policy "Wipe needs approval" lists it as an exclusion.
  - Path: BlueBook MCP Automation → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- ivy@agents.bluebook.test is a Microsoft Entra agent user and can retire 10 of 40 devices (25.0%), 0 of them personal. No Multi Admin Approval policy covers retire.
  - Path: ivy@agents.bluebook.test → MemberOf → Ops-Agents → HasIntuneRole → BlueBook Kiosk Retire

---

[Methodology](https://github.com/danielguillaumont/ex-machina/blob/main/docs/methodology.md). Read-only. No changes were made to your tenant.
