# Ex Machina report

> When your defense turns on you.

| | |
|---|---|
| Snapshot | `bluebook-small.exm.db` |
| Content hash | `3ae0dc4ffcd7ca4e3b6768a58eae6ad756d04126ba0bc9266399c4354d4c28e2` |
| Collected | 2026-12-01T00:00:00Z |
| Graph API versions | beta: devices, intune_rbac, maa, maa_requests, scope_tags; v1.0: agent_identities, apps, auth_methods, autopilot, conditional_access, entra_devices, entra_pim, entra_roles, federated_credentials, groups, oauth_grants, pim_policies, sign_ins, users |
| Fleet | 300 devices, 20 personal |
| EXM-R-001 threshold | 10% of the fleet |
| Tool | exmachina v0.0.0-test |
| Findings | 54 (critical 17, high 29, medium 8, low 0) |

## Doomsday list

Every principal that can reach a managed device, by its highest path score. Brake is the top path's MAA protection; 2nd key says whether it can forge (`forge`) or add (`add`) an approver.

| # | Score | Principal | Devices | Personal | Brake | 2nd key | Capabilities | Top path |
|---:|---:|---|---:|---:|---|---|---|---|
| 1 | 100.0 | BlueBook Autopatch | 300 | 20 | none | - | wipe, retire, run_remediation | wipe: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph |
| 2 | 100.0 | BlueBook Packaging | 300 | 20 | none | - | run_platform_script, deploy_app | run_platform_script: BlueBook Packaging → HasAppPermission (DeviceManagementConfiguration.ReadWrite.All) → Microsoft Graph |
| 3 | 90.0 | kyoko@bluebook.test | 300 | 20 | none | - | wipe, retire, delete, run_platform_script, run_remediation, run_shell_script, deploy_app, change_rbac | wipe: kyoko@bluebook.test → HasEntraRole → Intune Administrator |
| 4 | 90.0 | nathan@bluebook.test | 300 | 20 | none | - | wipe, retire, delete, run_platform_script, run_remediation, run_shell_script, deploy_app, change_rbac | wipe: nathan@bluebook.test → HasEntraRole → Global Administrator |
| 5 | 86.7 | caleb@bluebook.test | 300 | 20 | none | - | wipe, retire, run_remediation | wipe: caleb@bluebook.test → OwnerOf → BlueBook Autopatch, then caleb@bluebook.test → CanBecome (owner adds a credential) → BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph |
| 6 | 80.0 | ava@bluebook.test | 300 | 20 | none | - | wipe, retire, delete, run_platform_script, run_remediation, run_shell_script, deploy_app, change_rbac | wipe: ava@bluebook.test → EligibleForEntraRole → Intune Administrator |
| 7 | 78.5 | jay@bluebook.test | 95 | 5 | none | - | wipe, retire | wipe: jay@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2 |
| 8 | 78.5 | lena@bluebook.test | 95 | 5 | none | - | wipe, retire | wipe: lena@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2 |
| 9 | 77.7 | sam@bluebook.test | 95 | 5 | none | - | wipe, retire | wipe: sam@bluebook.test → CanAddMember (add_group_member (Groups Administrator)) → Helpdesk-L2, then sam@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2 |

## Four Eyes coverage

Multi Admin Approval access policies per capability. `unproven` gets no protection credit (EXM-F-007).

| Capability | Status | Holders | Policies | Not documented | Excluded apps |
|---|---|---:|---|---|---|
| wipe | none | 6 | - | - | - |
| retire | none | 6 | - | - | - |
| delete | none | 3 | - | - | - |
| Windows platform scripts | none | 4 | - | - | - |
| Remediations | none | 4 | - | - | - |
| macOS shell scripts | none | 3 | - | - | - |
| apps | none | 4 | - | - | - |
| Intune RBAC | none | 3 | - | - | - |

## Findings

### EXM-R-001: Principal can wipe / retire / delete \>= threshold % of fleet with no MAA protection

Severity **critical**, 15 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-001.md).

- BlueBook Autopatch can retire 300 of 300 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- BlueBook Autopatch can wipe 300 of 300 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- ava@bluebook.test can delete 300 of 300 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers delete.
  - Path: ava@bluebook.test → EligibleForEntraRole → Intune Administrator
- ava@bluebook.test can retire 300 of 300 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: ava@bluebook.test → EligibleForEntraRole → Intune Administrator
- ava@bluebook.test can wipe 300 of 300 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: ava@bluebook.test → EligibleForEntraRole → Intune Administrator
- jay@bluebook.test can retire 95 of 300 devices (31.7%), 5 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: jay@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2
- jay@bluebook.test can wipe 95 of 300 devices (31.7%), 5 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: jay@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2
- kyoko@bluebook.test can delete 300 of 300 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers delete.
  - Path: kyoko@bluebook.test → HasEntraRole → Intune Administrator
- kyoko@bluebook.test can retire 300 of 300 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: kyoko@bluebook.test → HasEntraRole → Intune Administrator
- kyoko@bluebook.test can wipe 300 of 300 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: kyoko@bluebook.test → HasEntraRole → Intune Administrator
- lena@bluebook.test can retire 95 of 300 devices (31.7%), 5 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: lena@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2
- lena@bluebook.test can wipe 95 of 300 devices (31.7%), 5 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: lena@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2
- nathan@bluebook.test can delete 300 of 300 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers delete.
  - Path: nathan@bluebook.test → HasEntraRole → Global Administrator
- nathan@bluebook.test can retire 300 of 300 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: nathan@bluebook.test → HasEntraRole → Global Administrator
- nathan@bluebook.test can wipe 300 of 300 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: nathan@bluebook.test → HasEntraRole → Global Administrator

### EXM-R-011: Outside workload (such as a GitHub Actions workflow) can get a token for an app that can wipe devices

Severity **critical**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-011.md).

- BlueBook Autopatch can wipe, retire or run scripts on 300 devices (20 personal), and it trusts tokens from outside Entra. Whoever can run these workloads gets that reach with no secret to steal. Credential "autopatch-ci" admits any workflow that a pull request in bluebook-corp/autopatch starts (GitHub Actions). Weak because a pull request workflow gets the token before any review, and no environment approval applies; the subject uses repository names, so a renamed or recreated repository can match it.
  - Path: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
  - 2 more paths in the JSON report.
- BlueBook Packaging can run scripts on 300 devices (20 personal), and it trusts tokens from outside Entra. Whoever can run these workloads gets that reach with no secret to steal. Credential "packaging-release" admits workflows in bluebook-corp/packaging that use the environment "Production" (GitHub Actions).
  - Path: BlueBook Packaging → HasAppPermission (DeviceManagementConfiguration.ReadWrite.All) → Microsoft Graph

### EXM-R-012: Eligible admin can activate a role that wipes devices with no approval

Severity **critical**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-012.md).

- ava@bluebook.test is eligible for Intune Administrator and can activate it with no approval, then wipe, retire, delete or run scripts on 300 devices (20 personal). Activation requires a justification, for up to 10 hours. PIM itself asks for no MFA, so only Conditional Access stands between a stolen password and the role.
  - Path: ava@bluebook.test → EligibleForEntraRole → Intune Administrator
  - 5 more paths in the JSON report.

### EXM-F-001: No MAA policy covers device wipe / retire / delete

Severity **high**, 3 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-001.md).

- No Multi Admin Approval access policy covers delete. 3 principals can delete devices without a second administrator's approval.
- No Multi Admin Approval access policy covers retire. 6 principals can retire devices without a second administrator's approval.
- No Multi Admin Approval access policy covers wipe. 6 principals can wipe devices without a second administrator's approval.

### EXM-F-002: No MAA policy covers scripts

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-002.md).

- No Multi Admin Approval access policy covers scripts. 5 principals can deploy Windows platform scripts, Remediations or macOS shell scripts without a second administrator's approval.

### EXM-F-003: No MAA policy covers apps

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-003.md).

- No Multi Admin Approval access policy covers deploy_app. 4 principals can deploy apps without a second administrator's approval.

### EXM-F-004: No MAA policy covers Intune RBAC role changes

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-004.md).

- No Multi Admin Approval access policy covers change_rbac. 3 principals can change Intune roles and role assignments without a second administrator's approval.

### EXM-R-002: App-only identity holds a destructive capability (no human sign-in needed)

Severity **high**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-002.md).

- BlueBook Autopatch is an app-only identity. Anyone holding its credentials can retire 300 devices (20 personal) without signing in.
  - Path: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- BlueBook Autopatch is an app-only identity. Anyone holding its credentials can wipe 300 devices (20 personal) without signing in.
  - Path: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph

### EXM-R-003: Self-grant escalation: can give itself a destructive capability

Severity **high**, 4 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-003.md).

- caleb@bluebook.test can give itself the power to retire 300 devices (20 personal), in 1 step at the shortest. It can retire 0 devices today.
  - Path: caleb@bluebook.test → OwnerOf → BlueBook Autopatch, then caleb@bluebook.test → CanBecome (owner adds a credential) → BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- caleb@bluebook.test can give itself the power to wipe 300 devices (20 personal), in 1 step at the shortest. It can wipe 0 devices today.
  - Path: caleb@bluebook.test → OwnerOf → BlueBook Autopatch, then caleb@bluebook.test → CanBecome (owner adds a credential) → BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- sam@bluebook.test can give itself the power to retire 95 devices (5 personal), in 1 step at the shortest. It can retire 0 devices today.
  - Path: sam@bluebook.test → CanAddMember (add_group_member (Groups Administrator)) → Helpdesk-L2, then sam@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2
- sam@bluebook.test can give itself the power to wipe 95 devices (5 personal), in 1 step at the shortest. It can wipe 0 devices today.
  - Path: sam@bluebook.test → CanAddMember (add_group_member (Groups Administrator)) → Helpdesk-L2, then sam@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2

### EXM-R-004: Personal devices fall inside a destructive blast radius

Severity **high**, 8 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-004.md).

- BlueBook Autopatch can wipe, retire or delete 20 personal devices (of 300 devices in reach). Personal devices hold employees' own data.
  - Path: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
  - 1 more path in the JSON report.
- ava@bluebook.test can wipe, retire or delete 20 personal devices (of 300 devices in reach). Personal devices hold employees' own data.
  - Path: ava@bluebook.test → EligibleForEntraRole → Intune Administrator
  - 4 more paths in the JSON report.
- caleb@bluebook.test can wipe, retire or delete 20 personal devices (of 300 devices in reach). Personal devices hold employees' own data.
  - Path: caleb@bluebook.test → OwnerOf → BlueBook Autopatch, then caleb@bluebook.test → CanBecome (owner adds a credential) → BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
  - 1 more path in the JSON report.
- jay@bluebook.test can wipe, retire or delete 5 personal devices (of 95 devices in reach). Personal devices hold employees' own data.
  - Path: jay@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2
  - 1 more path in the JSON report.
- kyoko@bluebook.test can wipe, retire or delete 20 personal devices (of 300 devices in reach). Personal devices hold employees' own data.
  - Path: kyoko@bluebook.test → HasEntraRole → Intune Administrator
  - 4 more paths in the JSON report.
- lena@bluebook.test can wipe, retire or delete 5 personal devices (of 95 devices in reach). Personal devices hold employees' own data.
  - Path: lena@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2
  - 1 more path in the JSON report.
- nathan@bluebook.test can wipe, retire or delete 20 personal devices (of 300 devices in reach). Personal devices hold employees' own data.
  - Path: nathan@bluebook.test → HasEntraRole → Global Administrator
  - 11 more paths in the JSON report.
- sam@bluebook.test can wipe, retire or delete 5 personal devices (of 95 devices in reach). Personal devices hold employees' own data.
  - Path: sam@bluebook.test → CanAddMember (add_group_member (Groups Administrator)) → Helpdesk-L2, then sam@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2
  - 1 more path in the JSON report.

### EXM-R-005: Standing (non-PIM) Global Admin / Intune Admin assignments

Severity **high**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-005.md).

- kyoko@bluebook.test holds Intune Administrator permanently. It needs no PIM activation, approval or time limit.
- nathan@bluebook.test holds Global Administrator permanently. It needs no PIM activation, approval or time limit.

### EXM-R-010: Can run code on a Tier 0 admin's device

Severity **high**, 5 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-010.md).

- BlueBook Autopatch can run scripts on BB-0001, the primary device of nathan@bluebook.test (Global Administrator). Code there runs with full rights on the device, where it can take nathan@bluebook.test's signed-in session and with it the role.
  - Path: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- BlueBook Autopatch can run scripts on BB-0002, the primary device of ava@bluebook.test (Intune Administrator). Code there runs with full rights on the device, where it can take ava@bluebook.test's signed-in session and with it the role.
  - Path: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- BlueBook Packaging can run scripts and deploy apps on BB-0001, the primary device of nathan@bluebook.test (Global Administrator). Code there runs with full rights on the device, where it can take nathan@bluebook.test's signed-in session and with it the role.
  - Path: BlueBook Packaging → HasAppPermission (DeviceManagementConfiguration.ReadWrite.All) → Microsoft Graph
  - 1 more path in the JSON report.
- BlueBook Packaging can run scripts and deploy apps on BB-0002, the primary device of ava@bluebook.test (Intune Administrator). Code there runs with full rights on the device, where it can take ava@bluebook.test's signed-in session and with it the role.
  - Path: BlueBook Packaging → HasAppPermission (DeviceManagementConfiguration.ReadWrite.All) → Microsoft Graph
  - 1 more path in the JSON report.
- BlueBook Packaging can deploy apps to BB-0251, the primary device of kyoko@bluebook.test (Intune Administrator). Code there runs with full rights on the device, where it can take kyoko@bluebook.test's signed-in session and with it the role.
  - Path: BlueBook Packaging → HasAppPermission (DeviceManagementConfiguration.ReadWrite.All) → Microsoft Graph

### EXM-R-014: Can read Windows LAPS passwords or BitLocker recovery keys

Severity **high**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-014.md).

- kyoko@bluebook.test can read Windows LAPS passwords and BitLocker recovery keys through Intune Administrator, for up to 250 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- mia@bluebook.test can read Windows LAPS passwords through BlueBook Device Support, for up to 250 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- BlueBook Recovery Portal can read BitLocker recovery keys through BitlockerKey.Read.All, for up to 250 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- audrey@bluebook.test can read BitLocker recovery keys through Global Reader, for up to 250 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- ava@bluebook.test can read Windows LAPS passwords and BitLocker recovery keys through Intune Administrator (eligible), for up to 250 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- omar@bluebook.test can read Windows LAPS passwords and BitLocker recovery keys through Cloud Device Administrator (eligible), for up to 250 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.

### EXM-F-005: No MAA policy protects MAA policy changes themselves

Severity **medium**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-005.md).

- The tenant has no Multi Admin Approval access policy, so nothing protects the creation or change of access policies. Intune protects access policy changes automatically once a policy exists.

### EXM-R-011: Outside workload (such as a GitHub Actions workflow) can get a token for an app that can wipe devices

Severity **medium**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-011.md).

- BlueBook Autopatch can wipe, retire or run scripts on 300 devices (20 personal), and it trusts tokens from outside Entra. Whoever can run these workloads gets that reach with no secret to steal. Credential "autopatch-ci" admits any workflow that a pull request in bluebook-corp/autopatch starts (GitHub Actions). Weak because a pull request workflow gets the token before any review, and no environment approval applies; the subject uses repository names, so a renamed or recreated repository can match it.
  - Path: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
  - 2 more paths in the JSON report.
- BlueBook Packaging can run scripts on 300 devices (20 personal), and it trusts tokens from outside Entra. Whoever can run these workloads gets that reach with no secret to steal. Credential "packaging-release" admits workflows in bluebook-corp/packaging that use the environment "Production" (GitHub Actions).
  - Path: BlueBook Packaging → HasAppPermission (DeviceManagementConfiguration.ReadWrite.All) → Microsoft Graph

### EXM-R-013: Account that has not signed in for 90 days holds standing power to wipe devices

Severity **medium**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-013.md).

- jay@bluebook.test can wipe or retire 95 devices (5 personal) without PIM, and last signed in on 2026-05-01: 214 days before collection. Nobody has used the account recently, so removing the reach is unlikely to disrupt work, while the account can still be phished or password-sprayed.
  - Path: jay@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2
  - 1 more path in the JSON report.
- lena@bluebook.test can wipe or retire 95 devices (5 personal) without PIM, and has never signed in (created 2026-08-03): 120 days before collection. Nobody has used the account recently, so removing the reach is unlikely to disrupt work, while the account can still be phished or password-sprayed.
  - Path: lena@bluebook.test → MemberOf → Helpdesk-L2 → HasIntuneRole → BlueBook Helpdesk L2
  - 1 more path in the JSON report.

### EXM-R-014: Can read Windows LAPS passwords or BitLocker recovery keys

Severity **medium**, 4 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-014.md).

- kyoko@bluebook.test can read Windows LAPS passwords and BitLocker recovery keys through Intune Administrator, for up to 250 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- mia@bluebook.test can read Windows LAPS passwords through BlueBook Device Support, for up to 250 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- BlueBook Recovery Portal can read BitLocker recovery keys through BitlockerKey.Read.All, for up to 250 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- audrey@bluebook.test can read BitLocker recovery keys through Global Reader, for up to 250 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- ava@bluebook.test can read Windows LAPS passwords and BitLocker recovery keys through Intune Administrator (eligible), for up to 250 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- omar@bluebook.test can read Windows LAPS passwords and BitLocker recovery keys through Cloud Device Administrator (eligible), for up to 250 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.

---

[Methodology](https://github.com/danielguillaumont/ex-machina/blob/main/docs/methodology.md). Read-only. No changes were made to your tenant.
