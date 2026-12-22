# Ex Machina report

> When your defense turns on you.

| | |
|---|---|
| Snapshot | `bluebook-forged-key.exm.db` |
| Content hash | `064542a610f17c9872071a96d1ed879485b95a794a24285afa8ada7f04d0b718` |
| Collected | 2026-12-01T00:00:00Z |
| Graph API versions | beta: devices, intune_rbac, maa, maa_requests, scope_tags; v1.0: agent_identities, apps, auth_methods, autopilot, conditional_access, entra_devices, entra_pim, entra_roles, federated_credentials, groups, oauth_grants, pim_policies, sign_ins, users |
| Fleet | 100 devices, 10 personal |
| EXM-R-001 threshold | 10% of the fleet |
| Tool | exmachina v0.0.0-test |
| Findings | 49 (critical 20, high 21, medium 8, low 0) |

## The second key can be forged

- **hal@forged.bluebook.test** ([EXM-F-016](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-016.md)): hal@forged.bluebook.test can wipe 40 of 100 devices (0 personal) and can also supply its own approval: it can create an account and add it to the approver group. Covered actions: wipe under Wipe needs approval (approvers MAA-Approvers). This assumes one approval from any covering policy's approver group is enough, which Microsoft does not document (V-021).
- **nathan@forged.bluebook.test** ([EXM-F-016](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-016.md)): nathan@forged.bluebook.test can wipe 100 of 100 devices (10 personal) and can also supply its own approval: it can create an account and add it to the approver group. Covered actions: wipe under Wipe needs approval (approvers MAA-Approvers). This assumes one approval from any covering policy's approver group is enough, which Microsoft does not document (V-021).

## Doomsday list

Every principal that can reach a managed device, by its highest path score. Brake is the top path's MAA protection; 2nd key says whether it can forge (`forge`) or add (`add`) an approver.

| # | Score | Principal | Devices | Personal | Brake | 2nd key | Capabilities | Top path |
|---:|---:|---|---:|---:|---|---|---|---|
| 1 | 100.0 | BlueBook Autopatch | 100 | 10 | none | add | wipe, retire, delete, run_platform_script, run_remediation, run_shell_script, deploy_app, change_rbac | wipe: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph |
| 2 | 90.0 | nathan@forged.bluebook.test | 100 | 10 | none | forge | wipe, retire, delete, run_platform_script, run_remediation, run_shell_script, deploy_app, change_rbac | retire: nathan@forged.bluebook.test → HasEntraRole → Global Administrator |
| 3 | 63.7 | hal@forged.bluebook.test | 40 | 0 | none | forge | wipe, retire | retire: hal@forged.bluebook.test → MemberOf → Ops-Wipe → HasIntuneRole → BlueBook Remote Wipe |

## Four Eyes coverage

Multi Admin Approval access policies per capability. `unproven` gets no protection credit (EXM-F-007).

| Capability | Status | Holders | Policies | Not documented | Excluded apps |
|---|---|---:|---|---|---|
| wipe | covered | 3 | Wipe needs approval | - | BlueBook Autopatch |
| retire | none | 3 | - | - | - |
| delete | none | 2 | - | - | - |
| Windows platform scripts | covered | 2 | Scripts need approval | - | - |
| Remediations | unproven | 2 | - | Scripts need approval | - |
| macOS shell scripts | unproven | 2 | - | Scripts need approval | - |
| apps | covered | 2 | Apps need approval | - | - |
| Intune RBAC | none | 2 | - | - | - |

## Approval history

27 Multi Admin Approval requests from 2026-10-22 to 2026-11-30: 24 approved, 1 rejected, 1 waiting, 1 canceled or expired.

| Approver | Approved | Rejected | Share | Median time to decide | Boilerplate |
|---|---:|---:|---:|---:|---:|
| ana@forged.bluebook.test | 12 | 0 | 50% | 30 s | 12 |
| ben@forged.bluebook.test | 8 | 1 | 33% | 25 min | 0 |
| carl@forged.bluebook.test | 4 | 0 | 17% | 30 min | 0 |

## Findings

### EXM-F-016: A destructive principal and its forgery path both exist: the combined finding "this identity can wipe N devices and can also supply its own approval"

Severity **critical**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-016.md).

- hal@forged.bluebook.test can wipe 40 of 100 devices (0 personal) and can also supply its own approval: it can create an account and add it to the approver group. Covered actions: wipe under Wipe needs approval (approvers MAA-Approvers). This assumes one approval from any covering policy's approver group is enough, which Microsoft does not document (V-021).
  - Path: hal@forged.bluebook.test → MemberOf → Ops-Wipe → HasIntuneRole → BlueBook Remote Wipe
- nathan@forged.bluebook.test can wipe 100 of 100 devices (10 personal) and can also supply its own approval: it can create an account and add it to the approver group. Covered actions: wipe under Wipe needs approval (approvers MAA-Approvers). This assumes one approval from any covering policy's approver group is enough, which Microsoft does not document (V-021).
  - Path: nathan@forged.bluebook.test → HasEntraRole → Global Administrator

### EXM-F-012: A principal can create a new account and make it an approver (for example Global Admin or User Administrator plus a membership path). This is the "attacker brings their own second key" path

Severity **critical**, 3 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-012.md).

- hal@forged.bluebook.test can create a user (create_user through User Administrator) and add it to the approver group MAA-Approvers (add_group_member through User Administrator). That account can approve hal@forged.bluebook.test's own requests for: Scripts need approval, Wipe needs approval.
- nathan@forged.bluebook.test can create a user (create_user through Global Administrator) and add it to the approver group App-Approvers (add_role_assignable_group_member through Global Administrator). That account can approve nathan@forged.bluebook.test's own requests for: Apps need approval.
- nathan@forged.bluebook.test can create a user (create_user through Global Administrator) and add it to the approver group MAA-Approvers (add_group_member through Global Administrator). That account can approve nathan@forged.bluebook.test's own requests for: Scripts need approval, Wipe needs approval.

### EXM-F-017: Approver takeover: a principal can reset an approver's credentials

Severity **critical**, 7 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-017.md).

- ben@forged.bluebook.test can reset the password or authentication methods of 1 of 2 enabled approvers in MAA-Approvers (ana@forged.bluebook.test), as Authentication Administrator. Signed in as one of them, it can approve requests for: Scripts need approval, Wipe needs approval.
- hal@forged.bluebook.test can reset the password of 1 of 2 enabled approvers in MAA-Approvers (ana@forged.bluebook.test), as User Administrator. Signed in as one of them, it can approve requests for: Scripts need approval, Wipe needs approval. Conditional Access requires MFA at every sign-in for this approver (Require MFA for MAA approvers), who has an MFA method registered. A new password alone may then not be enough. The severity is unchanged because this is modelled, not tested (V-025).
- hana@forged.bluebook.test can reset the password of 1 of 2 enabled approvers in MAA-Approvers (ana@forged.bluebook.test), as Helpdesk Administrator. Signed in as one of them, it can approve requests for: Scripts need approval, Wipe needs approval. Conditional Access requires MFA at every sign-in for this approver (Require MFA for MAA approvers), who has an MFA method registered. A new password alone may then not be enough. The severity is unchanged because this is modelled, not tested (V-025).
- nathan@forged.bluebook.test can reset the password or authentication methods of 1 of 1 enabled approvers in App-Approvers (carl@forged.bluebook.test), as Global Administrator. Signed in as one of them, it can approve requests for: Apps need approval.
- nathan@forged.bluebook.test can reset the password or authentication methods of 2 of 2 enabled approvers in MAA-Approvers (ana@forged.bluebook.test, ben@forged.bluebook.test), as Global Administrator. Signed in as one of them, it can approve requests for: Scripts need approval, Wipe needs approval.
- pia@forged.bluebook.test can reset the password of 1 of 2 enabled approvers in MAA-Approvers (ana@forged.bluebook.test), as Helpdesk Administrator. Signed in as one of them, it can approve requests for: Scripts need approval, Wipe needs approval. Conditional Access requires MFA at every sign-in for this approver (Require MFA for MAA approvers), who has an MFA method registered. A new password alone may then not be enough. The severity is unchanged because this is modelled, not tested (V-025).
- uma@forged.bluebook.test can reset the password of 1 of 2 enabled approvers in MAA-Approvers (ana@forged.bluebook.test), as User Administrator, after activating the role in PIM. Signed in as one of them, it can approve requests for: Scripts need approval, Wipe needs approval. Conditional Access requires MFA at every sign-in for this approver (Require MFA for MAA approvers), who has an MFA method registered. A new password alone may then not be enough. The severity is unchanged because this is modelled, not tested (V-025).

### EXM-R-001: Principal can wipe / retire / delete \>= threshold % of fleet with no MAA protection

Severity **critical**, 6 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-001.md).

- BlueBook Autopatch can delete 100 of 100 devices (100%), 10 of them personal, and no Multi Admin Approval policy covers delete.
  - Path: BlueBook Autopatch → HasEntraRole → Intune Administrator
- BlueBook Autopatch can retire 100 of 100 devices (100%), 10 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: BlueBook Autopatch → HasEntraRole → Intune Administrator
- Excluded from approval: BlueBook Autopatch can wipe 100 devices (10 personal) with no second approver, because MAA policy "Wipe needs approval" lists it as an exclusion.
  - Path: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
- hal@forged.bluebook.test can retire 40 of 100 devices (40%), 0 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: hal@forged.bluebook.test → MemberOf → Ops-Wipe → HasIntuneRole → BlueBook Remote Wipe
- nathan@forged.bluebook.test can delete 100 of 100 devices (100%), 10 of them personal, and no Multi Admin Approval policy covers delete.
  - Path: nathan@forged.bluebook.test → HasEntraRole → Global Administrator
- nathan@forged.bluebook.test can retire 100 of 100 devices (100%), 10 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: nathan@forged.bluebook.test → HasEntraRole → Global Administrator

### EXM-R-009: Admin who can wipe devices can sign in without MFA to some apps

Severity **critical**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-009.md).

- hal@forged.bluebook.test can wipe or retire 40 devices (0 personal), and no enabled Conditional Access policy requires MFA for them on every app. A stolen password is enough to sign in to any app that no policy covers. Policies that apply but leave a gap: "Admins need MFA or a compliant device" can be satisfied without MFA; "Require MFA for admins (one app excluded)" excludes 1 app; "Require MFA for all users (report-only)" is report-only; "Require MFA off trusted networks" has other conditions (locations).
  - Path: hal@forged.bluebook.test → MemberOf → Ops-Wipe → HasIntuneRole → BlueBook Remote Wipe
  - 1 more path in the JSON report.
- nathan@forged.bluebook.test can wipe, retire, delete or run scripts on 100 devices (10 personal), and no enabled Conditional Access policy requires MFA for them on every app. A stolen password is enough to sign in to any app that no policy covers. Policies that apply but leave a gap: "Admins need MFA or a compliant device" can be satisfied without MFA; "Require MFA for admins (one app excluded)" excludes 1 app; "Require MFA for all users (report-only)" is report-only; "Require MFA off trusted networks" has other conditions (locations).
  - Path: nathan@forged.bluebook.test → HasEntraRole → Global Administrator
  - 5 more paths in the JSON report.

### EXM-F-001: No MAA policy covers device wipe / retire / delete

Severity **high**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-001.md).

- No Multi Admin Approval access policy covers delete. 2 principals can delete devices without a second administrator's approval.
- No Multi Admin Approval access policy covers retire. 3 principals can retire devices without a second administrator's approval.

### EXM-F-004: No MAA policy covers Intune RBAC role changes

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-004.md).

- No Multi Admin Approval access policy covers change_rbac. 2 principals can change Intune roles and role assignments without a second administrator's approval.

### EXM-F-006: MAA policy has exclusions (list each excluded object and what it bypasses)

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-006.md).

- BlueBook Autopatch is excluded from the access policy Wipe needs approval, so its app-only calls bypass approval for wipe. It can wipe 100 devices (10 personal) app-only with no approval.

### EXM-F-007: Script approval gap: some script channels are not proven to be covered

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-007.md).

- Script access policies (Scripts need approval) cover Windows platform scripts, as Microsoft documents. Not proven covered: Remediations (coverage unverified, see V-022); macOS shell scripts (not listed: Microsoft says the policy applies to devices that run Windows, see V-022). 2 principals can use these channels without a documented approval step.

### EXM-F-010: A principal outside the approver group can add members to it: group owner, Groups Admin or User Admin (when the group is not role-assignable), or an app with `GroupMember.ReadWrite.All` / `Group.ReadWrite.All`

Severity **high**, 7 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-010.md).

- BlueBook Autopatch is not an approver but can add members to the approver group MAA-Approvers (add_security_group_member through Intune Administrator). The group approves: Scripts need approval, Wipe needs approval.
- BlueBook Group Sync is not an approver but can add members to the approver group MAA-Approvers (add_group_member through GroupMember.ReadWrite.All). The group approves: Scripts need approval, Wipe needs approval.
- gina@forged.bluebook.test is not an approver but can add members to the approver group MAA-Approvers (add_group_member through Groups Administrator). The group approves: Scripts need approval, Wipe needs approval.
- hal@forged.bluebook.test is not an approver but can add members to the approver group MAA-Approvers (add_group_member through User Administrator). The group approves: Scripts need approval, Wipe needs approval.
- nathan@forged.bluebook.test is not an approver but can add members to the approver group App-Approvers (add_role_assignable_group_member through Global Administrator). The group approves: Apps need approval.
- nathan@forged.bluebook.test is not an approver but can add members to the approver group MAA-Approvers (add_group_member through Global Administrator). The group approves: Scripts need approval, Wipe needs approval.
- oscar@forged.bluebook.test is not an approver but can add members to the approver group MAA-Approvers (group owner). The group approves: Scripts need approval, Wipe needs approval.

### EXM-F-014: Approvers without phishing-resistant MFA registered (when `auth_methods` is available)

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-014.md).

- ben@forged.bluebook.test approves for MAA-Approvers but has no phishing-resistant method registered (registered: microsoftAuthenticatorPush, softwareOneTimePasscode). A phished approver is a forged second key.

### EXM-R-002: App-only identity holds a destructive capability (no human sign-in needed)

Severity **high**, 3 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-002.md).

- BlueBook Autopatch is an app-only identity. Anyone holding its credentials can delete 100 devices (10 personal) without signing in.
  - Path: BlueBook Autopatch → HasEntraRole → Intune Administrator
- BlueBook Autopatch is an app-only identity. Anyone holding its credentials can retire 100 devices (10 personal) without signing in.
  - Path: BlueBook Autopatch → HasEntraRole → Intune Administrator
- BlueBook Autopatch is an app-only identity. Anyone holding its credentials can wipe 100 devices (10 personal) without signing in.
  - Path: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph

### EXM-R-004: Personal devices fall inside a destructive blast radius

Severity **high**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-004.md).

- BlueBook Autopatch can wipe, retire or delete 10 personal devices (of 100 devices in reach). Personal devices hold employees' own data.
  - Path: BlueBook Autopatch → HasAppPermission (DeviceManagementManagedDevices.PrivilegedOperations.All) → Microsoft Graph
  - 2 more paths in the JSON report.
- nathan@forged.bluebook.test can wipe, retire or delete 10 personal devices (of 100 devices in reach). Personal devices hold employees' own data.
  - Path: nathan@forged.bluebook.test → HasEntraRole → Global Administrator
  - 6 more paths in the JSON report.

### EXM-R-005: Standing (non-PIM) Global Admin / Intune Admin assignments

Severity **high**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-005.md).

- BlueBook Autopatch holds Intune Administrator permanently. It needs no PIM activation, approval or time limit.
- nathan@forged.bluebook.test holds Global Administrator permanently. It needs no PIM activation, approval or time limit.

### EXM-R-014: Can read Windows LAPS passwords or BitLocker recovery keys

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-014.md).

- BlueBook Autopatch can read Windows LAPS passwords and BitLocker recovery keys through Intune Administrator, for up to 90 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- hana@forged.bluebook.test can read BitLocker recovery keys through Helpdesk Administrator, for up to 90 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- pia@forged.bluebook.test can read BitLocker recovery keys through Helpdesk Administrator, for up to 90 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.

### EXM-F-011: Approver group is not role-assignable (`isAssignableToRole = false`), so a wider set of roles can change its membership

Severity **medium**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-011.md).

- The approver group MAA-Approvers is not role-assignable, so Groups Administrators, User Administrators, Intune Administrators and apps with group write permissions can change its members. 7 principals can add members today.

### EXM-F-013: A principal is PIM-eligible for a role that grants approver membership or MAA policy management

Severity **medium**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-013.md).

- uma@forged.bluebook.test is PIM-eligible for User Administrator. After activation it can add members to the approver group MAA-Approvers.

### EXM-F-015: Approver group has fewer than 2 enabled human members (operational and safety risk)

Severity **medium**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-015.md).

- The approver group App-Approvers has 1 enabled human approver among its direct members. An approver can't approve their own request, so requests for Apps need approval can stall, and whoever adds the next member decides who approves.

### EXM-F-018: Rubber-stamp approver: approves Multi Admin Approval requests within minutes or with no real justification

Severity **medium**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-018.md).

- ana@forged.bluebook.test approved 12 Multi Admin Approval requests and rejected 0. The median time from request to decision was 30 seconds, and 12 of 12 approvals had no justification or reused the same text. An attacker's request would likely be approved the same way.

### EXM-F-020: Two approvers approve each other's Multi Admin Approval requests

Severity **medium**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-020.md).

- ben@forged.bluebook.test approved 3 of carl@forged.bluebook.test's Multi Admin Approval requests, and carl@forged.bluebook.test approved 3 of ben@forged.bluebook.test's. The two hold both keys for each other: whoever controls both accounts can request and approve a destructive action with no one else involved.

### EXM-R-014: Can read Windows LAPS passwords or BitLocker recovery keys

Severity **medium**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-014.md).

- BlueBook Autopatch can read Windows LAPS passwords and BitLocker recovery keys through Intune Administrator, for up to 90 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- hana@forged.bluebook.test can read BitLocker recovery keys through Helpdesk Administrator, for up to 90 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
- pia@forged.bluebook.test can read BitLocker recovery keys through Helpdesk Administrator, for up to 90 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.

### EXM-R-015: Company-owned Windows devices that can be wiped have no Autopilot registration

Severity **medium**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-015.md).

- 30 of the 90 company-owned Windows devices that 3 identities can wipe have no Windows Autopilot registration (FK-0061, FK-0062, FK-0063, FK-0064, FK-0065 and 25 more). After a wipe, each needs someone to set it up again by hand; Autopilot devices can set themselves up. The tenant has 60 Autopilot registrations.

---

[Methodology](https://github.com/danielguillaumont/ex-machina/blob/main/docs/methodology.md). Read-only. No changes were made to your tenant.
