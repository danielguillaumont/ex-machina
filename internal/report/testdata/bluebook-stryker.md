# Ex Machina report

> When your defense turns on you.

| | |
|---|---|
| Snapshot | `bluebook-stryker.exm.db` |
| Content hash | `1181f5eaa34bbc23507a9ab9ad00791c3749a9b6f4b1ac34f454b1a1cbdd2afc` |
| Collected | 2026-12-01T00:00:00Z |
| Graph API versions | beta: devices, intune_rbac, maa, maa_requests, scope_tags; v1.0: agent_identities, apps, auth_methods, autopilot, conditional_access, entra_devices, entra_pim, entra_roles, federated_credentials, groups, oauth_grants, pim_policies, sign_ins, users |
| Fleet | 800 devices, 120 personal |
| EXM-R-001 threshold | 10% of the fleet |
| Tool | exmachina v0.0.0-test |
| Findings | 19 (critical 8, high 10, medium 1, low 0) |

## Doomsday list

Every principal that can reach a managed device, by its highest path score. Brake is the top path's MAA protection; 2nd key says whether it can forge (`forge`) or add (`add`) an approver.

| # | Score | Principal | Devices | Personal | Brake | 2nd key | Capabilities | Top path |
|---:|---:|---|---:|---:|---|---|---|---|
| 1 | 90.0 | it-admin@stryker.bluebook.test | 800 | 120 | none | - | wipe, retire, delete, run_platform_script, run_remediation, run_shell_script, deploy_app, change_rbac | wipe: it-admin@stryker.bluebook.test → HasEntraRole → Intune Administrator |
| 2 | 80.0 | ga@stryker.bluebook.test | 800 | 120 | none | - | wipe, retire, delete, run_platform_script, run_remediation, run_shell_script, deploy_app, change_rbac | wipe: ga@stryker.bluebook.test → EligibleForEntraRole → Global Administrator |
| 3 | 63.2 | hd1@stryker.bluebook.test | 200 | 0 | none | - | wipe | wipe: hd1@stryker.bluebook.test → MemberOf → Helpdesk-NA → HasIntuneRole → Stryker Helpdesk |
| 4 | 63.2 | hd2@stryker.bluebook.test | 200 | 0 | none | - | wipe | wipe: hd2@stryker.bluebook.test → MemberOf → Helpdesk-NA → HasIntuneRole → Stryker Helpdesk |

## Four Eyes coverage

Multi Admin Approval access policies per capability. `unproven` gets no protection credit (EXM-F-007).

| Capability | Status | Holders | Policies | Not documented | Excluded apps |
|---|---|---:|---|---|---|
| wipe | none | 4 | - | - | - |
| retire | none | 2 | - | - | - |
| delete | none | 2 | - | - | - |
| Windows platform scripts | none | 2 | - | - | - |
| Remediations | none | 2 | - | - | - |
| macOS shell scripts | none | 2 | - | - | - |
| apps | none | 2 | - | - | - |
| Intune RBAC | none | 2 | - | - | - |

## Findings

### EXM-R-001: Principal can wipe / retire / delete \>= threshold % of fleet with no MAA protection

Severity **critical**, 8 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-001.md).

- ga@stryker.bluebook.test can delete 800 of 800 devices (100%), 120 of them personal, and no Multi Admin Approval policy covers delete.
  - Path: ga@stryker.bluebook.test → EligibleForEntraRole → Global Administrator
- ga@stryker.bluebook.test can retire 800 of 800 devices (100%), 120 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: ga@stryker.bluebook.test → EligibleForEntraRole → Global Administrator
- ga@stryker.bluebook.test can wipe 800 of 800 devices (100%), 120 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: ga@stryker.bluebook.test → EligibleForEntraRole → Global Administrator
- hd1@stryker.bluebook.test can wipe 200 of 800 devices (25%), 0 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: hd1@stryker.bluebook.test → MemberOf → Helpdesk-NA → HasIntuneRole → Stryker Helpdesk
- hd2@stryker.bluebook.test can wipe 200 of 800 devices (25%), 0 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: hd2@stryker.bluebook.test → MemberOf → Helpdesk-NA → HasIntuneRole → Stryker Helpdesk
- it-admin@stryker.bluebook.test can delete 800 of 800 devices (100%), 120 of them personal, and no Multi Admin Approval policy covers delete.
  - Path: it-admin@stryker.bluebook.test → HasEntraRole → Intune Administrator
- it-admin@stryker.bluebook.test can retire 800 of 800 devices (100%), 120 of them personal, and no Multi Admin Approval policy covers retire.
  - Path: it-admin@stryker.bluebook.test → HasEntraRole → Intune Administrator
- it-admin@stryker.bluebook.test can wipe 800 of 800 devices (100%), 120 of them personal, and no Multi Admin Approval policy covers wipe.
  - Path: it-admin@stryker.bluebook.test → HasEntraRole → Intune Administrator

### EXM-F-001: No MAA policy covers device wipe / retire / delete

Severity **high**, 3 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-001.md).

- No Multi Admin Approval access policy covers delete. 2 principals can delete devices without a second administrator's approval.
- No Multi Admin Approval access policy covers retire. 2 principals can retire devices without a second administrator's approval.
- No Multi Admin Approval access policy covers wipe. 4 principals can wipe devices without a second administrator's approval.

### EXM-F-002: No MAA policy covers scripts

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-002.md).

- No Multi Admin Approval access policy covers scripts. 2 principals can deploy Windows platform scripts, Remediations or macOS shell scripts without a second administrator's approval.

### EXM-F-003: No MAA policy covers apps

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-003.md).

- No Multi Admin Approval access policy covers deploy_app. 2 principals can deploy apps without a second administrator's approval.

### EXM-F-004: No MAA policy covers Intune RBAC role changes

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-004.md).

- No Multi Admin Approval access policy covers change_rbac. 2 principals can change Intune roles and role assignments without a second administrator's approval.

### EXM-R-004: Personal devices fall inside a destructive blast radius

Severity **high**, 2 findings. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-004.md).

- ga@stryker.bluebook.test can wipe, retire or delete 120 personal devices (of 800 devices in reach). Personal devices hold employees' own data.
  - Path: ga@stryker.bluebook.test → EligibleForEntraRole → Global Administrator
  - 7 more paths in the JSON report.
- it-admin@stryker.bluebook.test can wipe, retire or delete 120 personal devices (of 800 devices in reach). Personal devices hold employees' own data.
  - Path: it-admin@stryker.bluebook.test → HasEntraRole → Intune Administrator
  - 2 more paths in the JSON report.

### EXM-R-005: Standing (non-PIM) Global Admin / Intune Admin assignments

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-005.md).

- it-admin@stryker.bluebook.test holds Intune Administrator permanently. It needs no PIM activation, approval or time limit.

### EXM-R-014: Can read Windows LAPS passwords or BitLocker recovery keys

Severity **high**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-014.md).

- it-admin@stryker.bluebook.test can read Windows LAPS passwords and BitLocker recovery keys through Intune Administrator, for up to 600 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.

### EXM-F-005: No MAA policy protects MAA policy changes themselves

Severity **medium**, 1 finding. [What it is and how to fix it](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-005.md).

- The tenant has no Multi Admin Approval access policy, so nothing protects the creation or change of access policies. Intune protects access policy changes automatically once a policy exists.

---

[Methodology](https://github.com/danielguillaumont/ex-machina/blob/main/docs/methodology.md). Read-only. No changes were made to your tenant.
