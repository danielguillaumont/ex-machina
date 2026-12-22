# MITRE ATT&CK mapping

Each finding lists the MITRE ATT&CK Enterprise techniques an attacker could
use *because of* that finding. The mapping says what a finding enables, not
what was observed. Ex Machina is read-only and sees configuration, not
activity.

- **Data:** [`catalogs/attack.yaml`](../catalogs/attack.yaml) lists technique names and tactics, copied from the
  ATT&CK STIX bundle, [Enterprise ATT&CK v20.1](https://github.com/mitre-attack/attack-stix-data) (read 2026-12-18).
  [`catalogs/findings.yaml`](../catalogs/findings.yaml) maps each finding to its techniques under `attack:`.
- **Where it shows:** SARIF rule tags (`mitre-attack/T1485`), the JSON report
  (`attack`, [`schemas/report.v1.json`](../schemas/report.v1.json)), the HTML report, each finding's page, and
  `exmachina export attack-navigator`.
- **Checks:** the catalog loader refuses a finding with no technique, an
  unknown technique, a malformed ID or an unknown tactic. Tests check that
  every catalogued technique is used and that each finding page shows the
  catalog's techniques.

ATT&CK v20 moved defense evasion techniques into new **stealth** and
**defense-impairment** tactics. T1562 Impair Defenses was revoked in favour of
T1685 Disable or Modify Tools, so EXM-F-005 maps to T1685.

## Navigator layer

```bash
exmachina export attack-navigator tenant.exm.db --out layer.json
```

This writes a layer in [format 4.5](https://github.com/mitre-attack/attack-navigator/blob/master/layers/LAYERFORMATv4_5.md).
Open it in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) with *Open Existing Layer*.
Each technique is scored by its most severe finding (4 critical, 3 high,
2 medium, 1 low) and coloured to match. Its comment counts the findings, and
its links open each finding's page. Accepted risks (`--accepted-risks`) are
left out.

## Mapping

| Finding | Techniques | Why |
|---|---|---|
| [EXM-R-001](findings/EXM-R-001.md) | [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction<br>[T1561](https://attack.mitre.org/techniques/T1561/) Disk Wipe | The identity can erase or remove devices at scale with nothing in the way. |
| [EXM-R-002](findings/EXM-R-002.md) | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts<br>[T1550.001](https://attack.mitre.org/techniques/T1550/001/) Use Alternate Authentication Material: Application Access Token<br>[T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction | The app signs in with a secret or certificate, not a person. Its token is the alternate authentication material, and wipe is the impact. |
| [EXM-R-003](findings/EXM-R-003.md) | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) Account Manipulation: Additional Cloud Roles<br>[T1098.001](https://attack.mitre.org/techniques/T1098/001/) Account Manipulation: Additional Cloud Credentials | The path adds a role or permission (T1098.003) or a credential on an app (T1098.001) to reach destructive power. |
| [EXM-R-004](findings/EXM-R-004.md) | [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction<br>[T1561](https://attack.mitre.org/techniques/T1561/) Disk Wipe | Wipe on personal devices destroys employees' own data. |
| [EXM-R-005](findings/EXM-R-005.md) | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts | A standing admin account is a valid cloud account with full power, usable as soon as it is signed in to. |
| [EXM-R-006](findings/EXM-R-006.md) | [T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools<br>[T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction | An Intune role scoped to all devices turns Intune into a fleet-wide deployment and wipe tool. |
| [EXM-R-007](findings/EXM-R-007.md) | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts<br>[T1550.001](https://attack.mitre.org/techniques/T1550/001/) Use Alternate Authentication Material: Application Access Token | An agent's identity is a cloud account whose tokens act without a person. |
| [EXM-R-008](findings/EXM-R-008.md) | [T1528](https://attack.mitre.org/techniques/T1528/) Steal Application Access Token | If Ex Machina's own token is stolen, its write permissions go with it. |
| [EXM-R-009](findings/EXM-R-009.md) | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts<br>[T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | An admin with no MFA on some apps can be taken over by password guessing or spraying. |
| [EXM-R-010](findings/EXM-R-010.md) | [T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools<br>[T1651](https://attack.mitre.org/techniques/T1651/) Cloud Administration Command<br>[T1539](https://attack.mitre.org/techniques/T1539/) Steal Web Session Cookie | Intune scripts or apps run code on the admin's device (T1072, T1651), where the admin's session cookies can be stolen (T1539). |
| [EXM-R-011](findings/EXM-R-011.md) | [T1199](https://attack.mitre.org/techniques/T1199/) Trusted Relationship<br>[T1550.001](https://attack.mitre.org/techniques/T1550/001/) Use Alternate Authentication Material: Application Access Token | The outside workload is trusted by the app and gets its token without a secret. |
| [EXM-R-012](findings/EXM-R-012.md) | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts | Whoever holds the eligible account can activate the role without approval. |
| [EXM-R-013](findings/EXM-R-013.md) | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts | A dormant account with power is a valid cloud account nobody watches. |
| [EXM-R-014](findings/EXM-R-014.md) | [T1555](https://attack.mitre.org/techniques/T1555/) Credentials from Password Stores<br>[T1078.003](https://attack.mitre.org/techniques/T1078/003/) Valid Accounts: Local Accounts | Entra ID stores the device secrets (T1555); a LAPS password signs in to the device's local administrator account (T1078.003). |
| [EXM-R-015](findings/EXM-R-015.md) | [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction | A wipe of devices that cannot set themselves up again keeps them out of use until someone rebuilds each by hand. |
| [EXM-F-001](findings/EXM-F-001.md) | [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction<br>[T1561](https://attack.mitre.org/techniques/T1561/) Disk Wipe | No second admin has to approve a wipe, retire or delete. |
| [EXM-F-002](findings/EXM-F-002.md) | [T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools<br>[T1651](https://attack.mitre.org/techniques/T1651/) Cloud Administration Command | No second admin has to approve a script, so code runs on devices unchecked. |
| [EXM-F-003](findings/EXM-F-003.md) | [T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools | No second admin has to approve an app deployment. |
| [EXM-F-004](findings/EXM-F-004.md) | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) Account Manipulation: Additional Cloud Roles | Intune role changes need no approval, so an attacker can grant itself a role. |
| [EXM-F-005](findings/EXM-F-005.md) | [T1484](https://attack.mitre.org/techniques/T1484/) Domain or Tenant Policy Modification<br>[T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools | MAA policies themselves can be changed without approval, which removes the control. |
| [EXM-F-006](findings/EXM-F-006.md) | [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction<br>[T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools | Excluded identities skip approval for the destructive actions the policy covers. |
| [EXM-F-007](findings/EXM-F-007.md) | [T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools<br>[T1651](https://attack.mitre.org/techniques/T1651/) Cloud Administration Command | Script channels whose coverage Microsoft does not document may run without approval. |
| [EXM-F-010](findings/EXM-F-010.md) | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation | Adding a member to the approver group gives the attacker an approver. |
| [EXM-F-011](findings/EXM-F-011.md) | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation | A group that is not role-assignable can be changed by more roles. |
| [EXM-F-012](findings/EXM-F-012.md) | [T1136.003](https://attack.mitre.org/techniques/T1136/003/) Create Account: Cloud Account | A new cloud account made an approver supplies the second key. |
| [EXM-F-013](findings/EXM-F-013.md) | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts<br>[T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation | An eligible account can activate a role that changes approvers. |
| [EXM-F-014](findings/EXM-F-014.md) | [T1621](https://attack.mitre.org/techniques/T1621/) Multi-Factor Authentication Request Generation<br>[T1111](https://attack.mitre.org/techniques/T1111/) Multi-Factor Authentication Interception | Approvers without phishing-resistant MFA can be pushed or phished for their MFA. |
| [EXM-F-015](findings/EXM-F-015.md) | [T1531](https://attack.mitre.org/techniques/T1531/) Account Access Removal | Locking out one approver stops approvals, so admins may switch the control off. |
| [EXM-F-016](findings/EXM-F-016.md) | [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction<br>[T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation | The identity can destroy devices and add itself as approver. |
| [EXM-F-017](findings/EXM-F-017.md) | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation<br>[T1556.006](https://attack.mitre.org/techniques/T1556/006/) Modify Authentication Process: Multi-Factor Authentication | Resetting an approver's password or MFA methods takes over the approver. |
| [EXM-F-018](findings/EXM-F-018.md) | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts | An approver who clicks through requests lets a stolen or misused admin account's destructive request pass as approved. |
| [EXM-F-019](findings/EXM-F-019.md) | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts | Taking over the one approver who handles almost every request gives the attacker the second key. |
| [EXM-F-020](findings/EXM-F-020.md) | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts | Two accounts that approve each other give whoever controls both a request and its approval. |
