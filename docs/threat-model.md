# Threat model

Status: draft for Session 1 (v1.0). Last reviewed 2026-12-01.

This document covers two things:

1. **The threat Ex Machina analyzes:** an identity that turns the Intune
   management plane against the devices it manages.
2. **Threats to Ex Machina itself:** what could go wrong when you run it.

## 1. The threat being analyzed

### Scenario

An attacker gains control of one identity that holds Intune power. That
identity might be a user, a group member, a service principal, a managed
identity or an automation agent. With it, the attacker uses Intune's own
remote actions to wipe, retire or delete devices, or pushes a script or app to
every device. No malware is needed: the management plane does the damage.

### Reference case

On 11 March 2026 attackers reportedly used Microsoft Intune's remote wipe
against Stryker's managed devices. Reported scale varies: a source told
BleepingComputer that about 80,000 devices were wiped between 05:00 and 08:00
UTC, while the group that claimed the attack said 200,000. Some employees
reported that personal phones enrolled in Intune were affected.

Sources (all accessed 2026-12-01):

- BleepingComputer, 11 March 2026 (Stryker: "no indication of ransomware or malware"): <https://www.bleepingcomputer.com/news/security/medtech-giant-stryker-offline-after-iran-linked-wiper-malware-attack/>
- Security Affairs, 17 March 2026 (cites a later BleepingComputer report for the 80,000 figure, and the attackers' claim of 200,000): <https://securityaffairs.com/189535/hacking/attack-on-stryker-s-microsoft-environment-wiped-employee-devices-without-malware.html>
- TechTarget, March 2026: <https://www.techtarget.com/searchsecurity/news/366640592/News-brief-Stryker-recovering-after-large-scale-cyberattack>
- MedTech Dive, March 2026: <https://www.medtechdive.com/news/stryker-attack-device-management-microsoft-iran/814844/>

The facts of this incident are contested. Ex Machina's argument does not depend
on them: it rests on what the Intune and Entra permission model allows, which
can be checked in any tenant.

### Attacker goals (what Reach measures)

| Goal | Capability in Ex Machina |
|---|---|
| Erase devices | `wipe` |
| Remove devices from management and strip corporate data | `retire` |
| Remove device records | `delete` |
| Run code on devices | `run_platform_script` (Windows), `run_remediation`, `run_shell_script` (macOS) |
| Push software to devices | `deploy_app` |
| Give itself or others any of the above | `change_rbac` and the grant powers (`CanGrant`) |

### The brake and how it fails (what Four Eyes measures)

Intune Multi Admin Approval (MAA) requires a second administrator to approve a
protected change. The second key is a member of an approver group. MAA fails
when:

- the destructive action is not covered by any MAA policy (EXM-F-001 to F-005),
- the actor is excluded from a policy (EXM-F-006),
- the attacker can make themselves, or an account they control, an approver
  (EXM-F-010 to F-013),
- approvers can be phished or there are too few of them (EXM-F-014, F-015).

All Four Eyes results in Session 1 are `status: modelled`. They are derived
from configuration, not demonstrated in a lab.

### Out of scope for Session 1

- Token theft, session hijacking or phishing techniques themselves. Ex Machina
  starts from "this identity is compromised" and asks what it can do.
- Platforms other than Entra and Intune (Configuration Manager, Jamf, Kandji).
  These are Session 5.
- Detection and response (Sessions 2 and 3).

## 2. Threats to Ex Machina itself

| # | Threat | Impact | Mitigation |
|---|---|---|---|
| T1 | A bug or malicious change makes the tool write to a tenant | Tenant damage from a tool sold as safe | Method and path allowlist in `internal/graphhttp`; refusal before any network I/O; tests that prove writes are refused; any allowlist change needs a test (CLAUDE.md rule 1) |
| T2 | The tool runs with more privilege than it needs | A stolen token from the tool's identity becomes a weapon | Token self-audit on start (EXM-R-008); `docs/permissions.md` lists the minimum read set |
| T3 | Snapshot leaks | Directory, role and device inventory exposed: a ready-made target list | Files written `0600`, names end in `.exm.db`, `.gitignore` blocks them, docs warn |
| T4 | Report leaks | Same as T3, in a more readable form | Reports are local files; the GitHub Action stores them as workflow artifacts, which inherit repository access controls; docs warn against public repos |
| T5 | Secrets on disk | Credential theft | No client secrets in docs; device code, Azure CLI, certificate or OIDC federation only |
| T6 | Misuse as reconnaissance | Attacker maps a victim tenant | Needs privileged read consent in the target tenant; no stealth or evasion features; SECURITY.md states authorized use only |
| T7 | Supply chain: tampered release binary or Action | Code execution in the user's CI with tenant read access | Signed checksums, SBOM, pinned Action versions (M9) |
| T8 | Wrong capability mapping | False sense of safety (false negatives) or noise (false positives) | Catalogs carry `source:` and `verified:` fields; BlueBook answer keys fail CI on any miss or false positive; M11 hand-checked lab run |
| T9 | Beta Graph endpoints change shape | Silent gaps in collection | Version pinned per collector; partial collection exits with code 3 and the report names the failed collectors |
| T10 | A snapshot is edited after collection: findings removed from the stored analysis, or data changed | A CI gate (`report --fail-on`, `diff`) passes on a tenant that should fail | The content hash and the stored analysis's hash are checked before any reuse (ADR-007 amendment). Both are unkeyed: they catch edits and stale data, not someone who can write the file and recompute them. Keep snapshots where only the gate can write them, as artifacts of the workflow that produced them |
