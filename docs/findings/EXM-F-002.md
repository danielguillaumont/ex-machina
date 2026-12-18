# EXM-F-002: No MAA policy covers scripts

| | |
|---|---|
| Severity | high |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools, [T1651](https://attack.mitre.org/techniques/T1651/) Cloud Administration Command |

## What it is

The tenant has no Multi Admin Approval (MAA) access policy for scripts at
all. The detail says how many principals can deploy Windows platform
scripts, Remediations or macOS shell scripts today.

## Why it matters

A script runs with system rights on every device it is assigned to. One
account can push a script that deletes data, installs malware or turns off
protections, with no second admin involved.

## How it is derived

- Scripts are three capabilities, one per channel: `run_platform_script`,
  `run_remediation` and `run_shell_script` (ADR-009).
- The finding is raised when no access policy covers or lists any script
  channel in `catalogs/maa_policy_types.yaml`. In practice, that means there
  is no policy of type `script`.
- When a script policy exists, channels it is not proven to cover are
  reported by EXM-F-007 instead.

## How to fix it

1. In the Intune admin center, go to **Tenant administration** > **Multi
   Admin Approval** > **Access policies**.
2. Create a policy of type **Scripts**.
3. Then deal with the channels it does not cover (EXM-F-007).

## References

- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
- `docs/adr/009-script-channels.md`
