# EXM-F-002: No MAA policy covers scripts

| | |
|---|---|
| Severity | high |
| Status | modelled |
| Since | v1.0 |

## What it is

No Multi Admin Approval (MAA) access policy of type `script` exists. The
detail says how many principals can deploy scripts to devices today.

## Why it matters

A script runs with system rights on every device it is assigned to. One
account can push a script that deletes data, installs malware or turns off
protections, with no second admin involved.

## How it is derived

- A collected access policy with `policyType` `script` covers `run_script`
  (`catalogs/maa_policy_types.yaml`).
- If no such policy exists, the finding is raised.
- A script policy covers only some script paths. Learn says it "Applies to
  deploying scripts to devices that run Windows". macOS shell scripts and
  on-demand remediations are not listed. A script policy therefore clears
  this finding, but it does not stop every script path. The catalog marks
  the type `partial`.

## How to fix it

1. In the Intune admin center, go to **Tenant administration** > **Multi
   Admin Approval** > **Access policies**.
2. Create a policy of type **Scripts**.
3. Limit who can manage macOS shell scripts and remediations, which the
   policy does not cover.

## References

- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
- `docs/research/permissions.md` §5 (script coverage gaps)
