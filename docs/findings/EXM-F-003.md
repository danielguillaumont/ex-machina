# EXM-F-003: No MAA policy covers apps

| | |
|---|---|
| Severity | high |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools |

## What it is

No Multi Admin Approval (MAA) access policy of type `app` exists. The
detail says how many principals can deploy apps to devices today.

## Why it matters

An app deployment installs code on every device in its assignment. One
account can push a malicious package, or remove a required app, across the
fleet with no second admin involved.

## How it is derived

- A collected access policy with `policyType` `app` covers `deploy_app`
  (`catalogs/maa_policy_types.yaml`).
- If no such policy exists, the finding is raised.

## How to fix it

1. In the Intune admin center, go to **Tenant administration** > **Multi
   Admin Approval** > **Access policies**.
2. Create a policy of type **Apps**.

## References

- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
