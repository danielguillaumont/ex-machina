# EXM-F-006: MAA policy has exclusions (list each excluded object and what it bypasses)

| | |
|---|---|
| Severity | high |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction, [T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools |

## What it is

An enterprise application is excluded from a Multi Admin Approval (MAA)
access policy. There is one finding per excluded app and action the policy
covers. When the app holds that action through an app permission, the
finding gives the device count it can reach with no approval.

## Why it matters

Learn: "Excluding an application bypasses MAA protection for the affected
resource type." Exclusions apply to app-only calls, so anyone who holds the
app's credentials can take the action with no second admin. Learn also
says delegated calls are still enforced: "Calls made with delegated
authentication are always subject to MAA enforcement, even if the
application is excluded."

## How it is derived

- Microsoft Graph documents no property for exclusions (V-017). Ex Machina
  reads them from a file the tenant owner writes
  (`collect --maa-exclusions`; format in `docs/permissions.md`).
- Each exclusion is matched to a collected policy by ID or display name,
  and to a collected service principal by application (client) ID.
- Reach drops the policy from the excluded app's own app-only paths, so the
  app can also raise EXM-R-001 (docs/methodology.md section 2).
- If no exclusions file is given, this check cannot see exclusions. When
  the tenant has access policies but no exclusions were recorded, the
  analysis adds a warning saying so.

## How to fix it

1. Remove exclusions that are not needed. Each change needs a second
   administrator's approval.
2. For an app that must stay excluded, remove every app permission it does
   not need. Protect its credentials: use a certificate or managed
   identity, and limit who owns the app.
3. Review the exclusions list after every automation change.

## References

- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
- `docs/verify-list.md` V-017
