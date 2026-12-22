# Tenant-tailored detections

`exmachina detections <snapshot>` writes KQL rules for Microsoft Sentinel or
a Log Analytics workspace. Generic rules watch every event. These rules name
the few objects an attacker needs in your tenant, taken from the snapshot.

```bash
exmachina detections tenant.exm.db --out detections/
exmachina detections tenant.exm.db --bulk 3   # EXM-D-001 fires at 3 devices in 5 minutes
```

Nothing is sent anywhere. The identities a rule names change as the tenant
changes, so regenerate after each snapshot (the GitHub Action can do this
weekly).

## Rules

| ID | Fires on | Watches | Severity |
|---|---|---|---|
| EXM-D-001 | Wipe, retire or delete of at least `--bulk` devices (default 5) in a 5-minute bin by one identity | Every user and app that can wipe, retire or delete a device | high |
| EXM-D-002 | Any wipe, retire or delete | Apps on an MAA exclusion list | high |
| EXM-D-003 | `Add member to group`, `Remove member from group` | MAA approver groups and groups nested in them | high |
| EXM-D-004 | `Reset password`, `Admin started password reset`, `Admin registered/updated/deleted security info` | MAA approvers | high |
| EXM-D-005 | `Update` or `Delete Conditional Access policy` | Every collected Conditional Access policy | medium |
| EXM-D-006 | `Add service principal credentials`, application "Certificates and secrets management" | Apps that can wipe, retire or delete a device | high |
| EXM-D-007 | `Add member to group` | Groups that a path to wiping, retiring or deleting devices passes through | high |
| EXM-D-008 | `Add member to role`, `Add eligible member to role`, `Add scoped member to role` | Entra roles that a path to wiping, retiring or deleting devices passes through | high |

A rule with nothing to watch in your tenant is skipped, and the command says
why.

**Why 5 minutes.** The Stryker wipes ran from about 05:00 to 08:00 UTC on
11 March 2026 and reached about 80,000 devices, as reported by
BleepingComputer and cited by glueckkanja (20 Mar 2026). Splunk's
"Microsoft Intune Bulk Wipe" fires on 5 wipes by one user within an hour.
A 5-minute bin on the identities that can do it fires in the first minutes.

## Where to set tripwires

`exmachina tripwires <snapshot>` ranks the objects that paths to wiping,
retiring or deleting devices pass through: groups, Entra and Intune roles,
apps someone can take over, and users someone can reset. The first rows are
where one alert catches the most identities, before any device is touched.

```text
   1. Intune Administrator (Entra role)
      catches 2 identities, up to 100 devices. Alerted by: EXM-D-008
      for example BlueBook Autopatch, nathan@forged.bluebook.test
   2. BlueBook Remote Wipe (Intune role)
      catches 2 identities, up to 40 devices. Alerted by: none yet
      for example hal@forged.bluebook.test, nathan@forged.bluebook.test
   3. Ops-Wipe (group)
      catches 2 identities, up to 40 devices. Alerted by: EXM-D-007
```

"none yet" means Ex Machina has no verified log signal for that object.
Intune role assignment changes are in IntuneAuditLogs, whose operation
names are not documented (V-031). EXM-D-004 watches password resets of
approvers only, so a reset of another user on a path shows as a gap. Use
`--format md` for a ticket or `--format json` for automation. It is a plan:
nothing is created in the tenant (ADR-034).

## Testing a rule before you enable it

For each rule the command writes three files:

- `<ID>.kql`: the rule.
- `<ID>.fire.kql`: the rule over an inline synthetic log (a `datatable` that
  shadows the real table). It must return at least one row.
- `<ID>.quiet.kql`: the rule over near misses: an unwatched identity or
  target, a failed action, a different operation and, for EXM-D-001, one
  device short in one bin and the full count split across two bins. It must
  return no rows.

Paste the test files into Log Analytics. They read no real data.

In CI, `internal/detect` checks every rule on every BlueBook fixture against
a Go model of the same logic (`Rule.Match`). The model is not the KQL
itself: until the test files run in a real workspace, a difference between
the two would not show (V-031).

## What is not verified yet

- **IntuneAuditLogs `Properties`.** Learn lists the table's columns but not
  the JSON inside `Properties`. The rules read `Actor.ObjectId`,
  `Actor.ApplicationId` and `TargetObjectIds`, as public queries do (Splunk;
  Ugur Koc's KQL_Intune; Thomas Kurth's "Mass Wipe / Retire Device Action").
- **Operation names.** `wipe ManagedDevice` and `retire ManagedDevice` appear
  in those queries. `delete ManagedDevice` is assumed.
- **The application credential activity.** Learn writes it with a hyphen;
  logs are reported to use an en dash, so the rule matches the shared text.
- **The role ID in role assignment events (EXM-D-008).** Learn lists the
  activities but not which ID the role carries in `TargetResources`. The
  rule watches both the role definition ID and the template ID (V-036).

The Entra activity names come from Learn's audit activity reference, and
the AuditLogs columns from the Azure Monitor table reference.

## Sources

Opened on 17 December 2026.

- IntuneAuditLogs table: <https://learn.microsoft.com/azure/azure-monitor/reference/tables/intuneauditlogs>
- AuditLogs table: <https://learn.microsoft.com/azure/azure-monitor/reference/tables/auditlogs>
- Entra audit activities: <https://learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities>
- Splunk, Microsoft Intune Bulk Wipe: <https://research.splunk.com/cloud/c3f48aa9-878e-443f-8889-e42a11a9bea9/>
- Ugur Koc, Audit-WipedDevices.kql: <https://github.com/ugurkocde/KQL_Intune>
- Thomas Kurth, Mass Wipe / Retire Device Action: <https://github.com/ThomasKur/Sentinel-And-DefenderXDR>
- glueckkanja, The Stryker Attack (20 Mar 2026): <https://www.glueckkanja.com/en/posts/2026-03-20-stryker-attack-intune-privilege>
