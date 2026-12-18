# EXM-R-009: Admin who can wipe devices can sign in without MFA to some apps

| | |
|---|---|
| Severity | high |
| Status | modelled from Conditional Access configuration; not tested in a lab |
| Since | Unreleased |
| ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts, [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force |

Severity rises to critical when the same user also has
[EXM-R-001](EXM-R-001.md) (ADR-026).

## What it is

A user can wipe, retire, delete or run scripts on devices directly, and no
enabled Conditional Access policy requires MFA for that user on every
sign-in to every app. The detail names each policy that applies to the user
but leaves a gap, and what the gap is.

It is reported only when Conditional Access was collected (`Policy.Read.All`,
ADR-024). A snapshot without it has no EXM-R-009: Ex Machina does not guess.

## Why it matters

The cheapest way to a mass wipe is to phish one admin who can issue it. MFA
is what stops a stolen password from being enough. A policy that leaves out
one app, is report-only, or skips trusted locations leaves a way in.

Bureau Veritas reported this case on 1 July 2026: a token for the Intune
Company Portal client reached Microsoft Graph without MFA for Intune and
Global Administrators, because the tenant's MFA policy did not cover that
app. The attacker could create and assign device scripts.

## How it is derived

- The user holds at least one of wipe, retire, delete or a script capability
  directly (no escalation), over at least one device. App-only identities
  are left out: they do not sign in with MFA (see
  [EXM-R-002](EXM-R-002.md)).
- A policy counts as covering the user only under the rules in
  [methodology §6, Conditional Access context](../methodology.md): enabled,
  all applications with no exclusions, all client app types, no other
  condition, and MFA in every way to satisfy the grant. The user is in scope
  through all users, a direct include, a group, or an active, direct,
  tenant-wide role (V-029).
- No covering policy gives a finding. Policies that ask for MFA, apply to
  the user and fail one of those rules are listed with the reason.
- Severity is critical when the user also has an EXM-R-001 finding, and high
  otherwise (ADR-026).

In `bluebook-forged-key`, nathan and hal both get EXM-R-009. Four policies
apply to them and each has a gap: one is report-only, one skips trusted
locations, one accepts a compliant device instead of MFA, and one leaves out
a single app.

## How to fix it

Require MFA, or a phishing-resistant authentication strength, for every user
who holds a destructive Intune capability, on all resources, with no excluded
apps. Microsoft's template "Require multifactor authentication for admins" is
a starting point. Then cut standing access: make the role eligible in PIM
([EXM-R-005](EXM-R-005.md)) and require Multi Admin Approval for the action
([EXM-R-001](EXM-R-001.md)).

## References

- Bureau Veritas, Microsoft Intune Conditional Access gap (1 Jul 2026): <https://cybersecurity.bureauveritas.com/blog/microsoft-intune>
- Conditional Access policy resource: <https://learn.microsoft.com/graph/api/resources/conditionalaccesspolicy?view=graph-rest-1.0>
- ADR-024, Conditional Access context; ADR-026, this finding's severity
