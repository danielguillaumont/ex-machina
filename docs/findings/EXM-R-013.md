# EXM-R-013: Account that has not signed in for 90 days holds standing power to wipe devices

| | |
|---|---|
| Severity | medium |
| Status | derived from Reach and user sign-in activity |
| Since | Unreleased |
| ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts |

## What it is

An enabled user holds wipe, retire, delete or a script capability without
PIM, and has not signed in for 90 days or more before collection. A user
who never signed in counts from the day the account was created. One
finding is reported per user.

## Why it matters

Standing reach on an account nobody uses is pure risk. Its owner will not
notice a sign-in from someone else, and removing the reach is unlikely to
break any work. It is usually the cheapest fix in the report. Old
help-desk and project accounts are also the ones most often left out of
MFA rollouts and access reviews.

## How it is derived

- The user holds the capability through a standing role or assignment,
  directly or through a group (Reach, no escalation, no PIM).
- The optional `sign_ins` collector reads
  `GET /users?$select=id,createdDateTime,signInActivity` (v1.0, 500 per
  page). It needs `AuditLog.Read.All` and Entra ID P1 or P2.
- Idle days run from the latest of `lastSuccessfulSignInDateTime`,
  `lastSignInDateTime` and `lastNonInteractiveSignInDateTime` to the time
  of collection. With none set, they run from `createdDateTime`.
- Disabled accounts are left out: they cannot sign in.
- PIM-eligible reach is left out: activating it needs a sign-in, and
  EXM-R-012 covers activation.
- No sign-in data collected means no finding.

In `bluebook-small` (collected as of 2026-12-01), jay last signed in 214
days before and lena never signed in, 120 days after the account was
created. Both can wipe or retire 95 devices. ava has not signed in for 150
days, but holds the Intune Administrator role only as PIM-eligible, so the
account is not reported.

## How to fix it

- Remove the role or the group membership that gives the reach. If the
  account is no longer needed, disable it.
- Make the remaining admin roles PIM-eligible, so reach exists only while
  someone is using it.
- Run Entra access reviews on the groups and roles that hold device
  actions, with inactive-user recommendations turned on.

## References

- Microsoft Graph, List users (signInActivity, permission and licence note): <https://learn.microsoft.com/graph/api/user-list?view=graph-rest-1.0>
- Microsoft Graph, signInActivity resource: <https://learn.microsoft.com/graph/api/resources/signinactivity?view=graph-rest-1.0>
