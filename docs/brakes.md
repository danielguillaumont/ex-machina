# Brakes

`exmachina brakes` writes emergency Conditional Access policies that block
every user and app able to wipe, retire or delete devices. The policies are
in report-only state. You review them, import them, and switch one on when
an attack is under way. It is the read-only part of the Session 3 "Wuxi"
idea in [`BUILD_PLAN.md`](../BUILD_PLAN.md): the brakes are staged ahead of
time, so stopping an attacker is one change, not an incident-day design
session.

Ex Machina only writes files. It never creates or changes a policy in the
tenant: its Graph client refuses every write (ADR-002).

```bash
exmachina brakes tenant.exm.db --break-glass breakglass1@contoso.com --out brakes/
```

## What it writes

| File | What it is |
|---|---|
| `users-brake.json` | Blocks every user with a path to wiping, retiring or deleting at least one device, except the break-glass accounts. |
| `apps-brake.json` | Blocks the same for apps (service principals) registered in this tenant. Needs Workload Identities Premium licenses. |
| `README.md` | Who each brake blocks, who no brake covers and why, and how to use them. |

Each policy is a Graph v1.0 `conditionalAccessPolicy` with:

- `state: enabledForReportingButNotEnforced` (report-only),
- all cloud apps and all client app types,
- the grant control `block`.

Users are included by object ID, including those whose reach needs PIM
activation or an escalation step: the brake is for the moment you do not
know which account the attacker holds.

## Break-glass accounts

`--break-glass` is required and repeatable. It takes a UPN or object ID of
a user in the snapshot. Every brake excludes these accounts, so turning a
brake on can never lock every administrator out. The output lists how many
devices each break-glass account can still destroy: protect them with
phishing-resistant MFA and monitoring of every sign-in.

## Who no brake covers

Some identities can destroy devices but cannot be blocked by Conditional
Access. They are listed with what to do instead:

- **Managed identities.** Conditional Access does not cover them. Remove
  their role assignments.
- **Apps not registered in this tenant** (multitenant and Microsoft apps).
  Conditional Access for workload identities covers only single-tenant
  apps registered in your tenant. Remove their permissions or disable the
  service principal.
- **Agent identities.** Ex Machina does not write a brake for them yet
  (V-037).

The app brake includes service principals whose app registration is in
this tenant. Whether a multitenant app registered here is covered is not
documented (V-037).

## How to use them

1. Review the files.
2. Import them in the Entra admin center, or with
   `POST /identity/conditionalAccess/policies` and
   `Policy.ReadWrite.ConditionalAccess`.
3. Leave them in report-only. The sign-in logs show what each would have
   blocked, so you can check that nothing essential is caught.
4. In an attack, switch the brake to `enabled`. Turning a policy on does
   not end sessions or tokens already issued: revoke the users' sessions
   too.
5. Run `brakes` again after access changes, and replace the imported
   policies.

## Sources

- Microsoft Learn, "conditionalAccessPolicy resource type" (v1.0), read 2026-12-22: <https://learn.microsoft.com/graph/api/resources/conditionalaccesspolicy?view=graph-rest-1.0>
- Microsoft Learn, "conditionalAccessConditionSet resource type" (v1.0), read 2026-12-22: <https://learn.microsoft.com/graph/api/resources/conditionalaccessconditionset?view=graph-rest-1.0>
- Microsoft Learn, "conditionalAccessClientApplications resource type" (v1.0), read 2026-12-22: <https://learn.microsoft.com/graph/api/resources/conditionalaccessclientapplications?view=graph-rest-1.0>
- Microsoft Learn, "Conditional Access for workload identities" (last updated 2026-03-24), read 2026-12-22: <https://learn.microsoft.com/entra/identity/conditional-access/workload-identity>
