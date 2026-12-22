# Case study: the first real-tenant run

Ex Machina was built and tested against synthetic tenants for its first four
releases. On 2026-12-22 it ran against a real Microsoft tenant for the first
time. This page covers what that run tested, the two bugs it found, how they
were fixed, and what is still untested. The full run log is
[`m11-lab-run.md`](m11-lab-run.md).

## The problem

Every finding was pinned by a hand-written answer key on a synthetic
BlueBook tenant. Those tenants show that the logic does what its author
intended. They cannot show that the author's picture of Microsoft Graph is
right, or that the tool behaves sensibly on a tenant nobody designed for it.

## The lab

- A new tenant with an Intune Plan 1 trial and Entra ID Free, used only for
  this test, with no real people or data.
- Set up by hand in the portals, because Ex Machina never writes to a tenant:
  - 6 users:
    - one Global Administrator;
    - one standing Intune Administrator;
    - two help desk members, holding Intune's built-in Help Desk Operator
      role over all devices and all users;
    - two approvers.
  - One app registration holding
    `DeviceManagementManagedDevices.PrivilegedOperations.All` (it can wipe
    devices), with no credentials.
  - A Multi Admin Approval policy for device wipe, left waiting for a second
    administrator's approval.
- 0 enrolled devices.
- Ex Machina signed in app-only with a certificate and 9 read-only Graph
  permissions.
- Before the run, the expected findings were written down from the setup.

## First run: v1.3.0

- Sign-in, collection and reports all worked:
  - 15 of 19 collectors ran.
  - 0 failed.
  - 4 were skipped with a clear reason, because their APIs need Entra ID P1
    or P2.
- The run reported 11 findings, and all 11 were correct, including:
  - The pending approval policy was rightly treated as no protection, since
    it does nothing until it is approved.
  - Both standing administrators were flagged.
  - The help desk role scoped to every device was flagged.
  - The Intune Administrator's access to device recovery secrets was flagged.
- The run also had two bugs, and both came from the same cause: the tenant
  had no devices.

| Bug | What happened | Why |
|---|---|---|
| Missed finding | The wipe-capable app was not reported (EXM-R-002) | The finding fired only when an identity reached at least one device, and the tenant had none |
| Misleading wording | "0 principals can wipe devices without a second administrator's approval" (EXM-F-001), when 5 could | Holders were counted as identities that reach a device, which was again none |

No synthetic tenant had 0 devices, so no answer key could catch either bug.
An empty tenant is common in practice: a new tenant, or one where
enrolment has not started yet. It is also the moment when the access model
gets set up.

## The fix

- [ADR-038](adr/038-empty-fleet.md): when a tenant has no managed devices, a
  held capability counts, because it reaches every device enrolled later in
  its scope.
- The wording says so. For example, "The tenant has no managed devices yet,
  so this counts every principal that holds the capability."
- A new synthetic tenant, `fixtures/bluebook-empty-fleet`, models the lab by
  hand. It uses BlueBook names and IDs, and its answer key pins both fixes.
  It runs in CI with the other fixtures, so the bug cannot come back
  unnoticed.
- No data from the real tenant is stored in the repository.

## Second run: the fix, on the same tenant

| | First run | Second run |
|---|---|---|
| Collectors ok / skipped / failed | 15 / 4 / 0 | 15 / 4 / 0 |
| Findings | 11 | 13 |
| Wipe-capable app (EXM-R-002) | missed | reported, for wipe and retire |
| Principals who can wipe (EXM-F-001) | "0" | "5" |
| False positives | 0 | 0 |

The fix shipped in v1.3.1.

The recorded Graph responses also settled five open questions about
Microsoft's APIs ([verify list](verify-list.md)):

- **V-004:** Entra role assignments can be listed without a filter.
- **V-005:** Intune role assignments listed per role definition include
  their scope fields.
- **V-009:** the Default scope tag has ID `"0"`.
- **V-008:** all 13 Intune permission strings in the catalog appear,
  spelled exactly so, in the tenant's built-in role definitions. Until then
  they had come only from community exports.
- **V-007:** the member type string for users was confirmed. The types for
  devices and service principals are still open.

## What is still untested on a real tenant

- **Device counts.** With 0 devices, no count could be checked. That covers
  EXM-R-001 (reach above the threshold), EXM-R-004 (personal devices),
  EXM-R-015 (no Autopilot) and every device number in a finding. These are
  tested only on synthetic tenants.
- **Checks that need Entra ID P1 or P2:**
  - privileged role activation (EXM-R-012, EXM-F-013);
  - MFA registration (EXM-R-009, EXM-F-014);
  - sign-in activity (EXM-R-013).

  On Entra ID Free these collectors skip with a reason, as designed.
- **Approval history** (EXM-F-018 to EXM-F-020): the tenant had no approval
  requests.
- **An active approval policy.** The lab's wipe policy was never approved,
  so the runs showed only that a pending policy counts as no protection.
  The other half, where an active wipe policy clears EXM-F-001 for wipe and
  the Four Eyes checks look at its approvers instead, is tested only on the
  synthetic `bluebook-forged-key` tenant. That tenant has an active wipe
  policy, and its answer key requires that EXM-F-001 for wipe is not
  reported, and that the ways to forge that policy's approval
  (EXM-F-010, EXM-F-012, EXM-F-016) are.
- **Four Eyes findings stay `modelled`.** Seeing that a policy is missing is
  not the same as showing in a lab that an attacker can get past one.

## What it shows

- Synthetic tests only catch the cases their author thought of. One real
  run, even on a nearly empty tenant, found a class of input (zero devices)
  that none of the synthetic tenants had.
- The fix went in with a regression fixture and an ADR. A second run on the
  unchanged tenant then showed the fix working.
- The limits are stated as plainly as the results.
