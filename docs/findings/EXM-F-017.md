# EXM-F-017: Approver takeover: a principal can reset an approver's credentials

| | |
|---|---|
| Severity | critical |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation, [T1556.006](https://attack.mitre.org/techniques/T1556/006/) Modify Authentication Process: Multi-Factor Authentication |

## What it is

A principal can reset the password, or the authentication methods, of at
least one enabled approver in a Multi Admin Approval (MAA) approver group.
It can then sign in as that approver and approve requests, including its
own. The detail names the group, the approvers it can take over, the role
or app permission that allows it, and the access policies the group
approves.

## Why it matters

MAA trusts the approver group. Whoever can take over an approver's account
holds the second key without being in the group or changing it. This path
does not show up as a membership change (EXM-F-010, EXM-F-012). The
credential reset looks like routine helpdesk work.

## How it is derived

- The rules are in `catalogs/credential_reset.yaml`. They come from Learn's
  "Who can reset passwords" table (read 2026-12-01), the "Compare
  authentication roles" table, and the role-assignable groups page.
- Each enabled approver gets target classes:
  - each active Entra role it holds (a role not in Learn's table counts as
    "other roles");
  - "role-assignable group" when it is a member or owner of one;
  - "no admin role" when it has neither.
- An actor can take over the approver only when its rule allows every one
  of those classes.
- Actors:
  - Password, Helpdesk, Authentication and User Administrators reset only
    the targets in their column of the table. Privileged Authentication
    Administrator and Global Administrator reset every user.
  - Roles held through a group count for its members.
  - The Graph application permissions `User-PasswordProfile.ReadWrite.All`
    and `UserAuthenticationMethod.ReadWrite.All` count too.
  - Disabled actors are ignored, and an approver does not count as taking
    over itself.
- One finding is raised per principal and approver group.

### Assumptions (weakest reading, ADR-008 decision 14)

- **Only active roles protect a target.** Learn's table does not say
  whether a PIM-eligible role protects its holder (V-024).
  "Restricted management" administrative units are not collected, so
  their protection is not counted.
- **A password reset counts as a takeover.** Ex Machina cannot show that a
  new password alone fails to sign in (V-025). The detail says when a
  finding rests on this. When `Policy.Read.All` is granted, the detail also
  names the Conditional Access policies that require MFA for those
  approvers and how many of them have a method registered (ADR-024). The
  severity stays the same until a lab test shows what MFA stops. An
  approver with no method registered may be asked to register one with
  only the new password (V-030).
- **App permissions reach every user, and administrative-unit-scoped roles
  reach every approver** (V-026).
- **Eligible actors are reported.** The detail says "after activating the
  role in PIM".

## How to fix it

1. Make the approver group role-assignable. Then only Privileged
   Authentication Administrators and Global Administrators can reset its
   members' credentials.
2. Keep the number of Privileged Authentication Administrators and Global
   Administrators small, and make them PIM-eligible rather than standing.
3. Remove `User-PasswordProfile.ReadWrite.All` and
   `UserAuthenticationMethod.ReadWrite.All` from apps that do not need
   them.
4. Require phishing-resistant MFA for approvers (EXM-F-014). Then a
   password reset alone does not open the account.

## References

- Microsoft Learn, "Privileged roles and permissions in Microsoft Entra ID", "Who can reset passwords" (ms.date 2026-06-05), read 2026-12-01: <https://learn.microsoft.com/entra/identity/role-based-access-control/privileged-roles-permissions#who-can-reset-passwords>
- Microsoft Learn, "Use Microsoft Entra groups to manage role assignments" (ms.date 2026-03-16): <https://learn.microsoft.com/entra/identity/role-based-access-control/groups-concept>
- Microsoft Learn, Graph v1.0 `conditionalAccessPolicy` and `conditionalAccessUsers` resources, read 2026-12-17: <https://learn.microsoft.com/graph/api/resources/conditionalaccessusers?view=graph-rest-1.0>
- Microsoft Learn, "Use Multi Admin Approval in Intune": <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
- `docs/research/permissions.md` §6; `docs/verify-list.md` V-024, V-025, V-026
