# ADR-008: Four Eyes model

- Status: accepted
- Date: 2026-12-01

## Context

BUILD_PLAN.md §1.10 lists 13 Four Eyes checks: six about Multi Admin
Approval (MAA) coverage (EXM-F-001..006) and seven about forging the
second key (EXM-F-010..016). Each is one line. Turning them into code needs
choices about who counts as an approver, what "can add members" means, and
when a principal can approve its own request. The BlueBook answer keys must
match exactly, so the choices are fixed here.

What Microsoft documents (Intune MAA page, read 2026-12-01; quotes in
`docs/research/permissions.md` §5):

- An approver "must be a member of the approver group that's assigned to
  the access policy", and "Users must be direct members of the assigned
  groups".
- The approver group "must be a security group". Being role-assignable is
  not required.
- "An administrator can't approve their own requests, even if they're a
  member of the approver group."
- "Applications can't approve or reject MAA requests — only interactive
  admin accounts can approve requests."
- Exclusions apply only to app-only calls, and "Excluding an application
  bypasses MAA protection for the affected resource type."
- "Changes to access policies require a second administrator's approval.
  Because this resource type is automatically protected, it isn't available
  as a selectable profile type."

## Decision

1. **Coverage checks run on every snapshot.** A tenant with no access
   policy gets EXM-F-001..005. There is one EXM-F-001 per uncovered
   capability (wipe, retire, delete), so each one can be fixed and verified
   separately.
2. **EXM-F-005 is raised only when no access policy exists.** Learn says
   access policy changes are protected automatically. With no policy, there
   is nothing to approve them against. Whether the automatic protection
   applies before the first policy exists is not documented (V-018).
3. **Forgery checks (EXM-F-010..016) run only when at least one access
   policy exists.** Without a policy there is no second key to forge, and
   coverage findings already say so.
4. **An approver is a direct user member of an approver group.** Nested
   members are not counted, because Learn says nested membership "may
   result in unreliable behavior". Service principals are not approvers,
   because apps cannot approve.
5. **"Can add members to group G"** reuses the Reach rule
   (docs/methodology.md section 4): a user owner of G, or a holder of
   `add_group_member` (or `add_security_group_member` for a security group)
   when G is not role-assignable, or of `add_role_assignable_group_member`
   when it is. Entra roles count only when assigned tenant-wide. One
   principal's holdings include roles it gets through role-assignable
   groups.
6. **"Outside the approver group"** means not a direct member. A member who
   adds a second account is covered by EXM-F-012.
7. **Active versus eligible.** A standing or activated assignment raises
   EXM-F-010 and EXM-F-012. A PIM-eligible assignment raises EXM-F-013
   instead, once per principal and role.
8. **EXM-F-012 needs `create_user` and a way to add members to G, both
   active.** That is the "bring your own second key" path. Taking over an
   existing approver, for example by resetting their password, is a
   different path. It was added as **EXM-F-017** at the repo owner's request
   (2026-12-01). Its rules are in `catalogs/credential_reset.yaml`.
   - Only active roles protect a target (V-024).
   - A password reset alone counts as a takeover (V-025).
   - App permissions and roles scoped to an administrative unit reach every
     approver (V-026).
   - Eligible actors are reported, with "after activating the role in PIM".
9. **EXM-F-016 combines Reach and forgery.** It is raised for a principal
   that directly holds wipe, retire or delete over at least the threshold
   share of the fleet, where MAA covers that path and the principal can
   forge an approver group (EXM-F-012) of **any** covering policy. If two
   policies cover the same action, Microsoft does not document whether
   both must approve. The model assumes one approval is enough, because
   that is the weaker protection (decision 14, V-021). The finding's detail
   says so. There is one finding per principal. Its device count is the
   union over those capabilities.
10. **EXM-F-014 uses a catalog of phishing-resistant methods.** Learn
    lists Windows Hello for Business or platform credential, FIDO2 security
    keys and multifactor certificate-based authentication. The Graph
    `methodsRegistered` values for them are not documented as a full list,
    so the catalog marks its values `verified: false` (V-019). If the
    `auth_methods` collector did not run, EXM-F-014 is skipped with a
    warning. A disabled approver is not checked.
11. **EXM-F-015 counts enabled human approvers.** These are enabled direct
    user members that are not agent users. The minimum is 2, because one
    approver cannot approve their own request.
12. **Findings name a target.** Four Eyes findings are about a group or a
    policy as well as a principal. `Finding.Target` and the answer key's
    `target` field carry that name, so "gina can add members to
    MAA-Approvers" and "gina can add members to App-Approvers" are
    different findings.
13. **Everything is `status: modelled`.** Session 2 lab probes can upgrade
    a check to proven or disproven. Session 1 never claims proven.
14. **When behaviour is unverified, assume the weaker protection.** Ex
    Machina never models more protection than Microsoft documents or a lab
    test shows. Each such assumption is named in the finding's detail or
    docs page and tracked in `docs/verify-list.md`. Examples: decision 9
    (one approval is enough), decision 2 (no automatic protection before
    the first policy), decision 10 (an unknown method value is not
    phishing-resistant).

## Consequences

- An approver group that is both MAA-protected and reachable by many
  roles produces several EXM-F-010 findings, one per principal. That is
  intended: each one is a separate way to forge the second key.
- EXM-F-016 can understate. A principal that takes over an existing
  approver is not counted (decision 8).
- Decisions 2, 9 and 10 rest on undocumented behaviour. They are in
  `docs/verify-list.md` (V-018, V-021, V-019) for the Session 2 lab.
- Decision 9 was first written as "both policies must approve". The repo
  owner changed it on 2026-12-01 to the weaker reading, and decision 14
  states the general rule.
- Default severities and finding wording are for the repo owner to review.
