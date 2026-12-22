# Methodology

How Ex Machina turns a read-only snapshot of Entra and Intune into findings.
Every rule here is implemented in code and tested against the BlueBook
fixtures. Where a rule rests on behaviour Microsoft has not documented, it is
marked **modelled** and listed in [`verify-list.md`](verify-list.md).

Status: sections are added milestone by milestone. This version covers the
graph model (M2).

## 1. Graph model

The snapshot is turned into a directed graph (`internal/model`).

### Nodes

| Kind | Built from | Notes |
|---|---|---|
| `User` | `/users` | Agent users (`@odata.type` `#microsoft.graph.agentUser`) also carry `AgentIdentity` |
| `Group` | `/groups` | Groups named as MAA approvers also carry `ApproverGroup` |
| `ServicePrincipal` | `/servicePrincipals` | |
| `ManagedIdentity` | `/servicePrincipals` with `servicePrincipalType` `ManagedIdentity` | |
| `AgentIdentity` | `/servicePrincipals` with `@odata.type` `#microsoft.graph.agentIdentity` or `servicePrincipalType` `ServiceIdentity`; or a principal listed in a user-supplied `agents.yaml` | Experimental. The node records whether the label is `documented` or `declared` |
| `Application` | `/applications` | |
| `EntraRole` | `/roleManagement/directory/roleDefinitions` | |
| `IntuneRole` | `/deviceManagement/roleDefinitions` (beta) | |
| `ScopeTag` | `/deviceManagement/roleScopeTags` (beta) | |
| `MAAPolicy` | `/deviceManagement/operationApprovalPolicies` (beta) | |
| `DeviceSet` | derived by Reach | A set of devices with company and personal counts |
| `Tenant` | the tenant ID | |

Agent classification (`model.AgentSources`) uses only these signals. A
documented marker wins over a declaration. Display names are never used.
EXM-R-007 is raised for agents that can wipe, retire or delete devices
directly (`docs/findings/EXM-R-007.md`).

Sources for the agent identity markers:
<https://learn.microsoft.com/graph/api/resources/agentidentity?view=graph-rest-1.0>
and <https://learn.microsoft.com/graph/api/resources/agentuser?view=graph-rest-1.0>
(accessed 2026-12-01).

Devices are not graph nodes. They are counted into `DeviceSet` nodes, so a
tenant with 100,000 devices still has a graph of a few thousand nodes.

**Principals** are the nodes that can act: users, service principals, managed
identities and agent identities. Findings are raised for principals. Groups
and roles appear in paths but cannot sign in, so they never head a finding.

### Base edges

| Edge | From → To | Built from |
|---|---|---|
| `MemberOf` | member → group | `/groups/{id}/transitiveMembers`; marked `direct` when `/members` lists it too |
| `OwnerOf` | owner → group, application or service principal | `/owners` of each |
| `HasEntraRole` | principal → `EntraRole` | `/roleManagement/directory/roleAssignments` |
| `EligibleForEntraRole` | principal → `EntraRole` | `/roleManagement/directory/roleEligibilityScheduleInstances` |
| `HasIntuneRole` | admin group → `IntuneRole` | `/deviceManagement/roleAssignments` (beta); the edge carries the assignment's scope groups, scope type and scope tags |
| `HasAppPermission` | service principal → Microsoft Graph service principal | `/servicePrincipals/{graph}/appRoleAssignedTo` (one read for every app; ADR-005); the permission name is resolved at runtime from the Graph service principal's `appRoles` |

Intune role assignments list admin **security groups** only, never users
(`members` is documented as "role member security group Entra IDs").
Source: <https://learn.microsoft.com/graph/api/resources/intune-rbac-deviceandappmanagementroleassignment?view=graph-rest-beta>.

Derived edges (`CanBecome`, `CanGrant`, `CanAddMember`, the `Can*`
capabilities, `ProtectedBy`, `CanApprove`) are described in later sections.

## 2. Grants

A **grant** is one capability or one power, held through one origin. The
mappings come from the catalogs in `catalogs/`, each entry with a source.

| Origin | Who holds it | Devices reached |
|---|---|---|
| Entra role (`catalogs/entra_roles.yaml`) | the assigned principal, or every member of a role-assignable group | every device. "Intune RBAC doesn't apply to Microsoft Entra roles. So, the Intune Service Admins role has full admin access to Intune no matter what scope tags they have." (Intune RBAC docs, quoted in `docs/research/permissions.md` §4) |
| Intune role assignment (`catalogs/intune_actions.yaml`) | every user in the assignment's admin groups, including nested members | the assignment's devices (section 3) |
| Microsoft Graph app permission (`catalogs/graph_app_permissions.yaml`) | the service principal | every device (modelled, V-012) |

Rules:

- Only tenant-wide Entra role assignments (`directoryScopeId` `/`) are
  counted. A role scoped to an administrative unit is listed as a warning.
- A PIM-eligible Entra role is a grant, marked as needing activation. An
  assignment that is active only through a PIM activation (`assignmentType`
  `Activated`) is not standing.
- Intune role assignments apply to admin users. A service principal in an
  admin group gets no Intune grant from it.
- A principal's **direct holdings** are its own grants plus those of every
  group it is a transitive member of.

### Catalog check

Microsoft documents the Intune permissions by their admin center names
("Remote tasks / Wipe") but not the strings that role definitions carry
(V-008). A wrong string matches nothing, which would hide reach without any
error. So every analysis compares the catalog with the tenant
(`internal/findings/catalogcheck.go`):

- For each string in `catalogs/intune_actions.yaml`, it counts the tenant's
  Intune role definitions that allow it.
- **fail**: the tenant has at least one built-in role definition, and no
  definition allows any wipe, retire or delete string. Learn documents
  built-in roles that perform remote tasks: Help Desk Operator "performs
  remote tasks on users and devices", and School Administrator can retire
  devices ([Intune RBAC overview](https://learn.microsoft.com/intune/fundamentals/role-based-access-control/overview),
  updated 2026-04-16). The run warns and exits 3.
- **partial**: some strings are used and some are not. This is normal: a
  string can be right and simply unused in the tenant.
- **ok**: every string is used. **skipped**: no role definitions were
  collected.

The check catches a catalog that is wrong as a whole, such as a renamed
prefix. It cannot prove a single unused string right or wrong; the M11 lab
run does that ([`m11-lab-run.md`](m11-lab-run.md)).

## 3. Device counting

For an Intune role assignment:

```
scope =  devices that are members of a scope group (transitively)
       ∪ devices whose primary user is a member of a scope group      [resourceScope]
      or every device                                                  [allDevices, allDevicesAndLicensedUsers]
      or every device with a primary user                              [allLicensedUsers]

reach = scope                                     if the assignment has no scope tags
        scope ∩ devices with ≥ 1 of its tags      otherwise
```

- An untagged device carries the Default scope tag. "The default scope tag is
  automatically added to all untagged objects that support scope tags." Its
  ID is `"0"`, confirmed in a lab tenant on 2026-12-22 (V-009, resolved).
- "Admins that have no scope tags essentially have all scope tags", so an
  assignment without tags has no tag filter.
- Tag matching is *any*: `roleScopeTagIds` "will limit the visibility of any
  Intune resources to those that match any of the scope tags in this
  collection".
- Group members are Entra device objects. They are joined to managed devices
  through `managedDevice.azureADDeviceId` = `device.deviceId` (V-010). Entra
  devices that are not managed by Intune are not counted, and a warning says
  how many there were.
- An unknown future `scopeType` is counted as every device, with a warning.

The intersection of groups and tags for remote actions (V-011), the
primary-user rule (V-014) and `allLicensedUsers` (V-015) are **modelled**.
Microsoft's documentation says scope groups decide what an admin "can manage"
and tags what they "can see", but does not state the rule for remote actions
in those words. Session 2 lab tests will confirm or correct it.

Every count is split into company and personal devices
(`managedDeviceOwnerType`).

Sources: [scope tags](https://learn.microsoft.com/intune/fundamentals/role-based-access-control/scope-tags),
[RBAC overview](https://learn.microsoft.com/intune/fundamentals/role-based-access-control/overview),
quoted in `docs/research/permissions.md` §4.

## 4. Escalation paths

A **path** leads from a principal to a role or permission that holds a
capability. Reach runs a breadth-first search from every user and service
principal. Each **hop** is one way to gain more access:

| Hop | Edge | Who | Rule |
|---|---|---|---|
| Owner of an app registration or service principal | `OwnerOf`, `CanBecome` | users; service principals with `add_owned_app_credential` | Owners "are allowed to modify this object", and `addPassword` lists "owner (non-admin)" among the roles that can call it. A service principal acts through Graph, so it needs `Application.ReadWrite.OwnedBy` |
| `add_app_credential` | `CanBecome` | any | Becomes any service principal except managed identities |
| `reset_any_auth_method` | `CanBecome` | users only | Becomes any user. Password reset is "not supported" for application permissions |
| Owner of a group, or `add_group_member`, `add_security_group_member`, `add_role_assignable_group_member` | `CanAddMember`, `MemberOf` | any | Non-dynamic groups only. A role-assignable group needs `add_role_assignable_group_member`: "the *RoleManagement.ReadWrite.Directory* permission is required to be able to manage the membership of role-assignable groups. The *Group.ReadWrite.All* permission won't work." Only users get Intune grants from a group; a service principal that also has `create_user` can add a new user that a human signs in with |
| `grant_entra_role` | `CanGrant` | any | Assigns itself any catalogued Entra role |
| `grant_app_permission` | `CanGrant` | service principals | Grants itself any catalogued Graph app permission |
| `grant_intune_role` | `CanGrant` | users | Assigns itself any Intune role over all devices (worst case, V-016) |

Sources: [application addPassword](https://learn.microsoft.com/graph/api/application-addpassword),
[authenticationMethod resetPassword](https://learn.microsoft.com/graph/api/authenticationmethod-resetpassword),
[role-assignable groups](https://learn.microsoft.com/entra/identity/role-based-access-control/groups-concept),
quoted in `docs/research/permissions.md` and `docs/research/graph-endpoints.md` §4c.

Rules:

- The search depth is at most 4 hops. Membership and role steps inside a hop
  do not count toward the depth.
- Only objects that hold a grant or own something are hop targets. Others
  cannot extend a path.
- Each position (a principal, a joined group or a self-assigned role) is
  visited once per search, at its shortest distance.
- For each (principal, capability), Reach keeps the shortest path and up to 3
  alternatives, in breadth-first order. A direct holding is always first.
- **Reach over any path** is the union of devices for a capability across
  every position the search visits, not only the kept paths. EXM-R-003 uses
  it when it is larger than direct reach. EXM-R-004 uses it for personal
  devices.

Each path carries:

| Field | Meaning |
|---|---|
| `steps` | Edges from the principal to the role or permission that holds the capability. A role held directly is 1 step, and a role held through a group is 2 |
| `requiresPIMActivation` | Some step relies on a PIM-eligible Entra role |
| `requiresHumanSignIn` | A user signs in somewhere on the path. False only when every actor is a service principal (app-only) |
| `standing` | No PIM activation is needed, and no step relies on a PIM-activated (time-bound) assignment |
| `protectedBy` | IDs of MAA policies whose type protects the capability (`catalogs/maa_policy_types.yaml`). A policy does not protect an app permission held by a service principal that is excluded from it: "Excluding an application bypasses MAA protection for the affected resource type", and exclusions apply only to app-only calls ([MAA docs](https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval)). Four Eyes (M5) checks whether the remaining policies can be defeated |

At the path's last position, a principal may hold the capability through
several grants: a standing Intune role, an eligible Entra role, an app
permission. Reach groups them by what they need: standing, active through an
earlier PIM activation, then eligible. It emits one path per group that
reaches more devices than the group before:

- The first path counts only the devices of the easiest grants. A path
  marked `standing` reaches only what standing access reaches.
- Each later path adds the next group's devices and carries that group's
  flags (`requiresPIMActivation` for eligible roles).
- `protectedBy` on a path is the policies that cover **every** grant it
  counts. The principal uses whichever grant is least protected. For
  example, an app excluded from the wipe policy that also holds Intune
  Administrator calls with its app permission, so the policy does not
  protect its wipe.
- A capability counts as protected for EXM-R-001 only when every direct
  path is protected.
- A Graph app permission reached through escalation (`grant.app-permission`)
  is granted to the principal itself, so that principal's exclusions apply.

## 5. Scoring

Every path gets a score from 0 to 100. The score is deterministic and uses no
ML. The weights live in `catalogs/scoring.yaml`.

```
score = 100 * clamp(
          0.45 * log10(1 + devices) / log10(1 + fleet)   # blast share
        + 0.15 * (personal > 0)                          # privacy and legal exposure
        + 0.15 * (protectedBy is empty)                  # no brake
        + 0.10 * standing                                # no PIM
        + 0.10 * (not requiresHumanSignIn)               # app-only
        + 0.05 * 1 / steps                               # closeness
        , 0, 1)
```

The score is rounded to one decimal place. The blast share is logarithmic, so
going from 10 to 100 devices counts as much as going from 1,000 to 10,000.

Worked examples from `fixtures/bluebook-small` (300 devices, 20 personal, no
MAA):

| Path | Calculation | Score |
|---|---|---|
| Autopatch app holds `PrivilegedOperations.All` | 0.45 + 0.15 + 0.15 + 0.10 + 0.10 + 0.05 | 100.0 |
| nathan, standing Global Administrator | 0.45 + 0.15 + 0.15 + 0.10 + 0 + 0.05 | 90.0 |
| caleb owns the Autopatch registration (3 steps) | 0.45 + 0.15 + 0.15 + 0.10 + 0 + 0.05 / 3 | 86.7 |
| ava, PIM-eligible Intune Administrator | 0.45 + 0.15 + 0.15 + 0 + 0 + 0.05 | 80.0 |
| jay, help desk over 95 devices (2 steps) | 0.45 × log10(96) / log10(301) + 0.15 + 0.15 + 0.10 + 0 + 0.05 / 2 | 78.5 |

### Sensitivity

The weights are a judgement, not a measurement. `TestScoringSensitivity`
(`internal/findings/metamorphic_test.go`) checks that the ranking does not
hang on their exact values. It scales each weight by a random factor
between 0.8 and 1.2, renormalizes them to sum to 1, and ranks again, 200
times per BlueBook fixture. Results on 2026-12-17:

| Fixture | Principals ranked | Top 3 changed | Largest lead overturned | Lowest Kendall tau |
|---|---|---|---|---|
| bluebook-agents | 5 | never | 0.0 points | 1.000 |
| bluebook-forged-key | 3 | never | 0.0 points | 1.000 |
| bluebook-scoped | 8 | never | 3.0 points | 0.704 |
| bluebook-small | 8 | never | 2.3 points | 0.769 |

Principals within about 3 points of each other can swap places. Read
scores that close as a tie. The test fails if the top 3 ever change, or if
a lead of more than 5 points is overturned. The fixtures are small, so
these figures show the method works; they do not predict a large tenant.

## 6. Four Eyes

Four Eyes asks two questions about Intune Multi Admin Approval (MAA):
which actions an access policy covers, and whether its second key can be
forged. Every Four Eyes finding is `status: modelled`. The full rules and
their reasons are in [ADR-008](adr/008-four-eyes-model.md).

**Coverage.** Each access policy's `policyType` maps to the actions it
covers (`catalogs/maa_policy_types.yaml`). An action with no policy raises
EXM-F-001 to EXM-F-004. EXM-F-005 is raised only when the tenant has no
policy. Apps excluded from a policy (listed in the exclusions file, because
Graph does not expose them) raise EXM-F-006. They also lose that policy's
protection on their own app-only paths (section 2).

**Approver groups.** Approvers are the direct, enabled user members of each
policy's approver group. Learn: "Users must be direct members of the
assigned groups."

**Who can add an approver.** The Reach rule from section 4: a user owner
of the group, or an active holder of the member power that fits the group
(`reach.MemberPowers`). PIM-eligible holders are listed separately
(EXM-F-013).

**Forging the key.** A principal that holds `create_user` actively and can
add members to an approver group can bring its own second key (EXM-F-012).
EXM-F-016 is an EXM-R-001 that MAA silenced, raised when the principal can
forge an approver group of any policy that covers its direct path. When two
policies cover one action, one approval is assumed to be enough: the
weaker reading, because Microsoft does not document it (V-021).

Worked example (`fixtures/bluebook-forged-key`): hal is in Ops-Wipe, whose
Intune role wipes the 40 devices in Wipe-Scope. "Wipe needs approval" covers
wipe, so there is no EXM-R-001 for hal's wipe. hal is also a standing User
Administrator. That role holds `create_user` and `add_group_member`, and
MAA-Approvers is not role-assignable. hal can create an account, add it to
MAA-Approvers and approve his own wipe of 40 devices: EXM-F-012 and
EXM-F-016.

**Taking over an approver.** A principal that can reset an enabled
approver's password or authentication methods can sign in as that approver
(EXM-F-017). The rules come from Learn's "Who can reset passwords" table
(`catalogs/credential_reset.yaml`).

- An approver is protected by every active Entra role it holds, and by being
  a member or owner of a role-assignable group. Only Privileged
  Authentication and Global Administrators can reset those members.
- An actor must be allowed for every one of these.
- Weakest readings, because the protection is not documented:
  - eligible roles give no protection (V-024);
  - a password reset alone is a takeover (V-025), even when Conditional
    Access requires MFA (see below);
  - app permissions and roles scoped to an administrative unit reach every
    approver (V-026).

In the worked example, pia, a Helpdesk Administrator, can reset ana's
password but not ben's, because ben is an Authentication Administrator.
Only nathan can reset carl, who is in the role-assignable App-Approvers
group.

**Conditional Access context (ADR-024).** When `Policy.Read.All` is granted,
Ex Machina reads the Conditional Access policies and adds a sentence to each
password-only takeover. It names the policies that require MFA for the
approvers and says how many of them have an MFA method registered. The
severity does not change: whether MFA stops the takeover is modelled, not
tested (V-025).

A policy counts only when nothing in it can leave a sign-in uncovered:

- its state is `enabled` (report-only policies do not enforce);
- it targets all applications, with no excluded application and no user
  action;
- it targets all client app types, or none;
- it sets no other condition, such as a location, platform, device filter
  or risk level;
- every way to satisfy its grant includes MFA: `mfa` or an authentication
  strength, and under `OR` no other control.

An approver is in scope when the policy includes all users, the approver, a
group it belongs to (transitively), or a role it holds as an active, direct,
tenant-wide assignment. Any form of a role, including eligible and
group-held ones, counts for `excludeRoles` (V-029). Each doubt is read
against the defender, because a false "covered" would hide a real takeover.

In the worked example, "Require MFA for MAA approvers" covers ana. Three
decoys do not count: a report-only policy, a policy that skips trusted
locations, and one that accepts a compliant device instead of MFA.

**Admin MFA coverage (EXM-R-009, ADR-026).** The same rules apply to every
user who can wipe, retire, delete or run scripts on devices directly. A user
with no covering policy gets EXM-R-009, which lists each policy that asks
for MFA, applies to them and has a gap. It is critical when the user also
has EXM-R-001, and high otherwise. In the worked example, nathan and hal get
it; a fifth policy requires MFA for their roles but leaves out one app.

## 7. Reports

Every report format renders the same analysis (ADR-010).

**Doomsday list.** One row for each principal that can reach at least one
device with any capability, by any path.

| Column | Meaning |
|---|---|
| Score | The principal's highest path score over every capability (section 5) |
| Devices, personal | The union of devices it can reach with any capability |
| Brake | The top path's MAA protection: `none`, `maa`, or `forgeable` when the principal can forge approval for a covering policy (EXM-F-016 rule) |
| 2nd key | `forge`: it can create an approver (EXM-F-012). `add`: it can add members to an approver group it is not in (EXM-F-010) |

Rows sort by score, then devices, then name. The terminal shows the top
10.

**Coverage matrix.** One row per capability, with the number of
principals that hold it directly over at least one device.

| Status | Meaning |
|---|---|
| `covered` | An access policy covers it, as Microsoft documents |
| `unproven` | A policy might cover it, but this is not documented. No protection credit (EXM-F-007, ADR-009) |
| `none` | No access policy covers it |

**Order.** EXM-F-016 comes first, then findings by severity, then by ID.

**Exit codes.**

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` (default `none`) |
| 1 | Findings at or above `--fail-on` |
| 2 | Usage error |
| 3 | Partial collection. This wins over 1, because the report is missing data |

**Experimental findings.** Findings marked experimental in
`catalogs/findings.yaml` (today only EXM-R-007) do not count towards
`--fail-on`. `--fail-on-experimental` counts them. When some are skipped,
a note on stderr says how many. This applies to `report`, `stryker-test`
and `diff`.

## 8. Diff

`exmachina diff old.exm.db new.exm.db` compares two snapshots of one tenant
(ADR-014).

- Findings are matched by the SARIF fingerprint: ID, principal, capability,
  role and target.
  - A finding is **new** or **resolved** when it is in only one snapshot.
  - It is **changed** when its severity or device counts moved.
  - Detail wording is ignored.
- Principals on the doomsday list are matched by object ID. They are
  **added**, **removed**, or **changed** when their devices, personal
  devices, brake or second key moved.
- Coverage lists capabilities whose Four Eyes status moved.
- Both snapshots are analyzed with the same EXM-R-001 threshold.
  Two different tenants are refused.
- `--fail-on <severity>` exits 1 when a **new** finding is at or above it.
  Experimental findings count only with `--fail-on-experimental`. A
  partial collection on either side exits 3.

In the worked example (`internal/report/diff_test.go`), a week later:
- four new devices take nathan from 100 to 104 devices;
- new hire zed joins Ops-Wipe;
- pia's Helpdesk role moves to zed;
- a retire approval policy is added.

The diff shows the following:
- zed is added with 40 devices.
- pia's EXM-F-017 is resolved and zed's is new.
- Retire coverage moves from none to covered, and four retire findings are
  resolved.
- hal still reaches 40 devices, but his brake moves from none to forgeable,
  because he can forge the new policy's approver group.
