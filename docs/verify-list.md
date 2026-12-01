# Verify list

Every fact about Microsoft Graph, Entra, Intune or BloodHound that the code
relies on but that has not yet been confirmed against current documentation or
a real tenant. Each item matches a `// TODO(verify):` comment in the code or a
`verified: null` entry in a catalog.

When you confirm an item, update the code or catalog (`verified: <date>`), cite
the source, and move the item to **Resolved** with the date.

## Open

| # | What | Where in code | How to check |
|---|---|---|---|
| V-002 | Graph permission names follow `Resource.Operation[.Constraint]`, so the second segment tells read from write | `internal/auth/permissions.go` | <https://learn.microsoft.com/graph/permissions-overview> naming section |
| V-003 | Whether `$select` on `/groups/{id}/transitiveMembers` (and `members`, `owners`) needs `ConsistencyLevel: eventual` | `internal/endpoints/endpoints.go` (`GroupTransitiveMembers`) | The list page says query parameters need advanced queries; the advanced-queries page lists only `$filter`/`$search`/`$count`. Check one live call with and without the header. `docs/research/graph-endpoints.md` §2b |
| V-004 | Whether `GET /roleManagement/directory/roleAssignments` works without `$filter` | `internal/endpoints/endpoints.go` (`EntraRoleAssignments`) | <https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments> and one live call |
| V-005 | Whether the per-definition Intune assignment list already returns `scopeType`, `resourceScopes` and `roleScopeTagIds` | `internal/endpoints/endpoints.go` (`IntuneRoleAssignments`) | One live beta call to `/deviceManagement/roleDefinitions/{id}/roleAssignments` |
| V-006 | `$select` support and maximum page size on beta `/deviceManagement/managedDevices` | `internal/endpoints/endpoints.go` (`ManagedDevices`) | <https://learn.microsoft.com/graph/api/intune-devices-manageddevice-list?view=graph-rest-beta> and a live call |
| V-007 | Exact `@odata.type` strings for devices and service principals in member and owner lists (`#microsoft.graph.device`, `#microsoft.graph.servicePrincipal`) | `internal/bluebook/graphjson.go` | Doc examples show only user and group. Confirm in a recorded response. `docs/research/graph-endpoints.md` §2b |
| V-008 | Intune `allowedResourceActions` strings such as `Microsoft.Intune_RemoteTasks_Wipe` | `fixtures/*/tenant.yaml`; catalogs from M4 | Community sources only. Export a built-in role definition from a real tenant. `docs/research/permissions.md` |
| V-009 | The built-in Default scope tag has ID `"0"` | `fixtures/*/tenant.yaml` | Microsoft MAA Graph sample and community exports. Confirm with `GET /beta/deviceManagement/roleScopeTags` |
| V-010 | `managedDevice.azureADDeviceId` equals `device.deviceId` (not `device.id`) | `internal/bluebook` (device generation); device-group scoping from M4 | `docs/research/graph-endpoints.md`; confirm on one enrolled device |
| V-011 | An Intune assignment's reach for remote actions is scope groups AND scope tags (a device needs at least one of the assignment's tags; no tags means no filter) | device counting (M4 Reach); `fixtures/bluebook-small`, `fixtures/bluebook-scoped` answer keys | Docs say groups decide what admins "can manage" and tags what they "can see", but never state the intersection for remote actions. Lab test in Session 2. `docs/research/permissions.md` §4 |
| V-012 | App-only Graph permissions (for example `PrivilegedOperations.All`) act on every Intune device, not bound by scope tags or scope groups | `catalogs/graph_app_permissions.yaml` | No doc found either way. Permission descriptions name all "devices managed by Microsoft Intune". Lab test in Session 2. `docs/research/permissions.md` §4 |
| V-013 | `DeviceManagementConfiguration.ReadWrite.All` can create and assign apps and Windows scripts (v1.0 pages say yes, beta pages list only the Apps or Scripts permission) | `catalogs/graph_app_permissions.yaml` | `docs/research/permissions.md` §1b, §1c; lab test |
| V-014 | A device whose primary user is in an assignment's scope group is in scope | device counting; `fixtures/bluebook-scoped` (fred) | "define the groups of users and devices that an admin ... can manage". Lab test |
| V-015 | `allLicensedUsers` scope reaches the devices of licensed users (modelled as devices with a primary user) | device counting; `fixtures/bluebook-scoped` (lars) | Licence data is not collected. Lab test |
| V-016 | An admin who can assign Intune roles (`Roles_Assign`) can create an assignment over all devices, whatever their own scope | escalation paths (`grant_intune_role`, M4 Reach) | Modelled as the worst case. Intune docs do not say whether the assigner's own scope limits the new assignment. Lab test |
| V-017 | Microsoft Graph has no property for MAA access policy exclusions | `collect --maa-exclusions` (user-supplied file); EXM-F-006 | Not on the beta `operationApprovalPolicy` resource page; the Intune admin center shows an Exclusions tab. `docs/research/graph-endpoints.md` §MAA. Re-check the resource page each release |
| V-018 | MAA protects access policy changes even before the first access policy exists | EXM-F-005 (raised only when no policy exists) | "Because this resource type is automatically protected, it isn't available as a selectable profile type." Silent on the empty tenant. ADR-008. Lab test |
| V-019 | Which `userRegistrationDetails.methodsRegistered` values are phishing-resistant methods | EXM-F-014 | Learn lists the methods by name (authentication strengths page) but `methodsRegistered` gives only examples ("such as mobilePhone, email, passKeyDeviceBound"). ADR-008 |
| V-020 | A role-assignable group can be an MAA approver group | EXM-F-011 fix advice; `fixtures/bluebook-forged-key` (App-Approvers) | MAA requires "a security group" and says nothing about role-assignable groups. Lab test |
| V-021 | When two MAA access policies cover the same action, one approval from either policy's approver group is enough | EXM-F-016 (weakest reading, ADR-008 decisions 9 and 14) | Not documented. Lab test: two `deviceWipe` policies with different approver groups |
| V-022 | Does the MAA Scripts access policy cover Remediations (`deviceHealthScripts`, including Run Remediation on demand) and macOS shell scripts (`deviceShellScripts`)? Are compliance discovery and custom attribute scripts a way to run arbitrary code? | EXM-F-007; script protection credit (ADR-009); `catalogs/maa_policy_types.yaml` `unproven` | Learn: "Applies to deploying scripts to devices that run Windows." Lab test: with a Scripts policy, create and assign a Remediation and a shell script and see whether approval is requested. A proven channel moves to `protects` and EXM-F-007 stops naming it |
| V-023 | How GitHub code scanning shows a SARIF result whose `artifactLocation.uri` (`exmachina/tenant`) is not a file in the repository, and whether our own `primaryLocationLineHash` fingerprints de-duplicate alerts across weekly runs | `internal/report/sarif.go` (`SARIFLocation`, `Fingerprint`); the Action (M9) | GitHub requires a physical location per result and does not address non-file results ("SARIF support for code scanning", read 2026-12-01). Check by uploading the Action's SARIF twice in M9 |
| V-024 | Does a PIM-eligible Entra role protect its holder from password and method resets the way an active role does? Are approvers in "restricted management" administrative units (not collected) protected? | EXM-F-017 target classes (`internal/foureyes/takeover.go`) | Learn's "Who can reset passwords" table does not mention eligible roles. Weakest reading: only active roles protect. Lab: make an approver eligible for User Administrator and try a Helpdesk Administrator reset |
| V-025 | Does a password reset alone let an attacker sign in as an approver and approve an MAA request, or do MFA and Conditional Access stop it? | EXM-F-017 for Password, Helpdesk and User Administrators and `User-PasswordProfile.ReadWrite.All` | Conditional Access is not collected. Weakest reading: a password reset is a takeover. Lab: reset a test approver's password and try to approve |
| V-026 | What `User-PasswordProfile.ReadWrite.All` and `UserAuthenticationMethod.ReadWrite.All` can reset app-only (does the app also need an Entra role, and are admins excluded?), and which approvers an administrative-unit-scoped reset role reaches | EXM-F-017 app and scoped actors (`catalogs/credential_reset.yaml`) | The user-update page says the app needs at least User Administrator, but its example names only the permission. The resetPassword page returned 404. Weakest reading: every user |

## Resolved

| # | What | Resolution | Date |
|---|---|---|---|
| V-001 | The Microsoft Graph application ID `00000003-0000-0000-c000-000000000000` | The Graph permissions reference resolves permission IDs with `GET /servicePrincipals(appId='00000003-0000-0000-c000-000000000000')`. Source: <https://learn.microsoft.com/graph/permissions-reference> | 2026-12-01 |
