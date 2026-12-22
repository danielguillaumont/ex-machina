# Permissions

Ex Machina only reads. Its HTTP client refuses every request except `GET` and
read-only `$batch` (ADR-002). Even so, grant the collecting identity only read
permissions. `exmachina auth check` shows what a token holds, and `collect`
warns (EXM-R-008) if any of them can write.

Permission facts below come from the Microsoft Graph API reference pages,
checked 2026-12-01. Detail and sources: `docs/research/graph-endpoints.md`.

## Recommended set

Application permissions on Microsoft Graph, with admin consent:

| Permission | Required | Why |
|---|---|---|
| `Directory.Read.All` | yes | Users, groups, members, owners, Entra devices, delegated grants. `oauth2PermissionGrants` lists it as least privileged, so it also covers the rest. |
| `Application.Read.All` | yes | Service principals, app registrations, their owners and federated identity credentials, and Microsoft Graph app permission grants (`appRoleAssignedTo`). |
| `RoleManagement.Read.Directory` | yes | Entra role definitions, role assignments and PIM schedule instances. |
| `DeviceManagementRBAC.Read.All` | yes | Intune role definitions, role assignments, scope tags and Multi Admin Approval policies. |
| `DeviceManagementManagedDevices.Read.All` | yes | Intune managed devices (owner type, scope tags, Entra device ID). |
| `AuditLog.Read.All` | optional | Authentication methods report (MFA registration of MAA approvers) and user sign-in activity (EXM-R-013). Needs Entra ID P1 or P2. |
| `RoleManagementPolicy.Read.Directory` | optional | PIM activation rules per Entra role: approval, MFA, maximum duration (EXM-R-012, ADR-029). Needs Entra ID P2. |
| `Policy.Read.All` | optional | Conditional Access policies, read only to say whether MFA covers an approver whose password can be reset (EXM-F-017, ADR-024). |
| `DeviceManagementServiceConfig.Read.All` | optional | Windows Autopilot device registrations, to tell which devices at risk could rebuild themselves after a wipe (EXM-R-015). Least privileged for this list (Microsoft Learn, read 2026-12-22). |
| `AgentIdentity.Read.All` | optional | Lists Entra Agent ID identities. Without it, agents are still recognized by their `@odata.type`. |

Not needed in Session 1: `DeviceManagementConfiguration.Read.All`. No
collector reads configuration profiles, scripts or apps yet. It will be listed
here when one does.

Optional collectors that get `403` are recorded as `skipped` and the run still
succeeds. A required collector that fails makes the run partial (exit code 3),
and the report names it.

PIM data needs Entra ID P2. Without it, `entra_pim` is skipped and eligible
role assignments are not visible. The report says so.

## Per collector

`v1.0` and `beta` are the Graph API versions. Intune RBAC scope fields, scope
tags, device scope tags and MAA exist only in `beta`. Collection always uses
`beta` where it is needed; there is no flag to turn it off. Every report
lists the API version each collector used: the "Graph API versions" line in
the terminal, Markdown and HTML headers, and `snapshot.apiVersions` in JSON.
A collector cannot call an endpoint of another version (`run.use` in
`internal/collect`), so the list is exact.

| Collector | Endpoint | Version | Least-privileged permission (from the API page) |
|---|---|---|---|
| `users` | `/users` | v1.0 | `User.Read.All` |
| `maa` | `/deviceManagement/operationApprovalPolicies` | beta | `DeviceManagementRBAC.Read.All` |
| `groups` | `/groups` | v1.0 | `Group.Read.All` (the page lists a ReadWrite permission first; see research §2a) |
| `groups` | `/groups/{id}/transitiveMembers` | v1.0 | `GroupMember.ReadBasic.All` |
| `groups` | `/groups/{id}/members` (MAA approver groups only) | v1.0 | `GroupMember.Read.All` |
| `groups` | `/groups/{id}/owners` | v1.0 | `GroupMember.Read.All` |
| `agent_identities` | `/servicePrincipals/microsoft.graph.agentIdentity` | v1.0 | `AgentIdentity.Read.All` |
| `apps` | `/servicePrincipals` | v1.0 | `Application.Read.All` |
| `apps` | `/servicePrincipals/{id}/owners` | v1.0 | `Application.Read.All` |
| `apps` | `/applications` | v1.0 | `Application.Read.All` |
| `apps` | `/applications/{id}/owners` | v1.0 | `Application.Read.All` |
| `federated_credentials` | `/applications/{id}/federatedIdentityCredentials` | v1.0 | `Application.Read.All` |
| `pim_policies` | `/policies/roleManagementPolicyAssignments` | v1.0 | `RoleManagementPolicy.Read.Directory` |
| `sign_ins` | `/users?$select=id,createdDateTime,signInActivity` | v1.0 | `AuditLog.Read.All` (and `User.Read.All`) |
| `maa_requests` | `/deviceManagement/operationApprovalRequests` | beta | `DeviceManagementRBAC.Read.All` (already needed for `maa`) |
| `autopilot` | `/deviceManagement/windowsAutopilotDeviceIdentities` | v1.0 | `DeviceManagementServiceConfig.Read.All` |
| `apps` | `/servicePrincipals(appId='00000003-0000-0000-c000-000000000000')` | v1.0 | `Application.Read.All` |
| `apps` | `/servicePrincipals/{id}/appRoleAssignedTo` | v1.0 | `Application.Read.All` |
| `oauth_grants` | `/oauth2PermissionGrants` | v1.0 | `Directory.Read.All` |
| `entra_pim` | `/roleManagement/directory/roleAssignmentScheduleInstances` | v1.0 | `RoleAssignmentSchedule.Read.Directory` (or `RoleManagement.Read.Directory`) |
| `entra_pim` | `/roleManagement/directory/roleEligibilityScheduleInstances` | v1.0 | `RoleEligibilitySchedule.Read.Directory` (or `RoleManagement.Read.Directory`) |
| `entra_roles` | `/roleManagement/directory/roleDefinitions` (with `rolePermissions`, for custom roles) | v1.0 | `RoleManagement.Read.Directory` |
| `entra_roles` | `/roleManagement/directory/roleAssignments` | v1.0 | `RoleManagement.Read.Directory` |
| `intune_rbac` | `/deviceManagement/roleDefinitions` | beta | `DeviceManagementRBAC.Read.All` |
| `intune_rbac` | `/deviceManagement/roleDefinitions/{id}/roleAssignments` | beta | `DeviceManagementRBAC.Read.All` |
| `intune_rbac` | `/deviceManagement/roleAssignments` | beta | `DeviceManagementRBAC.Read.All` |
| `scope_tags` | `/deviceManagement/roleScopeTags` | beta | `DeviceManagementRBAC.Read.All` |
| `devices` | `/deviceManagement/managedDevices` | beta | `DeviceManagementManagedDevices.Read.All` |
| `entra_devices` | `/devices` | v1.0 | `Device.Read.All` |
| `auth_methods` | `/reports/authenticationMethods/userRegistrationDetails` | v1.0 | `AuditLog.Read.All` |
| `conditional_access` | `/identity/conditionalAccess/policies` | v1.0 | `Policy.Read.All` |

Why one call to `appRoleAssignedTo` instead of `appRoleAssignments` per service
principal: it lists every app permission granted on Microsoft Graph in one
paged read, so the cost does not grow with the number of apps.

## MAA exclusions file

Intune lets you exclude up to 50 enterprise applications from each Multi
Admin Approval access policy. Excluded apps bypass the policy for app-only
calls. Microsoft Graph documents no property for exclusions (V-017), so Ex
Machina cannot read them. List them in a YAML file and pass it to
`collect --maa-exclusions <file>`:

```yaml
version: 1
exclusions:
  - policy: Wipe needs approval                     # access policy display name or ID
    app_id: 11111111-2222-3333-4444-555555555555    # application (client) ID
    note: patch automation                          # optional
```

Copy the entries from the **Exclusions** step of each access policy in the
Intune admin center (**Tenant administration** > **Multi Admin Approval** >
**Access policies**). `collect` matches each entry to a collected policy. An unknown
policy name, or a name shared by two policies, stops the collection, so an
exclusion is never silently dropped. The exclusions are stored in the
snapshot and counted in its hash.

## Agents file

Microsoft Entra Agent ID marks agent identities and agent users, and Ex
Machina reads those marks (EXM-R-007). Agents built before Agent ID, such as
the app registration of an MCP server that calls Intune, look like any other
app. List them in a YAML file and pass it to `collect --agents <file>`:

```yaml
version: 1
agents:
  - app_id: 11111111-2222-3333-4444-555555555555     # service principal, by application (client) ID
    note: Intune MCP server                          # optional
  - object_id: 66666666-7777-8888-9999-000000000000  # user or service principal, by object ID
  - upn: fleet-bot@contoso.com                       # user, by user principal name
```

Each entry sets exactly one of `app_id`, `object_id` or `upn`. `collect`
matches each entry to one collected user or service principal. An entry that
matches nobody, or more than one, stops the collection, so a declared agent
is never silently dropped. The declarations are stored in the snapshot and
counted in its hash. Ex Machina never guesses agents from names.

## What is never collected

- Secret or certificate values. Only the number of credentials on each app.
- Device data beyond what scoping needs: name, OS, owner type, scope tags,
  enrollment type, Entra device ID and primary user ID.
- Sign-in logs, audit logs or mailbox data.

## Setting up an identity

1. Create an app registration in the tenant you administer.
2. Add the required application permissions above and grant admin consent.
3. Upload a certificate. Ex Machina does not support client secrets.
4. Check it: `exmachina auth check --auth cert --tenant <tenant-id> --client-id <app-id> --cert <cert.pfx>`.

Alternatively, use `--auth devicecode` or `--auth azcli` with a user who
holds a read-only role, such as Global Reader. Delegated tokens see only what
that user can see.

In GitHub Actions, use `--auth github-oidc --tenant <tenant-id> --client-id
<app-id>` with a federated credential on the app instead of a certificate
(docs/github-action.md). Nothing secret is stored.
