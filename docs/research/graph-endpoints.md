# Microsoft Graph endpoint reference for Ex Machina (Session 1, read-only)

Researched 2026-12-01. Every fact below was read from the Microsoft Graph docs source
(`microsoftgraph/microsoft-graph-docs-contrib`, branch `main`, fetched 2026-12-01) or from
learn.microsoft.com pages fetched on the same date. Anything not confirmed in those sources is
marked **UNVERIFIED**.

URL conventions used below:

- `L:` = Learn page. Graph reference pages are `https://learn.microsoft.com/graph/api/<page>?view=graph-rest-1.0` (or `graph-rest-beta`).
- `R:` = raw markdown source: `https://raw.githubusercontent.com/microsoftgraph/microsoft-graph-docs-contrib/main/api-reference/<v1.0|beta>/<api|resources|includes/permissions>/<file>.md`.
- Permission tables on many pages live in `includes/permissions/<page>-permissions.md`; I read those directly.

General rules that apply to all directory (Entra) collections:

- Paging: follow the full `@odata.nextLink` URL; never extract `$skiptoken`. Default/max page size differs per API (listed per item). Source: L: https://learn.microsoft.com/graph/paging (ms.date 2025-04-02).
- `@odata.count` is only returned on the first page for directory resources. Source: same.
- Retry tip from paging docs: on a retry, keep using the nextLink of the last *successful* page, not a token received during a retry (`DirectoryPageTokenNotFoundException`). Source: `concepts/includes/paging-error-handling.md`.
- Limited information: if the app lacks permission to read a member type returned from a `directoryObject` collection (members, owners, …), the object is returned with only `@odata.type` and `id`; other properties are `null`. Source: `api-reference/includes/limited-info.md` (included on group-list-transitivemembers and group-list-owners).
- Advanced queries (`ConsistencyLevel: eventual` + `$count=true`) are required for `$search`, `$count`, `$filter` on relationships, `$orderby` with `$filter`, `endsWith`, etc. Plain `$select` and `$top` are not in the list of scenarios that need it. Source: L: https://learn.microsoft.com/graph/aad-advanced-queries (ms.date 2025-08-29).

---

## 1. Users — `GET /users`

| Item | Value |
|---|---|
| Path | `GET /users` |
| Version | v1.0 (also beta) |
| Least-privileged application permission | `User.Read.All` (table: User.Read.All, User.ReadWrite.All, Directory.Read.All, Directory.ReadWrite.All) |
| Paging | Default page 100, max 999 (`$top`). Max 500 if `signInActivity` is selected or filtered. `$skip` not supported. |
| `$select` | Supported. Several needed fields are **not returned by default** and require `$select`. |
| Source | L: https://learn.microsoft.com/graph/api/user-list?view=graph-rest-1.0 ; L: https://learn.microsoft.com/graph/api/resources/user?view=graph-rest-1.0 |

Default property set (returned without `$select`): businessPhones, displayName, givenName, id, jobTitle, mail, mobilePhone, officeLocation, preferredLanguage, surname, userPrincipalName.

| Property | Type | Default? | Notes (from resource page) |
|---|---|---|---|
| `id` | String | yes | Opaque. Supports `$filter` eq/ne/not/in. |
| `userPrincipalName` | String | yes | |
| `displayName` | String | yes | |
| `accountEnabled` | Boolean | **no — requires `$select`** | |
| `userType` | String | **no — requires `$select`** | Possible values `Member` and `Guest` (verbatim). |
| `onPremisesSyncEnabled` | Boolean | **no — requires `$select`** | `true` if synced from on-prem AD; otherwise not synced. Read-only. |

Recommended call: `GET /v1.0/users?$select=id,userPrincipalName,displayName,accountEnabled,userType,onPremisesSyncEnabled&$top=999`

Note: agent users (see §5) are a subtype of user and can appear here; list them specifically with `GET /users/microsoft.graph.AgentUser` (casing as written in the docs HTTP block; `@odata.type` is `#microsoft.graph.agentUser`).

Example (trimmed from user-list doc, Example 1):

```json
{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#users",
  "value": [
    {
      "businessPhones": [],
      "displayName": "Conf Room Adams",
      "mail": "Adams@contoso.com",
      "userPrincipalName": "Adams@contoso.com",
      "id": "6ea91a8d-e32e-41a1-b7bd-d2d185eed0e0"
    }
  ]
}
```

---

## 2. Groups

### 2a. `GET /groups`

| Item | Value |
|---|---|
| Path | `GET /groups` |
| Version | v1.0 (also beta) |
| Least-privileged application permission | Docs table (includes/permissions/group-list-permissions.md, last changed 2026-10-08) lists **`Group-NestingSupport.ReadWrite.All`** as least privileged, then Group.ReadBasic.All, Directory.Read.All, …, Group.Read.All, GroupMember.Read.All. That ReadWrite permission only covers the `disableNesting` property (permissions reference), so this looks like a docs autogeneration artifact. For a read-only tool use **`Group.Read.All`** (listed in the table). `Group.ReadBasic.All` is also listed; whether it returns `membershipRule` etc. is **UNVERIFIED**. |
| Paging | Default 100, max 999. `$skip` not supported. |
| `$select` | Supported. |
| Source | L: https://learn.microsoft.com/graph/api/group-list?view=graph-rest-1.0 ; L: https://learn.microsoft.com/graph/api/resources/group?view=graph-rest-1.0 |

| Property | Type | Default? | Notes |
|---|---|---|---|
| `id` | String | yes | |
| `displayName` | String | yes | |
| `isAssignableToRole` | Boolean | yes | Immutable, set at creation. If `true`: securityEnabled must be true, visibility `Hidden`, and the group can't be dynamic. |
| `groupTypes` | String collection | yes | Contains `Unified` → Microsoft 365 group; contains `DynamicMembership` → dynamic group. Otherwise security or distribution group with static membership. |
| `membershipRule` | String | yes | Rule for dynamic groups. |
| `membershipRuleProcessingState` | String | yes | `On` or `Paused` (verbatim). |
| `securityEnabled` | Boolean | yes | |
| `mailEnabled` | Boolean | yes | |

Example (trimmed from group-list doc):

```json
{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#groups",
  "value": [
    {
      "id": "45b7d2e7-b882-4a80-ba97-10b7a63b8fa4",
      "displayName": "Golf Assist",
      "groupTypes": ["Unified"],
      "isAssignableToRole": null,
      "mailEnabled": true,
      "membershipRule": null,
      "membershipRuleProcessingState": null,
      "onPremisesSyncEnabled": null,
      "securityEnabled": false
    }
  ]
}
```

### 2b. `GET /groups/{id}/transitiveMembers`

| Item | Value |
|---|---|
| Version | v1.0 (also beta) |
| Least-privileged application permission | `GroupMember.ReadBasic.All` (then Directory.Read.All, Group.Read.All, Group.ReadBasic.All, Group.ReadWrite.All, GroupMember.Read.All, GroupMember.ReadWrite.All). Hidden-membership groups need `Member.Read.Hidden`. |
| Query params | `$count`, `$filter`, `$search`, `$select`, `$top`. OData cast enabled, e.g. `/groups/{id}/transitiveMembers/microsoft.graph.user`. |
| Paging | Default 100, max 999. |
| Advanced query note | Page says "query parameters with this API, except for `$expand`, are supported only with advanced query parameters". The advanced-queries concept page only requires it for `$filter`/`$search`/`$count` on relationships. Whether plain `$select` needs `ConsistencyLevel: eventual` is ambiguous → **UNVERIFIED**; safe option: send `ConsistencyLevel: eventual` + `$count=true` when using `$select` here. |
| Returned objects | `directoryObject` collection with `@odata.type`. Members "can be users, devices, other groups, or service principals" (group.members); transitive members description: "users, devices, organizational contacts, and other groups". Expected `@odata.type` values: `#microsoft.graph.user`, `#microsoft.graph.group`, `#microsoft.graph.device`, `#microsoft.graph.servicePrincipal`, `#microsoft.graph.orgContact`. Only `#microsoft.graph.user` and `microsoft.graph.group` appear in the doc examples; the others are inferred from the type names → treat exact strings for device/SP/orgContact as **UNVERIFIED** until seen in a recorded response. |
| Source | L: https://learn.microsoft.com/graph/api/group-list-transitivemembers?view=graph-rest-1.0 |

Example (from doc):

```json
{
  "value": [
    {
      "@odata.type": "#microsoft.graph.user",
      "id": "11111111-2222-3333-4444-555555555555",
      "mail": "group1@contoso.com"
    }
  ]
}
```

### 2c. `GET /groups/{id}/owners`

| Item | Value |
|---|---|
| Least-privileged application permission | `GroupMember.Read.All` (then Group.ReadWrite.All, Directory.Read.All, Group.Read.All, GroupMember.ReadWrite.All) |
| Query params | `$filter`, `$count`, `$select`, `$search`, `$top`, `$expand`; OData cast enabled. Same advanced-query wording as 2b. |
| Returned objects | Owners "can be users or service principals". Limited to 100 owners. |
| Delegated note | In delegated mode, Intune Administrator can read owners "for security groups only". |
| Source | L: https://learn.microsoft.com/graph/api/group-list-owners?view=graph-rest-1.0 |

---

## 3. Directory roles (Entra RBAC) and PIM

### 3a. `GET /roleManagement/directory/roleDefinitions`

| Item | Value |
|---|---|
| Version | v1.0 (also beta) |
| Least-privileged application permission | `RoleManagement.Read.Directory` (then Directory.Read.All, RoleManagement.ReadWrite.Directory, Directory.ReadWrite.All) |
| Query params | `$filter` (`eq`, `in`) on `id`, `displayName`, `isBuiltIn`; `$expand` on relationships. `$select` / paging not described → page handling: follow nextLink if present. |
| Source | L: https://learn.microsoft.com/graph/api/rbacapplication-list-roledefinitions?view=graph-rest-1.0 ; L: https://learn.microsoft.com/graph/api/resources/unifiedroledefinition?view=graph-rest-1.0 ; L: https://learn.microsoft.com/graph/api/resources/unifiedrolepermission?view=graph-rest-1.0 |

| Property | Type | Notes |
|---|---|---|
| `id` | String | |
| `displayName` | String | |
| `templateId` | String | Read-only when isBuiltIn is true. |
| `isBuiltIn` | Boolean | |
| `isEnabled` | Boolean | |
| `isPrivileged` | Boolean | Nullable; `null` means classification unavailable, not "non-privileged". Only `microsoft.directory` namespace. |
| `rolePermissions` | unifiedRolePermission collection | |
| `rolePermissions[].allowedResourceActions` | String collection | |
| `rolePermissions[].condition` | String | Not supported for custom roles. |
| `rolePermissions[].excludedResourceActions` | String collection | "Not yet supported." |
| `inheritsPermissionsFrom` | relationship (appears in example) | |

Example (trimmed from doc):

```json
{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#roleManagement/directory/roleDefinitions",
  "value": [
    {
      "id": "729827e3-9c14-49f7-bb1b-9608f156bbb8",
      "displayName": "Helpdesk Administrator",
      "isBuiltIn": true,
      "isEnabled": true,
      "templateId": "729827e3-9c14-49f7-bb1b-9608f156bbb8",
      "version": "1",
      "rolePermissions": [
        {
          "allowedResourceActions": [
            "microsoft.directory/users/invalidateAllRefreshTokens",
            "microsoft.directory/users/password/update"
          ],
          "condition": null
        }
      ]
    }
  ]
}
```

### 3b. `GET /roleManagement/directory/roleAssignments`

| Item | Value |
|---|---|
| Version | v1.0 (also beta) |
| Least-privileged application permission | `RoleManagement.Read.Directory` (then RoleManagement.Read.All, Directory.Read.All, RoleManagement.ReadWrite.Directory, Directory.ReadWrite.All) |
| Query params | `$filter`, `$expand`, `$select`. Examples use `$filter=roleDefinitionId eq '…'&$expand=principal` and `$filter=principalId eq '…'`. Beta example: `$expand=roleDefinition&$filter=roleDefinition/isPrivileged eq true`. |
| Is `$filter` required? | Current docs do **not** say a filter is required. Unfiltered list behaviour not shown in examples → **UNVERIFIED** (test in replay). |
| Source | L: https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0 ; L: https://learn.microsoft.com/graph/api/resources/unifiedroleassignment?view=graph-rest-1.0 |

| Property | Type | Notes |
|---|---|---|
| `id` | String | |
| `principalId` | String | Users, role-assignable groups, service principals. `$filter` eq/in. |
| `roleDefinitionId` | String | `$filter` eq/in. |
| `directoryScopeId` | String | `/` = tenant-wide; otherwise a directory object (e.g. `/administrativeUnits/{id}`). `$filter` eq/in. |
| `appScopeId` | String | App-specific scope. |
| Relationships | `principal`, `roleDefinition`, `directoryScope`, `appScope` (expandable) | |

**Does `/roleAssignments` include PIM-activated assignments? Yes.** From the Entra PIM API concept page: "There's a one-to-one mapping between [roleAssignment and *AssignmentScheduleInstance]. That mapping means `roleAssignment` and `*AssignmentScheduleInstance` would both include: persistent (active) assignments made outside of PIM; persistent (active) assignments with a schedule made inside PIM; activated eligible assignments. PIM-specific properties (such as end time) will be available only through *AssignmentScheduleInstance." Source: L: https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-apis (ms.date 2026-04-23).

Example (from doc, Example 2):

```json
{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#roleManagement/directory/roleAssignments",
  "value": [
    {
      "id": "lAPpYvVpN0KRkAEhdxReEHJ1hPGqSKpHlqMuxhkE9B8-1",
      "principalId": "f1847572-48aa-47aa-96a3-2ec61904f41f",
      "resourceScope": "/",
      "directoryScopeId": "/",
      "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10"
    }
  ]
}
```

### 3c. Distinguishing standing vs activated: `GET /roleManagement/directory/roleAssignmentScheduleInstances`

| Item | Value |
|---|---|
| Version | v1.0 |
| Least-privileged application permission | `RoleAssignmentSchedule.Read.Directory` (then RoleAssignmentSchedule.ReadWrite.Directory, RoleManagement.Read.All, RoleManagement.Read.Directory, RoleManagement.ReadWrite.Directory) |
| Query params | `$select`, `$filter`, `$expand` |
| Semantics | "Instances of active role assignments … include those made through assignments and activation requests, and directly through the role assignments API." |
| Source | L: https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignmentscheduleinstances?view=graph-rest-1.0 ; L: https://learn.microsoft.com/graph/api/resources/unifiedroleassignmentscheduleinstance?view=graph-rest-1.0 |

| Property | Type | Notes |
|---|---|---|
| `id`, `principalId`, `roleDefinitionId`, `directoryScopeId`, `appScopeId` | String | |
| `assignmentType` | String | **`Assigned` or `Activated`** (verbatim). Activated = PIM activation of an eligible assignment. |
| `memberType` | String | `Inherited`, `Direct`, or `Group`. |
| `startDateTime`, `endDateTime` | DateTimeOffset | `null` endDateTime = no expiry (see example). |
| `roleAssignmentOriginId` | String | Id of the role assignment in Entra (join key to `/roleAssignments`). |
| `roleAssignmentScheduleId` | String | |

Example (from doc):

```json
{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#roleManagement/directory/roleAssignmentScheduleInstances",
  "value": [
    {
      "id": "lAPpYvVpN0KRkAEhdxReEAWz5Gtet_xOv8wxvTtTpfg-1",
      "principalId": "6be4b305-b75e-4efc-bfcc-31bd3b53a5f8",
      "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10",
      "directoryScopeId": "/",
      "appScopeId": null,
      "startDateTime": null,
      "endDateTime": null,
      "assignmentType": "Assigned",
      "memberType": "Direct",
      "roleAssignmentOriginId": "lAPpYvVpN0KRkAEhdxReEAWz5Gtet_xOv8wxvTtTpfg-1",
      "roleAssignmentScheduleId": "lAPpYvVpN0KRkAEhdxReEAWz5Gtet_xOv8wxvTtTpfg-1"
    }
  ]
}
```

### 3d. PIM eligibility: schedules vs instances

Which to use for "currently eligible": **`roleEligibilityScheduleInstances`**. PIM concept page: "*AssignmentSchedule and *EligibilitySchedule objects show current assignments and requests for assignments to be created in the future. *AssignmentScheduleInstance and *EligibilityScheduleInstance objects show current assignments only. When an eligible assignment is activated … the *EligibilityScheduleInstance continues to exist, new *AssignmentSchedule and *AssignmentScheduleInstance objects are created for that activated duration." Source: L: https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-apis

| | `roleEligibilitySchedules` | `roleEligibilityScheduleInstances` |
|---|---|---|
| Path | `GET /roleManagement/directory/roleEligibilitySchedules` | `GET /roleManagement/directory/roleEligibilityScheduleInstances` |
| Version | v1.0 | v1.0 |
| Least-privileged app permission | `RoleEligibilitySchedule.Read.Directory` | `RoleEligibilitySchedule.Read.Directory` |
| Higher alternatives | RoleEligibilitySchedule.ReadWrite.Directory, RoleManagement.Read.All, RoleManagement.Read.Directory, RoleManagement.ReadWrite.Directory | same |
| Query params | `$select`, `$filter`, `$expand` | `$select`, `$filter`, `$expand` |

So `RoleManagement.Read.Directory` (needed anyway for 3a/3b) also covers eligibility and assignment schedule instances; `RoleEligibilitySchedule.Read.Directory` is the narrower one.

Instance fields: `id`, `principalId`, `roleDefinitionId`, `directoryScopeId`, `appScopeId`, `startDateTime`, `endDateTime`, `memberType` (`Inherited`/`Direct`/`Group`), `roleEligibilityScheduleId`.

Schedule fields: `id`, `principalId`, `roleDefinitionId`, `directoryScopeId`, `appScopeId`, `createdUsing`, `createdDateTime`, `modifiedDateTime`, `memberType`, `scheduleInfo` (requestSchedule), `status`. `status` values verbatim: `Canceled`, `Denied`, `Failed`, `Granted`, `PendingAdminDecision`, `PendingApproval`, `PendingProvisioning`, `PendingScheduleCreation`, `Provisioned`, `Revoked`, `ScheduleCreated`.

Sources: L: https://learn.microsoft.com/graph/api/rbacapplication-list-roleeligibilityscheduleinstances?view=graph-rest-1.0 ; L: https://learn.microsoft.com/graph/api/rbacapplication-list-roleeligibilityschedules?view=graph-rest-1.0 ; resource pages unifiedroleeligibilityscheduleinstance / unifiedroleeligibilityschedule.

Example (instances, from doc):

```json
{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#roleManagement/directory/roleEligibilityScheduleInstances",
  "value": [
    {
      "id": "8MYkhImhnkm70CbBdTyW1BbHHAdHgZdDpbqyEFlRzAs-1-e",
      "principalId": "071cc716-8147-4397-a5ba-b2105951cc0b",
      "roleDefinitionId": "8424c6f0-a189-499e-bbd0-26c1753c96d4",
      "directoryScopeId": "/",
      "appScopeId": null,
      "startDateTime": "2022-04-12T14:44:50.287Z",
      "endDateTime": "2024-04-10T00:00:00Z",
      "memberType": "Direct",
      "roleEligibilityScheduleId": "77f71919-62f3-4d0c-9f88-0a0391b665cd"
    }
  ]
}
```

Paging note: `directoryRole` (legacy `/directoryRoles`) does not support paging (paging concept page). Paging behaviour of the unified role endpoints is not described → follow nextLink if present.

---

## 4. Applications and service principals

### 4a. `GET /servicePrincipals`

| Item | Value |
|---|---|
| Version | v1.0 (also beta) |
| Least-privileged application permission | `Application.Read.All` (then Application.ReadWrite.OwnedBy, Application.ReadWrite.All, Directory.Read.All) |
| Paging | **Default and maximum page size is 100** (not 999). |
| `$select` | Supported. `keyCredentials.key` is not returned in lists unless `$select` includes `keyCredentials`; `$select` of keyCredentials on SPs is throttled at **150 requests/minute per tenant**. (keyCredential page says `key` is only available on single-object GETs, otherwise `null`.) |
| Alternate key | `GET /servicePrincipals(appId='{appId}')` |
| Source | L: https://learn.microsoft.com/graph/api/serviceprincipal-list?view=graph-rest-1.0 ; L: https://learn.microsoft.com/graph/api/resources/serviceprincipal?view=graph-rest-1.0 |

| Property | Type | Notes |
|---|---|---|
| `id` | String | |
| `appId` | String | Alternate key. |
| `displayName` | String | |
| `servicePrincipalType` | String | See enum below. |
| `accountEnabled` | Boolean | |
| `appOwnerOrganizationId` | Guid | Tenant where the app is registered. |
| `appRoles` | appRole collection | |
| `keyCredentials` | keyCredential collection | |
| `passwordCredentials` | passwordCredential collection | |
| `servicePrincipalNames` | String collection | |

`servicePrincipalType` values (v1.0 resource page, verbatim): `Application`, `ManagedIdentity`, `Legacy`, `ServiceIdentity` (an agent identity), `SocialIdp` (internal use). The v1.0 text still says "can be set to three different values" while listing more — docs inconsistency. Beta page lists `Application`, `ManagedIdentity`, `ServiceIdentity` (agent identity), `SocialIdp`.

Resolving Graph app-permission GUIDs to names: the permissions reference itself recommends
`GET /v1.0/servicePrincipals(appId='00000003-0000-0000-c000-000000000000')?$select=id,appId,displayName,appRoles,oauth2PermissionScopes,resourceSpecificApplicationPermissions` (needs at least Application.Read.All). Source: L: https://learn.microsoft.com/graph/permissions-reference

appRole fields (L: https://learn.microsoft.com/graph/api/resources/approle?view=graph-rest-1.0):

| Property | Type | Notes |
|---|---|---|
| `id` | Guid | Matches `appRoleAssignment.appRoleId`. |
| `value` | String | Claim value, e.g. `DeviceManagementManagedDevices.Read.All`. |
| `displayName`, `description` | String | |
| `allowedMemberTypes` | String collection | `["User"]`, `["Application"]` or both. `Application` = application permission. |
| `isEnabled` | Boolean | |
| `origin` | String | `Application` or `ServicePrincipal`. Read-only. |

keyCredential metadata (L: …/resources/keycredential): `customKeyIdentifier` (Binary), `displayName` (String), `endDateTime`, `startDateTime` (DateTimeOffset), `key` (Binary; see `$select` note), `keyId` (Guid), `type` (String, e.g. `Symmetric`, `AsymmetricX509Cert`), `usage` (String, e.g. `Verify`).

passwordCredential metadata (L: …/resources/passwordcredential): `customKeyIdentifier` ("Do not use"), `displayName`, `endDateTime`, `startDateTime`, `hint` (first three characters), `keyId` (Guid), `secretText` (only on addPassword response; never readable later).

### 4b. `GET /applications`

| Item | Value |
|---|---|
| Least-privileged application permission | `Application.Read.All` |
| Paging | Default 100, max 999. |
| Fields | `id`, `appId`, `displayName`, `keyCredentials`, `passwordCredentials`, `appRoles`, `requiredResourceAccess` |
| Source | L: https://learn.microsoft.com/graph/api/application-list?view=graph-rest-1.0 |

### 4c. Owners

| Path | Least-privileged app permission | Source |
|---|---|---|
| `GET /servicePrincipals/{id}/owners` (also `(appId='{appId}')`) | `Application.Read.All` | L: …/serviceprincipal-list-owners |
| `GET /applications/{id}/owners` (also `(appId='{appId}')`) | `Application.Read.All` | L: …/application-list-owners |

Owners are "nonadmin users or servicePrincipals who are allowed to modify this object" (directoryObject collection).

### 4d. appRoleAssignments vs appRoleAssignedTo

| Path | Meaning (verbatim from docs) | Use for |
|---|---|---|
| `GET /servicePrincipals/{id}/appRoleAssignments` | "App role assignment for another app or service, **granted to this service principal**." Doc: "App roles that are assigned to service principals are also known as application permissions." | **Permissions GRANTED TO a client SP** (what the client can do). |
| `GET /servicePrincipals/{id}/appRoleAssignedTo` | "App role assignments for this app or service, granted to users, groups, and other service principals." Doc example: on the Microsoft Graph SP this "returns all service principals that have been granted any app-only permissions to Microsoft Graph." | All grants **on a resource** (e.g. call once on the Microsoft Graph SP to get every client with Graph app permissions). |

Both: least-privileged app permission `Application.Read.All`. appRoleAssignedTo supports `$select` and `$filter` (`eq`, `startswith`). Both note replication delays for recent changes.

appRoleAssignment fields (L: …/resources/approleassignment): `id` (String), `appRoleId` (Guid; `00000000-0000-0000-0000-000000000000` = default role), `principalId` (Guid — the client SP/user/group), `principalType` (`User`, `Group`, or `ServicePrincipal`), `principalDisplayName`, `resourceId` (Guid — resource SP), `resourceDisplayName`, `createdDateTime`, `deletedDateTime`.

Example (appRoleAssignments, from doc):

```json
{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#appRoleAssignments",
  "value": [
    {
      "id": "UxOIjjUXr0WvIe4TRFgqTY4z9Wu5KxpBtlEpoTGjw-A",
      "createdDateTime": "2021-02-02T04:22:45.4980259Z",
      "appRoleId": "e2a3a72e-5f79-4c64-b1b1-878b674786c9",
      "principalDisplayName": "dxprovisioning-graphapi-client",
      "principalId": "8e881353-1735-45af-af21-ee1344582a4d",
      "principalType": "ServicePrincipal",
      "resourceDisplayName": "Microsoft Graph",
      "resourceId": "fea94d6d-b5bf-44d2-a887-4f72a8d74f44"
    }
  ]
}
```

---

## 5. Microsoft Entra Agent ID

**Documented and in v1.0** (as of the docs fetched 2026-12-01). Docs subservice `entra-agent-id`.

| Object | `@odata.type` | Base type | List path | Least-privileged app permission | Version |
|---|---|---|---|---|---|
| Agent identity | `#microsoft.graph.agentIdentity` | servicePrincipal | `GET /servicePrincipals/microsoft.graph.agentIdentity` | `AgentIdentity.Read.All` | v1.0 + beta |
| Agent identity blueprint | `#microsoft.graph.agentIdentityBlueprint` | application | `GET /applications/microsoft.graph.agentIdentityBlueprint` | `AgentIdentityBlueprint.Read.All` | v1.0 + beta |
| Agent identity blueprint principal | `#microsoft.graph.agentIdentityBlueprintPrincipal` | servicePrincipal | `GET /servicePrincipals/microsoft.graph.agentIdentityBlueprintPrincipal` | `AgentIdentityBlueprintPrincipal.Read.All` | v1.0 + beta |
| Agent user | `#microsoft.graph.agentUser` | user | `GET /users/microsoft.graph.AgentUser` (capital A as written in docs) | `User.ReadBasic.All` (list includes User.Read.All, Directory.Read.All, and Intune perms) | v1.0 + beta |

How to identify an agent identity:

- agentIdentity resource: "`odata.type` … `#microsoft.graph.agentIdentity`. Distinguishes this object as an agent identity. Can be used to identify this object as an agent identity, instead of another kind of service principal."
- `servicePrincipalType` = `ServiceIdentity` for all agent identities.
- `agentIdentityBlueprintId` (String) = the **appId** of the blueprint.
- Blueprint principals have `servicePrincipalType` = `Application`, so use `@odata.type` to tell them apart from normal app SPs.
- agentUser: `identityParentId` = object id of the associated agent identity.
- Paging on the agent list endpoints: default and max 100.
- agentIdentity also has `createdByAppId`, `managerApplications` (Guid collection), `disabledByMicrosoftStatus` (`null`, `NotDisabled`, `DisabledDueToViolationOfServicesAgreement`), `tags`.

Whether a plain `GET /servicePrincipals` returns agent identities with `@odata.type` populated in every item is **UNVERIFIED** (docs imply it, examples don't show it).

Sources: L: https://learn.microsoft.com/graph/api/resources/agentidentity?view=graph-rest-1.0 (ms.date 2026-11-02); L: https://learn.microsoft.com/graph/api/agentidentity-list?view=graph-rest-1.0 ; L: …/resources/agentidentityblueprint ; L: …/resources/agentidentityblueprintprincipal ; L: …/resources/agentuser ; permission IDs in L: https://learn.microsoft.com/graph/permissions-reference

Example (agentIdentity list, from doc):

```json
{
  "value": [
    {
      "id": "1b7313c4-05d0-4a08-88e3-7b76c003a0a2",
      "displayName": "My Agent Identity",
      "createdDateTime": "2019-09-17T19:10:35.2742618Z",
      "createdByAppId": "00001111-aaaa-2222-bbbb-3333cccc4444",
      "agentIdentityBlueprintId": "00001111-aaaa-2222-bbbb-3333cccc4444",
      "accountEnabled": true,
      "disabledByMicrosoftStatus": null,
      "servicePrincipalType": "ServiceIdentity",
      "tags": []
    }
  ]
}
```

---

## 6. `GET /oauth2PermissionGrants`

| Item | Value |
|---|---|
| Version | v1.0 |
| Least-privileged application permission | `Directory.Read.All` (then DelegatedPermissionGrant.ReadWrite.All, Directory.ReadWrite.All) |
| Query params | `$filter` (`eq`) only. Paging not described → follow nextLink. |
| Source | L: https://learn.microsoft.com/graph/api/oauth2permissiongrant-list?view=graph-rest-1.0 ; L: …/resources/oauth2permissiongrant |

| Property | Type | Notes |
|---|---|---|
| `id` | String | |
| `clientId` | String | Object **id** (not appId) of the client SP. |
| `consentType` | String | `AllPrincipals` (all users) or `Principal` (one user). |
| `principalId` | String | User id when `Principal`; `null` when `AllPrincipals`. |
| `resourceId` | String | Resource SP id. |
| `scope` | String | **Space-separated** delegated permission values. |

Example (trimmed from doc):

```json
{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#oauth2PermissionGrants",
  "value": [
    {
      "clientId": "263a5b01-03e5-408e-8557-bab681df104c",
      "consentType": "AllPrincipals",
      "id": "AVs6JuUDjkCFV7q2gd8QTPimBBgj5iBFj0C6GwwRxC0",
      "principalId": null,
      "resourceId": "1804a6f8-e623-4520-8f40-ba1b0c11c42d",
      "scope": "User.Read Group.ReadWrite.All"
    }
  ]
}
```

---

## 7. Intune RBAC

All Intune Graph APIs: "require an active Intune license for the tenant". Application read permission for all RBAC reads below: **`DeviceManagementRBAC.Read.All`** (then DeviceManagementRBAC.ReadWrite.All).

### 7a. `GET /deviceManagement/roleDefinitions`

| | v1.0 | beta |
|---|---|---|
| Item type returned | `#microsoft.graph.roleDefinition` (example) | `#microsoft.graph.deviceAndAppManagementRoleDefinition` (example in deviceAndAppManagementRoleDefinition-list) or `#microsoft.graph.roleDefinition` (roleDefinition-list example) |
| `id`, `displayName`, `description` | yes | yes |
| `isBuiltIn` | yes | yes |
| `isBuiltInRoleDefinition` | no | yes (same meaning as isBuiltIn) |
| `rolePermissions` | yes | yes |
| `permissions` | no | yes (same type and description as rolePermissions) |
| `rolePermissions[].actions` | no | yes, String collection, "Allowed Actions - Deprecated" |
| `rolePermissions[].resourceActions[].allowedResourceActions` | yes | yes |
| `rolePermissions[].resourceActions[].notAllowedResourceActions` | yes | yes |
| `roleScopeTagIds` | **no** | yes |
| Relationship | `roleAssignments` | `roleAssignments` |

Which of beta `permissions` vs `rolePermissions` is populated in real responses is **UNVERIFIED** (docs give both with identical descriptions). Parse both and union them.

Format of `allowedResourceActions` strings (e.g. something like `Microsoft.Intune_…`) is not shown in Graph docs (placeholders only) → **UNVERIFIED**. `GET /deviceManagement/resourceOperations` (v1.0 + beta, DeviceManagementRBAC.Read.All) lists operations with `id`, `resourceName`, `actionName`, `description` (beta adds `resource`, `enabledForScopeValidation`) and may be the authoritative runtime source.

Sources: L: https://learn.microsoft.com/graph/api/resources/intune-rbac-roledefinition?view=graph-rest-1.0 and `?view=graph-rest-beta`; L: …/intune-rbac-rolepermission (beta); L: …/intune-rbac-resourceaction; L: …/intune-rbac-roledefinition-list; L: …/intune-rbac-deviceandappmanagementroledefinition-list?view=graph-rest-beta; L: …/intune-rbac-resourceoperation.

Example (beta, from deviceAndAppManagementRoleDefinition-list, trimmed):

```json
{
  "value": [
    {
      "@odata.type": "#microsoft.graph.deviceAndAppManagementRoleDefinition",
      "id": "bca1dfb5-dfb5-bca1-b5df-a1bcb5dfa1bc",
      "displayName": "Display Name value",
      "description": "Description value",
      "permissions": [
        {
          "@odata.type": "microsoft.graph.rolePermission",
          "actions": ["Actions value"],
          "resourceActions": [
            {
              "@odata.type": "microsoft.graph.resourceAction",
              "allowedResourceActions": ["Allowed Resource Actions value"],
              "notAllowedResourceActions": ["Not Allowed Resource Actions value"]
            }
          ]
        }
      ],
      "rolePermissions": [
        {
          "@odata.type": "microsoft.graph.rolePermission",
          "actions": ["Actions value"],
          "resourceActions": [
            {
              "@odata.type": "microsoft.graph.resourceAction",
              "allowedResourceActions": ["Allowed Resource Actions value"],
              "notAllowedResourceActions": ["Not Allowed Resource Actions value"]
            }
          ]
        }
      ],
      "isBuiltInRoleDefinition": true,
      "isBuiltIn": true,
      "roleScopeTagIds": ["Role Scope Tag Ids value"]
    }
  ]
}
```

### 7b. `GET /deviceManagement/roleAssignments`

Returns `deviceAndAppManagementRoleAssignment` (inherits roleAssignment).

| Property | Type | v1.0 | beta | Notes |
|---|---|---|---|---|
| `id` | String | yes | yes | |
| `displayName` | String | yes | yes | |
| `description` | String | yes | yes | |
| `members` | String collection | yes | yes | "role member security group Entra IDs" — **groups only**, not users. |
| `resourceScopes` | String collection | yes | yes | "resource scope security group Entra IDs" |
| `scopeMembers` | String collection | **no** | yes | "role scope member security groups Entra IDs" |
| `scopeType` | roleAssignmentScopeType | **no** | yes | See enum. Default `resourceScope`. |
| `roleScopeTagIds` | String collection | **no** | yes | "These scope tags will limit the visibility of any Intune resources to those that match any of the scope tags in this collection." |
| Relationship `roleDefinition` | roleDefinition | yes | yes | |
| Relationship `roleScopeTags` | roleScopeTag collection | no | yes | |

`roleAssignmentScopeType` enum (beta, verbatim):

| Member | Value | Description |
|---|---|---|
| `resourceScope` | 0 | Default. Assignments allowed to the specified resource scopes (Entra ID security group IDs). |
| `allDevices` | 1 | All Intune devices. "does not map to any Entra ID security group, it is internal to Intune." |
| `allLicensedUsers` | 2 | All Intune licensed users. Same note. |
| `allDevicesAndLicensedUsers` | 3 | All Intune devices and licensed users. Same note. |
| `unknownFutureValue` | 4 | Sentinel. |

How to get the role definition for an assignment:

- **Documented:** `GET /deviceManagement/roleDefinitions/{roleDefinitionId}/roleAssignments` (v1.0 + beta, DeviceManagementRBAC.Read.All). Iterate role definitions, then list their assignments.
- `GET /deviceManagement/roleAssignments?$expand=roleDefinition` — no Intune RBAC page mentions `$expand` → **UNVERIFIED**.
- Beta also documents `GET /deviceManagement/roleDefinitions/{roleDefinitionId}/roleAssignments/{roleAssignmentId}/microsoft.graph.deviceAndAppManagementRoleAssignment/roleScopeTags`.

Sources: L: https://learn.microsoft.com/graph/api/resources/intune-rbac-deviceandappmanagementroleassignment?view=graph-rest-beta (and v1.0); L: …/intune-rbac-deviceandappmanagementroleassignment-list; L: …/intune-rbac-roleassignment-list; L: …/resources/intune-rbac-roleassignmentscopetype?view=graph-rest-beta.

Example (beta, from doc):

```json
{
  "value": [
    {
      "@odata.type": "#microsoft.graph.deviceAndAppManagementRoleAssignment",
      "id": "a12e8ebb-8ebb-a12e-bb8e-2ea1bb8e2ea1",
      "displayName": "Display Name value",
      "description": "Description value",
      "scopeMembers": ["Scope Members value"],
      "scopeType": "allDevices",
      "resourceScopes": ["Resource Scopes value"],
      "members": ["Members value"],
      "roleScopeTagIds": ["Role Scope Tag Ids value"]
    }
  ]
}
```

Example (v1.0, from doc):

```json
{
  "value": [
    {
      "@odata.type": "#microsoft.graph.deviceAndAppManagementRoleAssignment",
      "id": "a12e8ebb-8ebb-a12e-bb8e-2ea1bb8e2ea1",
      "displayName": "Display Name value",
      "description": "Description value",
      "resourceScopes": ["Resource Scopes value"],
      "members": ["Members value"]
    }
  ]
}
```

**Implication:** v1.0 lacks `scopeType`, `scopeMembers` and `roleScopeTagIds`, so an "All devices" assignment is invisible in v1.0. Use beta for Intune RBAC.

### 7c. `GET /deviceManagement/roleScopeTags` — **beta only** (no v1.0 page exists)

| Property | Type | Notes |
|---|---|---|
| `id` | String | Read-only. |
| `displayName` | String | |
| `description` | String | |
| `isBuiltIn` | Boolean | Read-only. |
| Relationship `assignments` | roleScopeTagAutoAssignment collection | Each has `id` and `target` (deviceAndAppManagementAssignmentTarget). Example target: `@odata.type` `microsoft.graph.scopeTagGroupAssignmentTarget` with `deviceAndAppManagementAssignmentFilterId`, `deviceAndAppManagementAssignmentFilterType`, `targetType`, `entraObjectId`. List: `GET /deviceManagement/roleScopeTags/{id}/assignments` (rolescopetagautoassignment-list exists in beta; exact path not re-read → **UNVERIFIED** path string). |

Permission: DeviceManagementRBAC.Read.All. Source: L: https://learn.microsoft.com/graph/api/resources/intune-rbac-rolescopetag?view=graph-rest-beta ; L: …/intune-rbac-rolescopetag-list?view=graph-rest-beta ; L: …/resources/intune-rbac-rolescopetagautoassignment?view=graph-rest-beta

```json
{
  "value": [
    {
      "@odata.type": "#microsoft.graph.roleScopeTag",
      "id": "9ed1e179-e179-9ed1-79e1-d19e79e1d19e",
      "displayName": "Display Name value",
      "description": "Description value",
      "isBuiltIn": true
    }
  ]
}
```

---

## 8. Intune managed devices — `GET /deviceManagement/managedDevices`

| Item | Value |
|---|---|
| Version | v1.0 and beta |
| Least-privileged application permission | `DeviceManagementManagedDevices.Read.All` (then DeviceManagementManagedDevices.ReadWrite.All) |
| `$select` | **Not documented** on the list page (Intune list pages don't describe OData params). One beta property note says "Individual get call with select query options is needed" for some non-default properties. Whether `$select` on the list works → **UNVERIFIED** (very likely; confirm in replay). |
| Page size / `$top` max | **Not documented** → **UNVERIFIED**. Follow nextLink. |
| Source | L: https://learn.microsoft.com/graph/api/intune-devices-manageddevice-list?view=graph-rest-1.0 ; L: https://learn.microsoft.com/graph/api/resources/intune-devices-manageddevice?view=graph-rest-1.0 and `?view=graph-rest-beta` |

| Property | Type | v1.0 | beta | Notes |
|---|---|---|---|---|
| `id` | String | yes | yes | Intune device id. |
| `deviceName` | String | yes | yes | |
| `operatingSystem` | String | yes | yes | e.g. "Windows, iOS". Free string. |
| `managedDeviceOwnerType` | managedDeviceOwnerType | yes | yes | `unknown` (0), `company` (1), `personal` (2). |
| `roleScopeTagIds` | String collection | **no** | **yes** | "List of Scope Tag IDs for this Device instance." **Beta only.** |
| `azureADDeviceId` | String | yes | yes | "The unique identifier for the Azure Active Directory device." |
| `deviceEnrollmentType` | deviceEnrollmentType | yes | yes | See below. |
| `userPrincipalName` | String | yes | yes | |
| `userId` | String | yes | yes | |
| `managementAgent` | managementAgentType | yes | yes | e.g. `mdm`, `easMdm`, `configurationManagerClient`… |
| `joinType` | joinType | ? | yes | `unknown`, `azureADJoined`, `azureADRegistered`, `hybridAzureADJoined`. |
| `ownerType` | ownerType | — | yes | beta also has this (`unknown`, `company`, `personal`). |
| `azureActiveDirectoryDeviceId` | String | — | yes | beta also has this, same description as azureADDeviceId. |

`deviceEnrollmentType` values, v1.0 (verbatim): `unknown`, `userEnrollment`, `deviceEnrollmentManager`, `appleBulkWithUser`, `appleBulkWithoutUser`, `windowsAzureADJoin`, `windowsBulkUserless`, `windowsAutoEnrollment`, `windowsBulkAzureDomainJoin`, `windowsCoManagement`, `windowsAzureADJoinUsingDeviceAuth`, `appleUserEnrollment`, `appleUserEnrollmentWithServiceAccount`.

Beta adds: `azureAdJoinUsingAzureVmExtension`, `androidEnterpriseDedicatedDevice`, `androidEnterpriseFullyManaged`, `androidEnterpriseCorporateWorkProfile`, `androidAOSPUserOwnedDeviceEnrollment`, `androidAOSPUserlessDeviceEnrollment`, `appleACMEBasicBYOD`, `appleACMEDEPUserless`, `appleACMEDEPUDACompanyPortal`, `appleACMEDEPUDASetupAsstLegacy`, `appleACMEDEPUDAModernAuth`.

Other list paths (v1.0): `GET /deviceManagement/detectedApps/{detectedAppId}/managedDevices`.

Example (v1.0, trimmed from doc):

```json
{
  "value": [
    {
      "@odata.type": "#microsoft.graph.managedDevice",
      "id": "705c034c-034c-705c-4c03-5c704c035c70",
      "userId": "User Id value",
      "deviceName": "Device Name value",
      "managedDeviceOwnerType": "company",
      "operatingSystem": "Operating System value",
      "deviceEnrollmentType": "userEnrollment",
      "azureADDeviceId": "Azure ADDevice Id value",
      "userPrincipalName": "User Principal Name value"
    }
  ]
}
```

---

## 9. Entra device ↔ Intune managedDevice

`GET /devices` (v1.0): least-privileged app permission `Device.Read.All`. Supports `$count`, `$expand`, `$filter`, `$orderby`, `$search`, `$select`, `$top`. Source: L: https://learn.microsoft.com/graph/api/device-list?view=graph-rest-1.0 ; L: …/resources/device

| device property | Type | Notes |
|---|---|---|
| `id` | String | Directory object id (this is what appears in group `members`/`transitiveMembers`). |
| `deviceId` | String | "Unique identifier set by Azure Device Registration Service at the time of registration. This alternate key can be used to reference the device object." |
| `displayName`, `operatingSystem` | String | |
| `trustType` | String | `Workplace`, `AzureAd`, `ServerAd`. |
| `isManaged`, `isCompliant`, `accountEnabled` | Boolean | |
| `deviceOwnership` | String | Set by Intune: `unknown`, `company`, `personal`. |
| `managementType` | String | Set by Intune: `eas`, `mdm`, `easMdm`, `intuneClient`, `easIntuneClient`, `configurationManagerClient`, `configurationManagerClientMdm`, `configurationManagerClientMdmEas`, `unknown`, `jamf`, `googleCloudDevicePolicyController`. |

Join key: `managedDevice.azureADDeviceId` ↔ `device.deviceId` (**not** `device.id`). The descriptions match (both are the Entra/Azure AD device identifier from registration; `id` is the directory object key), but no Graph page states the join explicitly → **UNVERIFIED** as a written statement; mark with `TODO(verify)` and confirm against a sanitized real-tenant sample.

Groups contain devices: group.members "can be users, devices, other groups, or service principals"; transitiveMembers doc: "A group can have users, devices, organizational contacts, and other groups as members." So group → device membership resolves via `transitiveMembers` returning device directory objects (`id` = device.id), then `device.id → device.deviceId → managedDevice.azureADDeviceId`. Exact `@odata.type` string `#microsoft.graph.device` follows the type name but is not shown in a docs example → **UNVERIFIED** literal.

---

## 10. Multi Admin Approval (MAA)

### 10a. Graph: `GET /deviceManagement/operationApprovalPolicies` — **beta only**

| Item | Value |
|---|---|
| Version | beta only (no v1.0 page) |
| Least-privileged application permission | `DeviceManagementRBAC.Read.All` (then DeviceManagementRBAC.ReadWrite.All) |
| Source | L: https://learn.microsoft.com/graph/api/intune-rbac-operationapprovalpolicy-list?view=graph-rest-beta ; L: https://learn.microsoft.com/graph/api/resources/intune-rbac-operationapprovalpolicy?view=graph-rest-beta (resource ms.date 2024-08-01) |

| Property | Type | Notes |
|---|---|---|
| `id` | String | Read-only. |
| `displayName` | String | Max 128. |
| `description` | String | Max 1024. |
| `lastModifiedDateTime` | DateTimeOffset | Read-only. |
| `policyType` | operationApprovalPolicyType | See enum. |
| `policyPlatform` | operationApprovalPolicyPlatform | Default `notApplicable`. |
| `policySet` | operationApprovalPolicySet | Complex: `policyType`, `policyPlatform`. |
| `approverGroupIds` | String collection | Entra security group IDs of approvers. |
| Relationships | None | |

**Exclusions:** the Intune UI now has an "Exclusions" tab (up to 50 enterprise apps per policy, app-auth calls only). **No exclusions property is documented on the Graph `operationApprovalPolicy` resource** (beta page last dated 2024-08-01). Graph field name/shape for exclusions → **UNVERIFIED / not documented**. A tool reading only Graph may not be able to see exclusions; flag this in findings.

`operationApprovalPolicyType` enum (verbatim, beta):

| Member | Value | Description |
|---|---|---|
| `unknown` | 0 | Default. Not a valid policy type. |
| `deviceAction` | 1 | Device Action. **Not in use at this time.** |
| `deviceWipe` | 2 | Device Wipe Action. |
| `deviceRetire` | 3 | Device Retire Action. |
| `deviceRetireNonCompliant` | 4 | Retire Non-Compliant Devices. Not in use at this time. |
| `deviceDelete` | 5 | Device Delete Action. |
| `deviceLock` | 6 | Not in use at this time. |
| `deviceErase` | 7 | Not in use at this time. |
| `deviceDisableActivationLock` | 8 | Not in use at this time. |
| `windowsEnrollment` | 9 | Not in use at this time. |
| `compliancePolicy` | 10 | Compliance Policy. **"Not in use at this time"** per enum page — contradicts the main MAA doc, which lists Compliance policies as supported. |
| `configurationPolicy` | 11 | Configuration Policy. **"Not in use at this time"** per enum page — contradicts main MAA doc. |
| `appProtectionPolicy` | 12 | Not in use at this time. |
| `policySet` | 13 | Not in use at this time. |
| `filter` | 14 | Not in use at this time. |
| `endpointSecurityPolicy` | 15 | Not in use at this time. |
| `app` | 16 | Application type, e.g. mobile apps or built-in apps. |
| `script` | 17 | Script type, e.g. PowerShell scripts or remediation scripts. |
| `role` | 18 | Intune roles. |
| `deviceResetPasscode` | 19 | Not in use at this time. |
| `unknownFutureValue` | 21 | Sentinel. (No value 20.) |
| `operationApprovalPolicy` | 22 | Operation Approval Policy (MAA policies themselves). |
| `autopilot` | 23 | Not in use at this time. |
| `windows365` | 24 | Not in use at this time. |
| `deviceEnrollment` | 25 | Not in use at this time. |
| `deviceUpdate` | 26 | Not in use at this time. |
| `enrollmentRestriction` | 27 | Not in use at this time. |
| `tenantConfiguration` | 28 | Tenant Configuration operations. |
| `tunnel` | 29 | Not in use at this time. |
| `endpointPrivilegeManagement` | 30 | Not in use at this time. |
| `deviceSecurityAction` | 31 | Not in use at this time. |

Which `policyType` value(s) the service writes for the "Compliance policies" and "Configuration policies" profile types → **UNVERIFIED** (enum page says not in use; it is dated 2024-08-01 and probably stale). Treat `unknownFutureValue`-style unknown strings defensively.

`operationApprovalPolicyPlatform` (verbatim): `notApplicable` (0, default), `androidDeviceAdministrator` (1), `androidEnterprise` (2), `iOSiPadOS` (4), `macOS` (8), `windows10AndLater` (16), `windows81AndLater` (32), `windows10X` (64), `unknownFutureValue` (128). Values are powers of two (flags-like) but the property type is a single enum; whether combined values appear → **UNVERIFIED**.

`operationApprovalPolicySet`: `policyType`, `policyPlatform` (both read-only, same enums).

Related read-only functions (beta, GET; permission: DeviceManagementConfiguration.Read.All or DeviceManagementRBAC.Read.All, least first listed is DeviceManagementConfiguration.Read.All), each returns an `operationApprovalPolicySet` collection:

- `GET /deviceManagement/operationApprovalPolicies/getApprovableOperations`
- `GET /deviceManagement/operationApprovalPolicies/getOperationsRequiringApproval`
- `GET /deviceManagement/operationApprovalPolicies/retrieveApprovableOperations`
- `GET /deviceManagement/operationApprovalPolicies/retrieveOperationsRequiringApproval`

Semantics of these (e.g. whether "approvable" is caller-relative) are not described beyond the return type → **UNVERIFIED**. Calling them is a GET, so allowed by the read-only client.

Approval requests (beta): `GET /deviceManagement/operationApprovalRequests` (permission: DeviceManagementConfiguration.Read.All or DeviceManagementRBAC.Read.All). Fields: `id`, `requestDateTime`, `expirationDateTime`, `lastModifiedDateTime`, `requestor` (identitySet), `approver` (identitySet), `status` (`unknown`, `needsApproval`, `approved`, `rejected`, `cancelled`, `completed`, `expired`, `unknownFutureValue`), `requestJustification`, `approvalJustification`, `requiredOperationApprovalPolicyTypes`. MAA Graph article shows `?$filter=requestId eq '…'` on this collection. Source: L: …/resources/intune-rbac-operationapprovalrequest?view=graph-rest-beta

Older endpoint names: no other MAA endpoint (e.g. "accessPolicies") exists in the beta reference file list (checked the full beta tree on 2026-12-01). "Access policy" is the UI name only.

Example (from doc):

```json
{
  "value": [
    {
      "@odata.type": "#microsoft.graph.operationApprovalPolicy",
      "id": "9d2caa5f-aa5f-9d2c-5faa-2c9d5faa2c9d",
      "displayName": "Display Name value",
      "description": "Description value",
      "lastModifiedDateTime": "2017-01-01T00:00:35.1329464-08:00",
      "policyType": "deviceAction",
      "policyPlatform": "androidDeviceAdministrator",
      "policySet": {
        "@odata.type": "microsoft.graph.operationApprovalPolicySet",
        "policyType": "deviceAction",
        "policyPlatform": "androidDeviceAdministrator"
      },
      "approverGroupIds": ["Approver Group Ids value"]
    }
  ]
}
```

### 10b. Intune MAA product docs (what MAA covers)

Source A: "Use access policies to require multi admin approval", L: https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval (ms.date 2026-11-16, updated 2026-12-01).
Source B: "Use Multi Admin Approval with the Microsoft Graph API", L: https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval-graph-api (ms.date 2026-08-06).
Source C: What's new in Intune, L: https://learn.microsoft.com/intune/whats-new/ (fetched 2026-12-01).

Covered resources (Source A, verbatim summary):

- Apps — app deployments; **not** app protection policies.
- Compliance policies — creating and managing.
- Configuration policies — settings catalog policies.
- Device actions — **wipe, retire, and delete** only.
- Role-based access control — roles, role permissions, admin groups, member group assignments.
- Scripts — "deploying scripts to devices that run Windows".
- Tenant Configuration — device categories (create/edit/delete).
- Access policies themselves — automatically protected; not selectable as a profile type.
- All actions on a protected resource are protected, "including but not limited to: Edit, Create, Modify, Delete, Assign".

Not covered (by omission in Source A): other device actions (e.g. lock, reset passcode), app protection policies, non-Windows scripts, and anything not in the list. Treat as "not covered" only with a citation to the list.

Approver requirements (Source A):

- Member of the approver group assigned to the policy. Must be a **security group**; distribution lists, Microsoft 365 groups and mail-enabled security groups "aren't supported and silently fail to resolve approver membership".
- Users must be **direct** members; "Nested group memberships may result in unreliable behavior."
- The approver group must be **directly assigned as a member group to at least one Intune role assignment**; otherwise "approver group members are removed from the group periodically".
- Approver needs the resource-specific Read permission (e.g. `ManagedDevices/Read` to approve a device delete).
- An admin can't approve their own request. Global Administrator / Intune Administrator changes still need a different approver.
- Policy managers: custom Intune role with MAA permissions (Create/Read/Update/Delete access policy) or Intune Administrator.
- Licensing: participants need an Intune license unless "Allow access to unlicensed admins" is enabled; that setting is **irreversible**.
- Requests expire after **3 days**; status changes stay visible for **30 days**. Only one pending request per object.
- Requestor must press "Complete" after approval.
- Role policy type can deadlock RBAC changes; documented recovery is deleting the Role access policy.

App-only (app-auth) coverage:

- Source A: "MAA enforcement applies to both interactive (delegated) admin actions and application-authenticated (app-auth) API calls made through the Microsoft Graph API."
- Source C: entry "Multi Admin Approval now enforces on API calls made by automation" is listed under **Week of June 22, 2026** in What's new (no service release number on that heading; nearest numbered releases are listed separately). So app-auth enforcement dates from the week of 2026-06-22.
- Before that: "Previously, only interactive (delegated) admin actions were subject to MAA approval workflows." (Source B)
- Only POST/PATCH/PUT/DELETE are affected; GET is not (Source B).
- Error code inconsistency: Source B intro says HTTP **400**; Source B step 2 says HTTP **412 Precondition Failed** with outer error code `BadRequest` and header `x-msft-approval-code`; Source C says HTTP **403**. Exact status is therefore **UNVERIFIED**.
- Headers (Source B): request header `x-msft-approval-justification` (Base64-encoded); response/resubmit header `x-msft-approval-code`.

Can applications approve? **No.** "Applications can't approve or reject MAA requests – only interactive admin accounts can approve requests." (Source B, prerequisites and FAQ.)

Exclusions (Source A + B):

- Per access policy, "Exclusions" tab, "Add enterprise applications". Cap: **50 applications per access policy**.
- Exclusions apply **only to app-auth calls** by the excluded service principal; delegated calls are always enforced.
- Adding/removing/modifying exclusions needs second-admin approval; logged in Intune audit log.
- "Excluding an application bypasses MAA protection for the affected resource type." (Source A warning.)
- Approver config: "More complex configurations that exclude groups aren't supported." (i.e. no group exclusions.)

---

## 11. Authentication methods — `GET /reports/authenticationMethods/userRegistrationDetails`

| Item | Value |
|---|---|
| Version | v1.0 (also beta) |
| Least-privileged application permission | `AuditLog.Read.All` (only permission listed; no higher alternative listed). **Not** UserAuthenticationMethod.Read.All. |
| Delegated roles | Reports Reader, Security Reader, Security Administrator, Global Reader. |
| License | Linked page says "A Microsoft Entra ID P1 or P2 license is required to access Usage and insights" (Authentication Methods Activity, ms.date 2026-11-09). |
| Behaviour | "This method doesn't work for disabled users." |
| Query params | `$filter` documented (on isMfaCapable, isMfaRegistered, isSsprEnabled, isSsprRegistered, methodsRegistered (`any`), userDisplayName, userPrincipalName); `$orderby` on userDisplayName/userPrincipalName. `$select`/`$top`/page size not documented → **UNVERIFIED**; follow nextLink. |
| Source | L: https://learn.microsoft.com/graph/api/authenticationmethodsroot-list-userregistrationdetails?view=graph-rest-1.0 ; L: https://learn.microsoft.com/graph/api/resources/userregistrationdetails?view=graph-rest-1.0 ; L: https://learn.microsoft.com/entra/identity/authentication/howto-authentication-methods-activity |

| Property | Type | Notes |
|---|---|---|
| `id` | String | User object id. |
| `userPrincipalName`, `userDisplayName` | String | |
| `userType` | signInUserType | `member`, `guest`, `unknownFutureValue` (lower-case, unlike user.userType). |
| `isAdmin` | Boolean | Has an admin role. |
| `isMfaRegistered` | Boolean | Registered a strong method; may not be allowed by policy. |
| `isMfaCapable` | Boolean | Registered and allowed by policy. |
| `isPasswordlessCapable` | Boolean | FIDO2, Windows Hello for Business, Authenticator passwordless; allowed by policy. |
| `isSsprRegistered`, `isSsprEnabled`, `isSsprCapable` | Boolean | |
| `isSystemPreferredAuthenticationMethodEnabled` | Boolean | |
| `methodsRegistered` | String collection | See below. |
| `systemPreferredAuthenticationMethods` | String collection | `push`, `oath`, `voiceMobile`, `voiceAlternateMobile`, `voiceOffice`, `sms`, `none`, `unknownFutureValue`. |
| `userPreferredMethodForSecondaryAuthentication` | userDefaultAuthenticationMethod | same value set as above. |
| `lastUpdatedDateTime` | DateTimeOffset | |

`methodsRegistered` values: the resource page gives only examples: `mobilePhone`, `email`, `passKeyDeviceBound`; doc response examples also show `microsoftAuthenticatorPush`, `softwareOneTimePasscode`. **A complete verbatim value list for methodsRegistered is not documented → UNVERIFIED.** The closest documented list is the beta enum `usageAuthMethod` (a different, usage-report enum), whose members are: `email`, `mobileSMS`, `mobileCall`, `officePhone`, `securityQuestion`, `appNotification`, `appCode`, `alternateMobileCall`, `fido`, `appPassword`, `unknownFutureValue`, `externalAuthMethod`, `hardwareOneTimePasscode`, `windowsHelloForBusiness`, `microsoftAuthenticatorPasswordless`, `temporaryAccessPass`, `macOsSecureEnclaveKey`, `passKeyDeviceBound`, `passKeyDeviceBoundAuthenticator`, `passKeyDeviceBoundWindowsHello`, `softwareOneTimePasscode`, `microsoftAuthenticatorPush`, `mobilePhone`, `sms`, `alternateMobilePhone`, `fido2SecurityKey`, `oneTimePasscode`, `passKeySynced`, `qrCode` (L: https://learn.microsoft.com/graph/api/resources/usageauthmethod?view=graph-rest-beta). Do not assume it is the methodsRegistered set; keep the phishing-resistant classification in a catalog with `verified: false` until confirmed.

Example (trimmed from doc):

```json
{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#reports/authenticationMethods/userRegistrationDetails",
  "value": [
    {
      "id": "86462606-fde0-4fc4-9e0c-a20eb73e54c6",
      "userPrincipalName": "AlexW@Contoso.com",
      "userDisplayName": "Alex Wilber",
      "isAdmin": false,
      "isSsprRegistered": false,
      "isSsprEnabled": false,
      "isSsprCapable": false,
      "isMfaRegistered": true,
      "isMfaCapable": true,
      "isPasswordlessCapable": false,
      "lastUpdatedDateTime": "2023-03-13T19:15:41.6195833Z",
      "methodsRegistered": ["microsoftAuthenticatorPush", "softwareOneTimePasscode"],
      "isSystemPreferredAuthenticationMethodEnabled": true,
      "systemPreferredAuthenticationMethods": ["push"],
      "userPreferredMethodForSecondaryAuthentication": "push",
      "userType": "member"
    }
  ]
}
```

---

## 12. JSON `$batch`, throttling, paging

Sources: L: https://learn.microsoft.com/graph/json-batching (ms.date 2025-02-21); L: https://learn.microsoft.com/graph/throttling (ms.date 2025-01-14); L: https://learn.microsoft.com/graph/throttling-limits ; L: https://learn.microsoft.com/graph/paging (ms.date 2025-04-02); JSON batching known issues include (ms.date 2026-02-06).

### Batch request

- `POST https://graph.microsoft.com/{v1.0|beta}/$batch`. The version in the batch URL applies to inner URLs (a beta-only inner URL sent through `/v1.0/$batch` returned **405** in the doc example).
- Body: `{"requests": [ {id, method, url, headers?, body?, dependsOn?} ]}`.
  - `id`: required string, unique in the batch (duplicate → whole batch `400`), case-insensitive.
  - `url`: **relative**, e.g. `/users`.
  - `headers`: optional; e.g. `{"ConsistencyLevel": "eventual"}`. Required with a body (must include Content-Type).
  - `dependsOn`: array of ids; limited to one dependency per request (parallel, serial or "same" patterns only). Failed dependency → `424`.
- **Limit: 20 requests per batch.**

### Batch response

- `{"responses": [ {id, status, headers, body} ]}`; responses may come back **in any order** — correlate by `id`.
- Outer status: `400` if the batch is malformed; `200` if parseable, even when inner requests fail.
- Inner `body` can contain `@odata.nextLink` (doc example shows a `nextLink` inside a batch response body for `/me/memberOf?$top=1`). The nextLink is an **absolute** URL; to fetch it via another batch, convert to a relative URL (strip host + version) — conversion approach is **UNVERIFIED** in docs; fetching it directly with GET is safe.
- Throttling inside a batch: each inner request is evaluated individually; a throttled one gets inner `status: 429`; batch still `200`. "You should retry each failed request from the batch using the value provided in the `retry-after` response header from the JSON content." Retry them in a new batch after the longest retry-after. SDK auto-retry does not apply to batched requests.

Trimmed batch response example (from doc):

```json
{
  "responses": [
    {
      "id": "1",
      "status": 200,
      "headers": {
        "Cache-Control": "no-cache",
        "OData-Version": "4.0",
        "Content-Type": "application/json;odata.metadata=minimal;odata.streaming=true;IEEE754Compatible=false;charset=utf-8"
      },
      "body": {
        "@odata.context": "https://graph.microsoft.com/beta/$metadata#directoryObjects",
        "@odata.nextLink": "https://graph.microsoft.com/beta/me/memberOf?$top=1&$skiptoken=RFNwdAoAAQAAAAAAAAAAFAAAAI45VMy0CO9Ei1L3Lr1q95U",
        "value": [
          {
            "@odata.type": "#microsoft.graph.directoryRole",
            "id": "21004afc-7bb2-4fe6-a1e1-074ebd3e52c1",
            "displayName": "User Administrator",
            "roleTemplateId": "fe930be7-5e62-47db-91af-98c3a49a38b1"
          }
        ]
      }
    },
    {
      "id": "2",
      "status": 403,
      "headers": { "Content-Type": "application/json" },
      "body": {
        "error": {
          "code": "",
          "message": "You do not have the required permissions to access this item.",
          "innerError": { "date": "2025-02-13T10:17:05", "request-id": "93b6f17e-c05d-4f45-ad2a-6665c708d8a0" }
        }
      }
    }
  ]
}
```

No docs example shows the literal casing of the inner retry header (`Retry-After` vs `retry-after`) → match header names case-insensitively. **UNVERIFIED** literal.

### Throttling (general)

- HTTP `429 Too Many Requests` with `Retry-After` (seconds). Wait that many seconds, retry; repeat while 429. If no `Retry-After`, use exponential backoff.
- Sample body:

```json
{
  "error": {
    "code": "TooManyRequests",
    "innerError": {
      "code": "429",
      "date": "2020-08-18T12:51:51",
      "message": "Please retry after",
      "request-id": "94fb3b52-452a-4535-a601-69e0a90e3aa2",
      "status": "429"
    },
    "message": "Please retry again later."
  }
}
```

### Intune throttling limits

Each Intune service group has its own table (sources: `includes/throttling-intune-devices.md`, `includes/throttling-intune-rbac.md`, included from L: https://learn.microsoft.com/graph/throttling-limits#intune-service-limits).

Intune devices (covers `managedDevice`, `windowsManagedDevice`, `deviceManagementScript`, `deviceHealthScript`, `detectedApp`, `remoteActionAudit`, …):

| Request type | Limit per tenant for all apps | Limit per app per tenant |
|---|---|---|
| POST, PUT, DELETE, PATCH | 400 requests per 20 seconds | 200 requests per 20 seconds |
| Any | 4000 requests per 20 seconds | **2000 requests per 20 seconds** |

Intune rbac (covers `deviceAndAppManagementRoleAssignment`, `deviceAndAppManagementRoleDefinition`, `resourceOperation`, `roleAssignment`, `roleDefinition`, `roleScopeTag`, `roleScopeTagAutoAssignment`):

| Request type | Limit per tenant for all apps | Limit per app per tenant |
|---|---|---|
| POST, PUT, DELETE, PATCH | 200 requests per 20 seconds | 100 requests per 20 seconds |
| Any | 2000 requests per 20 seconds | **1000 requests per 20 seconds** |

`operationApprovalPolicy` / `operationApprovalRequest` are not listed in either group; which limit applies to them is **UNVERIFIED**.

### Page sizes summary

| Endpoint | Default | Max | Source |
|---|---|---|---|
| `/users` | 100 | 999 (500 with signInActivity) | user-list |
| `/groups` | 100 | 999 | group-list |
| `/groups/{id}/transitiveMembers` | 100 | 999 | group-list-transitivemembers |
| `/applications` | 100 | 999 | application-list |
| `/servicePrincipals` | 100 | **100** | serviceprincipal-list |
| `/servicePrincipals/microsoft.graph.agentIdentity` (and blueprint/principal casts) | 100 | 100 | agentidentity-list etc. |
| `/deviceManagement/managedDevices` | **UNVERIFIED** | **UNVERIFIED** | not documented |
| Intune RBAC, MAA, roleManagement, oauth2PermissionGrants, userRegistrationDetails | not documented | not documented | follow nextLink |

---

## Permission set summary (application, least privilege, read-only)

| Permission | Used for |
|---|---|
| User.Read.All | /users |
| Group.Read.All (see §2a oddity) | /groups |
| GroupMember.Read.All | /groups/{id}/owners (also covers transitiveMembers; GroupMember.ReadBasic.All is least for transitiveMembers alone) |
| Device.Read.All | /devices; also needed so device members in transitiveMembers aren't returned as "limited information" — **UNVERIFIED** that GroupMember.* alone returns device details |
| Application.Read.All | /applications, /servicePrincipals, owners, appRoleAssignments, appRoleAssignedTo |
| Directory.Read.All | /oauth2PermissionGrants (least privileged listed) |
| RoleManagement.Read.Directory | roleDefinitions, roleAssignments, and (as a higher alternative) role schedule instances |
| RoleEligibilitySchedule.Read.Directory / RoleAssignmentSchedule.Read.Directory | narrower PIM alternatives |
| AgentIdentity.Read.All, AgentIdentityBlueprint.Read.All, AgentIdentityBlueprintPrincipal.Read.All | Agent ID casts |
| DeviceManagementRBAC.Read.All | Intune roleDefinitions, roleAssignments, roleScopeTags, resourceOperations, operationApprovalPolicies (+ its functions) and operationApprovalRequests |
| DeviceManagementManagedDevices.Read.All | managedDevices |
| AuditLog.Read.All | userRegistrationDetails (needs Entra ID P1/P2) |

Since Directory.Read.All is needed anyway for oauth2PermissionGrants, it also covers users, groups, members, owners, devices, apps and SPs as a higher-privileged alternative.

---

## UNVERIFIED list (for docs/verify-list.md)

1. Whether `$select` on `/groups/{id}/transitiveMembers` and `/owners` needs `ConsistencyLevel: eventual` (page wording vs advanced-queries page).
2. Literal `@odata.type` strings for device, servicePrincipal and orgContact members (only user/group shown in examples).
3. Whether `Group.ReadBasic.All` returns membershipRule / isAssignableToRole; the docs list `Group-NestingSupport.ReadWrite.All` as least privileged for GET /groups (looks like a docs error).
4. Whether unfiltered `GET /roleManagement/directory/roleAssignments` is allowed (docs no longer say a filter is required, but don't show it either).
5. Whether plain `/servicePrincipals` items carry `@odata.type: #microsoft.graph.agentIdentity` for agent identities.
6. Beta Intune roleDefinitions: which of `permissions` / `rolePermissions` is populated.
7. Format of Intune `allowedResourceActions` strings.
8. `$expand=roleDefinition` on `/deviceManagement/roleAssignments`.
9. Exact path for roleScopeTag auto-assignments list.
10. `$select` support and page size / `$top` max on `/deviceManagement/managedDevices`.
11. Explicit doc statement that `managedDevice.azureADDeviceId == device.deviceId`.
12. MAA: Graph representation of app exclusions (none documented on operationApprovalPolicy).
13. MAA: which `policyType` values are written for Compliance and Configuration policies (enum says "not in use"; product doc says supported).
14. MAA: whether `policyPlatform` can hold combined flag values.
15. MAA: semantics of get/retrieve ApprovableOperations / OperationsRequiringApproval.
16. MAA: HTTP status returned to an unapproved app-auth write (docs say 400, 412 and 403 in different places).
17. Full verbatim value list of `userRegistrationDetails.methodsRegistered`.
18. `$select` / page size on userRegistrationDetails.
19. Literal casing of inner `Retry-After` header in batch responses; converting absolute nextLink to relative URL for re-batching.
20. Which Intune throttling group (if any) covers operationApprovalPolicies / operationApprovalRequests.
