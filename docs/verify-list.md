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

## Resolved

| # | What | Resolution | Date |
|---|---|---|---|
| V-001 | The Microsoft Graph application ID `00000003-0000-0000-c000-000000000000` | The Graph permissions reference resolves permission IDs with `GET /servicePrincipals(appId='00000003-0000-0000-c000-000000000000')`. Source: <https://learn.microsoft.com/graph/permissions-reference> | 2026-12-01 |
