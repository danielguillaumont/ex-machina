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

## Resolved

| # | What | Resolution | Date |
|---|---|---|---|
| V-001 | The Microsoft Graph application ID `00000003-0000-0000-c000-000000000000` | The Graph permissions reference resolves permission IDs with `GET /servicePrincipals(appId='00000003-0000-0000-c000-000000000000')`. Source: <https://learn.microsoft.com/graph/permissions-reference> | 2026-12-01 |
