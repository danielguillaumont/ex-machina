# Watch: log tables, operation names and Sigma taxonomy

Research for Watch (BUILD_PLAN.md §2.7): the KQL and Sigma exports, and the
action vocabulary in `catalogs/watch/vocabulary.yaml`. Read on 2026-12-02.
Page dates are each page's `ms.date` or the spec's version line.

## Log Analytics tables

All five exist.

| Table | Page date | Time | Operation | Actor | Target | Result |
|---|---|---|---|---|---|---|
| [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs) | 2026-08-27 | `TimeGenerated`, `ActivityDateTime` | `OperationName`, `ActivityDisplayName` ("Examples include Create User and Add member to group") | `InitiatedBy` (dynamic) | `TargetResources` (dynamic) | `Result` |
| [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) | 2026-08-27 | `TimeGenerated` | `OperationName` | `UserPrincipalName` | `AppDisplayName`, `ResourceDisplayName` | `ResultType` ("0 indicates success") |
| [AADServicePrincipalSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs) | 2026-08-27 | `TimeGenerated` | `OperationName` ("always Sign-in activity") | `ServicePrincipalName`, `ServicePrincipalId`, `AppId` | `ResourceDisplayName` | `ResultType` |
| [IntuneAuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/intuneauditlogs) | 2026-07-27 | `TimeGenerated` | `OperationName` | `Identity` | `Properties` (string, not dynamic) | `ResultType` |
| [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs) | 2026-10-27 | `TimeGenerated` | `RequestMethod` + `RequestUri` (no `OperationName`) | `UserId`, `ServicePrincipalId`, `AppId` | `RequestUri` | `ResponseStatusCode` |

- **AuditLogs JSON paths.** The table page documents no sub-paths. Microsoft Learn KQL examples use `tostring(InitiatedBy.user.userPrincipalName)` and `tostring(TargetResources[0].displayName)`. Sources:
  - [Global Secure Access: operate Microsoft traffic](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-operate-microsoft-traffic), 2026-05-04. It also uses `mv-expand` over `TargetResources`.
  - [Sentinel data lake sample queries](https://learn.microsoft.com/en-us/azure/sentinel/datalake/kql-sample-queries), 2026-07-01. It uses `InitiatedBy.app` for app actors.
- **IntuneAuditLogs.** Every column except the system ones has an empty description. Learn does not document the JSON inside `Properties`.

## Entra audit activity names (verified)

Source: [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities), dated 2026-11-16.

| Action | Activity |
|---|---|
| `group.member.add` | `Add member to group` |
| `app.credential.add` | `Add service principal credentials`; `Update application - Certificates and secrets management` (ASCII hyphen) |
| `sp.owner.add` | `Add owner to service principal` |
| `pim.role.activate` | `Add member to role completed (PIM activation)` |

The reference calls this field "Activity". The AuditLogs table page says
`ActivityDisplayName` holds the "Activity name or the operation name".

## Intune remote action names (not confirmed)

No Microsoft Learn page lists `IntuneAuditLogs.OperationName` values for wipe, retire or delete. Pages checked:
- [Monitor audit logs](https://learn.microsoft.com/en-us/intune/governance/monitor-audit-logs), 2025-03-17;
- [Integrate with Azure Monitor](https://learn.microsoft.com/en-us/intune/governance/integrate-azure-monitor), 2026-05-28;
- the Graph [auditEvent](https://learn.microsoft.com/en-us/graph/api/resources/intune-auditing-auditevent?view=graph-rest-1.0) resource;
- [Troubleshoot device actions](https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-management/troubleshoot-device-actions), 2026-03-30.

A community question on Microsoft Q&A (2022-11-21) names the activity "wipe
ManagedDevice". That is not a reference. Confirm it with `IntuneAuditLogs |
distinct OperationName` in a lab (verify list V2-007).

## Sigma

- **Taxonomy:** [sigma-appendix-taxonomy.md](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md), version 2.1.0, 2025-08-02.
  - It has `product: azure` with service `auditlogs`, `signinlogs`, `pim`, `activitylogs` or `riskdetection`.
  - There is no Intune service, and no SigmaHQ rule targets Intune logs.
- **Field names in SigmaHQ `rules/cloud/azure/audit_logs`** are mixed:
  - `properties.message` (22 rules);
  - `Category` (9);
  - `operationName` and `OperationName` (7 each);
  - `ActivityDisplayName` (3).

  Example: `azure_app_credential_added.yml` uses `properties.message: 'Update application - Certificates and secrets management'`.
- **Correlation:** [sigma-correlation-rules-specification.md](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md), version 2.1.0.
  - `correlation: {type: event_count, rules: [...], group-by: [...], timespan: 10m, condition: {gte: 5}}` is valid. `rules` refers to base rules by `id` or `name`.
  - A multi-document file (`---`) may hold the correlation and its base rules. Only the outermost correlation rule may carry `status`, `level` or `date`.
