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
| `HasAppPermission` | service principal → resource service principal | `/servicePrincipals/{id}/appRoleAssignments`; the permission name is resolved at runtime from the resource's `appRoles` |

Intune role assignments list admin **security groups** only, never users
(`members` is documented as "role member security group Entra IDs").
Source: <https://learn.microsoft.com/graph/api/resources/intune-rbac-deviceandappmanagementroleassignment?view=graph-rest-beta>.

Derived edges (`CanBecome`, `CanGrant`, `CanAddMember`, the `Can*`
capabilities, `ProtectedBy`, `CanApprove`) are described in later sections.
