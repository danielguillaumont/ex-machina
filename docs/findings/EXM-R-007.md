# EXM-R-007: Agent-like identity holds a destructive capability (experimental, labelled)

| | |
|---|---|
| Severity | medium |
| Status | derived, **experimental**. Agents are recognized only from Microsoft Entra Agent ID markers or the user's `agents.yaml`. `--fail-on` does not count it unless `--fail-on-experimental` is set. |
| Since | v1.0 |
| ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts, [T1550.001](https://attack.mitre.org/techniques/T1550/001/) Use Alternate Authentication Material: Application Access Token |

## What it is

An AI agent can wipe, retire or delete devices itself. The agent is one of:

- a Microsoft Entra **agent identity**: a service principal with
  `@odata.type` `#microsoft.graph.agentIdentity` or `servicePrincipalType`
  `ServiceIdentity`;
- a Microsoft Entra **agent user**: a user with `@odata.type`
  `#microsoft.graph.agentUser`;
- an identity the tenant owner **declares** in `agents.yaml`, such as the
  service principal of an MCP server that drives Intune.

The details say which one applies. For example:

> (Experimental) BlueBook MCP Automation is declared as an agent in
> agents.yaml and can wipe 40 of 40 devices (100%), 10 of them personal. No
> second approver is needed, because MAA policy "Wipe needs approval" lists
> it as an exclusion.

Every detail starts with "(Experimental)". The wording was approved by the
repo owner on 2026-12-01, and the `bluebook-agents` answer key pins it.

## Why it matters

Agents act on instructions they read, and those can include untrusted text:
a ticket, an email, a web page or a tool result. An agent that can destroy
devices can be steered into doing it (prompt injection). An agent also acts
faster than a person can notice.

## How it is derived

- Agents come from `model.AgentSources` (`docs/methodology.md`, section 1).
  A documented marker wins over a declaration.
- Names are never used to classify. A service principal called "Copilot" is
  not an agent unless Entra marks it or `agents.yaml` lists it.
- The agent must hold wipe, retire or delete **directly**, through an Entra
  role, an Intune role or a Graph app permission, and reach at least one
  device. There is no fleet threshold.
- One finding per agent and capability.
- The last sentence says whether Multi Admin Approval stands in the way.
  It uses the capability's own verb (wipe, retire or delete):
  - "This is covered by MAA policy "…": a second admin must approve each
    <verb>.";
  - "No second approver is needed, because MAA policy "…" lists it as an
    exclusion."; or
  - "No Multi Admin Approval policy covers <verb>."
- The same principal usually also has EXM-R-001, EXM-R-002 or EXM-R-004.
  EXM-R-007 adds that it is an agent.

### Why experimental

Microsoft Entra Agent ID is new, and agents built before it look like
ordinary app registrations. Ex Machina finds those only if you list them.
The finding's title says it is experimental, the JSON report sets
`"experimental": true`, and SARIF tags it `experimental`. `--fail-on` does
not count it unless you add `--fail-on-experimental`, and it prints a note
when it skips one.

## How to fix it

1. Remove the capability if the agent does not need it. Most agents need to
   read devices, not destroy them.
2. If it must act on devices, give it a narrow Intune role scoped to the
   devices it manages, not a tenant-wide Graph permission.
3. Protect the action with MAA, and make sure the agent is not excluded from
   the policy (EXM-F-006), so a person approves each destructive request.
4. List agents that Entra does not mark in `agents.yaml`
   (`docs/permissions.md`), so they stay visible.

## References

- Microsoft Entra Agent ID, agentIdentity resource: <https://learn.microsoft.com/graph/api/resources/agentidentity?view=graph-rest-1.0>
- agentUser resource: <https://learn.microsoft.com/graph/api/resources/agentuser?view=graph-rest-1.0>
- servicePrincipal `servicePrincipalType`: <https://learn.microsoft.com/graph/api/resources/serviceprincipal?view=graph-rest-1.0>
- Fixture: `fixtures/bluebook-agents`.
