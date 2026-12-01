# EXM-R-007: Agent-like identity holds a destructive capability (experimental, labelled)

| | |
|---|---|
| Severity | medium |
| Status | planned for M8, not reported yet. Experimental, and labelled as such in reports |
| Since | not released |

## What it is

An AI agent identity, or an identity declared as an agent in `agents.yaml`,
holds wipe, retire or delete.

## Why it matters

Agents act on instructions they read, and those can include untrusted text.
An agent that can destroy devices can be steered into doing it.

## How it is derived

To be written with M8. Agent identities are recognized from Microsoft Entra
Agent ID object types, or declared by the user.

## How to fix it

To be written with M8.

## References

- Microsoft Entra Agent ID, agentIdentity resource: <https://learn.microsoft.com/graph/api/resources/agentidentity?view=graph-rest-1.0>
