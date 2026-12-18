# EXM-R-008: Ex Machina's own token holds write permissions

| | |
|---|---|
| Severity | medium |
| Status | derived from the token's claims at collection time |
| Since | v1.0 |
| ATT&CK | [T1528](https://attack.mitre.org/techniques/T1528/) Steal Application Access Token |

## What it is

The identity used to collect the snapshot holds at least one Microsoft Graph
permission that can write. Ex Machina never writes, because its HTTP client
refuses every request except reads. The token could still write.

## Why it matters

A scanner identity is often long-lived and runs from CI. If its credential
leaks, a write permission turns it into one more weapon. In the
`bluebook-scoped` fixture, the scanner app also holds
`DeviceManagementManagedDevices.PrivilegedOperations.All` and can wipe every
device.

## How it is derived

- Ex Machina decodes its own access token, without validating it and without
  any network call, and lists its roles or scopes. Any permission that is not
  a read permission counts as a write permission (`internal/auth`).
- The result is recorded in the snapshot's token audit, and `collect` also
  prints it as a warning.

## How to fix it

Grant only the read permissions in `docs/permissions.md`. Remove the others
from the app registration and its admin consent.

## References

- Required permissions: [`docs/permissions.md`](../permissions.md)
- Microsoft Graph permissions reference: <https://learn.microsoft.com/graph/permissions-reference>
