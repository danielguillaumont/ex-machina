# Security policy

## Authorized use only

Run Ex Machina only against Microsoft Entra and Intune tenants that you own or
administer, or that you have written permission to assess. Collection needs
privileged read consent in the tenant being analyzed, so the tool cannot be
pointed at a tenant you have no rights in.

The project will not accept features aimed at tenants the user does not own or
administer. That includes stealth modes, detection evasion and token theft
helpers.

## What Ex Machina guarantees in Session 1 (v1.x)

- **Read-only by construction.** The HTTP client (`internal/graphhttp`) refuses
  every request except `GET`, and `POST /$batch` when every inner request is a
  `GET`. The refusal happens before anything goes on the wire, and unit tests
  prove it.
- **Self-audit.** On startup Ex Machina decodes its own access token and warns
  when it holds any write permission. This is reported as finding `EXM-R-008`.
- **No secrets on disk.** Authentication uses device code, the Azure CLI, or a
  certificate. The documentation never asks you to create a client secret.
- **Snapshots are sensitive.** A snapshot (`*.exm.db`) holds directory and
  device data from your tenant. Ex Machina writes it with `0600` permissions.
  Treat it like an export of your directory: don't commit it, don't attach it to
  public issues, and delete it when you're done.

## Reporting a vulnerability

Please report security issues privately through
[GitHub private vulnerability reporting](https://docs.github.com/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository. Don't open a public issue.

Include:

- the version (`exmachina version`),
- what you expected and what happened,
- the smallest steps to reproduce, using BlueBook fixtures rather than real
  tenant data where possible.

You should get an acknowledgement within 7 days. Any report that shows Ex
Machina can send a write request to a tenant is treated as critical.

## Supported versions

Only the latest minor release receives security fixes.
