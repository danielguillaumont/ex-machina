# ADR-020: Every write names a target listed in `scope.yaml`

- Status: **proposed, needs Daniel's review**
- Date: 2026-12-02

## Context

ADR-019 puts writes in `exmachina-lab`. That binary still holds a token
that could write to any object the identity can reach. A typo in an object
ID, a wrong `--tenant`, or a stale lab file must not turn into a wipe of a
real device.

## Decision

`exmachina-lab` refuses to start a write run without a `scope.yaml`. The
write transport checks every request against it before sending.

### Format (draft)

```yaml
version: 1
tenant_id: 00000000-0000-0000-0000-000000000000   # the lab tenant
expires: 2027-01-31                                # refused after this date
max_managed_devices: 25                            # lab-size guard (ADR-021)
canaries:
  devices:
    - id: 11111111-1111-1111-1111-111111111111
      name: CANARY-01
      actions: [retire, wipe]                      # what probes may do to it
  groups:
    - id: 22222222-2222-2222-2222-222222222222
      name: Canary-Group
      actions: [add_member, assign_script]
  service_principals:
    - id: 33333333-3333-3333-3333-333333333333
      name: honey-sp
      actions: [add_password]
```

All IDs above are placeholders. A real `scope.yaml` holds a lab tenant's IDs.
It is ignored by `.gitignore`, like snapshots, so it is never committed
(CLAUDE.md rule 5).

### Checks, in order

1. The file parses and has `version: 1`. Unknown keys are an error, not ignored.
2. `expires` is in the future. A scope cannot be valid for more than 90 days.
3. The token's `tid` claim equals `tenant_id`. The token is decoded with the Session 1 code in `internal/auth`.
4. For each write request, the transport resolves its target object ID and action from the request. It refuses the request unless the pair is listed. The set of request shapes it can resolve is a closed list. Anything else is refused, including every `$batch` that contains a write.
5. A refusal is an error before anything is sent, and it is recorded in the ledger (ADR-021).

### What the transport parses

Each write the lab may send is described in code as a method, a path
template and the action it maps to. For example: `POST
/deviceManagement/managedDevices/{id}/retire` maps to `retire` on device
`{id}`. TODO(verify): every path template must be checked against Microsoft
Learn before it is added (V2-006). Requests that match no template are refused.

## Consequences

- A write can reach only objects someone listed by ID, in one tenant, until a date.
- Adding a new probe means adding a template and a scope action, so each new write path shows up in review.
- Losing or deleting `scope.yaml` stops all writes. That is the intended failure.

## Alternatives considered

- **Allow by name pattern** (for example, anything named `CANARY-*`). Rejected: names are mutable and anyone who can rename a device could bring it into scope.
- **Allow by group membership** (everything in a canary group). Rejected for the same reason: membership is a write an attacker may hold (that is what Ex Machina reports).
- **Signed scope files.** Stronger against tampering on a shared machine. Left as an open question, because it adds key management for a lab.

## Open for review

- Is a reviewed, uncommitted file enough, or should `scope.yaml` be signed? (BUILD_PLAN.md §2.13, question 3.)
- Is a 90-day maximum expiry right?

## Review notes (2026-12-02): proposed additions

An independent review of this ADR found the gaps below. Each rule is
stricter than the decision above, and none is accepted yet. Accept, change or
drop each one when this ADR is reviewed.

- **Check every object in the body, not only the path.** Path templates see only path IDs. Adding a member puts the member in the `@odata.id` body. Assigning a script puts the groups in the body. An approval request names its device and action in the body, and it may run later, once approved, outside the run's limits. *Proposed rule:* each template parses its body, scope-checks every object ID in the path and the body, and refuses any body field it does not know. An approval request counts as a destructive action.
- **Creates need their own entry.** Creating canaries (M17), the decoy PIM admin (§2.1) and the bootstrap script (M16) make objects that have no ID yet. The bootstrap script, as planned, writes outside `exmachina-lab` and outside the ledger. *Proposed rule:* `scope.yaml` lists allowed creates by type, name and count. The bootstrap either runs through `exmachina-lab` or is documented as outside the guarantee.
- **Say which ID.** A device could be named by its Intune managed device ID, its Entra object ID or its `azureADDeviceId`. Re-enrolling a device gives it a new ID. *Proposed rule:* define the ID type for each object kind. Before each write, read the target and refuse unless its name and serial (or appId) match the scope entry.
- **Check the tenant on every token.** With Azure CLI or device code sign-in and no tenant pinned, a token refresh follows the CLI's default tenant, so `az account set` mid-run would switch tenants. *Proposed rule:* pin the credential to `tenant_id`. Check `tid` and `aud` on every token. The lab-size guard and the writes use the same token.
- **Expiry needs a time.** A date with no zone, and no creation time, cannot enforce "at most 90 days", and a long run can cross the expiry. *Proposed rule:* `issued` and `expires` as RFC 3339 UTC timestamps, checked before every write.
- **Pin the host and the path shape, and never follow redirects.** Go resends a POST body on a 307 or 308 redirect. *Proposed rule:* https and `graph.microsoft.com` only. Accept a canonical path only: lowercase GUIDs, no percent-escapes, no `('id')` key syntax, no query string. Never follow a redirect. (Session 1's client already refuses redirects.)
