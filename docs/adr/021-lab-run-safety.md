# ADR-021: Lab runs are dry by default, size-guarded, rate-limited and ledgered

- Status: **proposed, needs Daniel's review**
- Date: 2026-12-02

## Context

ADR-019 keeps writes out of `exmachina`. ADR-020 limits them to listed
objects in one tenant. Three risks remain:
- running a write by accident;
- pointing a valid scope file at a tenant that has grown into something real;
- a loop that sends many destructive requests before anyone notices.

The Stryker incident is the reason this project exists. It was reportedly
many wipes in a short time (as reported by BleepingComputer and Security
Affairs, March 2026), so the lab tool must not be able to do the same
by mistake.

## Decision

1. **Dry run by default.** Every `exmachina-lab` command prints the exact requests it would send, with scope check results, and sends nothing. Sending needs `--execute`. In an interactive terminal it also asks the user to type the tenant ID. Non-interactive runs (CI) need `--execute --confirm-tenant <id>`.
2. **Lab-size guard.** Before the first write, the run counts managed devices with the read-only client. It stops if the count is above `max_managed_devices` in `scope.yaml`, default 25, hard ceiling 100. A lab that grows past this must be looked at by a human before writes resume.
3. **Rate limits.** At most one destructive device action (wipe, retire, delete) per run, and at most 10 writes of any kind per run, by default. Raising either needs a flag and is recorded in the ledger. There is no "unlimited".
4. **Ledger.** Every write attempt is appended to a JSON-lines file before it is sent, and its result is appended after. Each line holds:
   - time, command, scope file hash;
   - tenant ID, method, path, target ID and action;
   - dry-run or executed;
   - HTTP status and request ID;
   - the hash of the previous line.

   The chain makes edits visible. The ledger never holds tokens or full response bodies.
5. **Stop file.** If a file named `STOP` exists next to `scope.yaml`, every run refuses to write. This gives an operator a way to halt runs without finding the process.

## Consequences

- An accident needs several mistakes at once: the lab binary, a valid scope file for this tenant, `--execute`, typing the tenant ID, and a tenant small enough to pass the guard.
- Probes that need many actions run in several runs, each one ledgered. That is slower on purpose.
- The ledger is the evidence trail that Four Eyes "proven" results cite (BUILD_PLAN.md §2.9).

## Refusal tests (M15 gate)

Each control gets a test that shows a write is refused:
- no `--execute`;
- wrong confirmed tenant;
- token tenant mismatch;
- expired scope;
- target not in scope;
- action not allowed for that target;
- lab-size guard exceeded;
- rate limit reached;
- `STOP` file present;
- a `$batch` containing a write.

The tests use an in-memory transport and send nothing.

## Open for review

- Is 25 the right default for the lab-size guard? (BUILD_PLAN.md §2.13, question 2.)
- Are one destructive action and 10 writes per run the right default limits?

## Review notes (2026-12-02): proposed additions

An independent review of this ADR found the gaps below. Each rule is
stricter than the decision above, and none is accepted yet. Accept, change or
drop each one when this ADR is reviewed.

- **Never retry a write.** Session 1's client retries transport errors and 502, 503 and 504 responses (`internal/graphhttp/client.go`). Copying that pattern would send a wipe twice after a timeout. *Proposed rule:* writes are never retried automatically. An unknown outcome is ledgered as `unknown` and still uses up the budget. The next run reads the target's action state before sending again.
- **Limits and the ledger work per run, so a shell loop gets around them.** `--ledger` takes any path, so a new file resets the history. A hash chain with no key does not show truncation or a full rewrite. Yet the ledger is what "proven" results cite. *Proposed rule:*
  - the ledger is mandatory, at a fixed path tied to the scope file;
  - each entry is fsynced before the write is sent, and the write is refused if the append fails;
  - budgets count per scope per day, read from the ledger;
  - "proven" also needs a matching record in the tenant's own audit log.
- **The lab-size guard rests on an unsourced assumption.** An identity whose Intune role is limited by scope tags may see only some devices (related to V-011 and V-012), so the count could be too low. The guard is also the one check that does not come from `scope.yaml`. *Proposed rule:* add a V2 verify-list item. Until it is settled, refuse when the identity's Intune role is scoped.
- **Typing the tenant ID can be scripted.** The ID is in `scope.yaml`, and `--confirm-tenant` takes it as a flag. So it is not a separate mistake, as Consequences claims. *Proposed rule:* confirm the target's name and the action instead, and do not count confirmation as a control.
- **STOP file timing and place.** *Proposed rule:* check before every write, not only at start. Also check a fixed per-user location, so copying `scope.yaml` elsewhere does not skip it.
- **Secrets that come back.** Adding an app password returns a secret. *Proposed rule:* the secret is never printed or ledgered. It is held in memory only as long as the probe needs it, then the credential is removed.
- **Dry run and the tenant.** It is not stated whether a dry run reads the tenant (for the tenant and size checks). *Proposed rule:* yes, read-only, through the Session 1 client, so that a dry run shows every refusal a real run would hit.
- New refusal tests, if accepted: a write is not retried; a ledger append failure blocks the write; an out-of-scope ID in a body is refused; a redirect is not followed; a token for another tenant mid-run is refused; STOP created mid-run stops the next write.
