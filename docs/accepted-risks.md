# Accepted risks

Some findings are known and accepted: a break-glass account that must hold
Global Administrator, or an automation account whose job is to wipe devices.
Without a way to say so, a weekly run with `--fail-on` fails every week, and
people switch it off. An accepted-risks file records the decision, who owns
it and when it must be reviewed again.

```yaml
version: 1
accepted:
  - finding: EXM-R-005                 # required: a finding ID
    principal: breakglass@contoso.com  # required: object ID or name as reports show it; "*" for every principal
    reason: Break-glass account. Sign-ins page the on-call engineer.   # required
    owner: identity-team@contoso.com   # required
    expires: 2027-06-30                # required: YYYY-MM-DD, at most a year from the run
  - finding: EXM-R-001
    principal: 0f6c3e7a-...            # an object ID survives renames
    capability: wipe                   # optional: only this capability
    reason: Device lifecycle automation; reviewed quarterly.
    owner: endpoint-team@contoso.com
    expires: 2027-03-31
```

Use it with `report`, `stryker-test` or the GitHub Action:

```bash
exmachina report tenant.exm.db --accepted-risks accepted-risks.yaml --fail-on high
exmachina stryker-test --accepted-risks accepted-risks.yaml
```

Action input: `accepted-risks: .github/exmachina/accepted-risks.yaml`.

## What it does

- A matching finding moves to an **Accepted risks** section in every format.
  It no longer counts in the totals or towards `--fail-on`.
- In SARIF, it stays as a result with an `external` suppression, status
  `accepted`, and the reason, owner and expiry as justification (SARIF 2.1.0
  §3.35). GitHub code scanning shows it as closed, not open.
- In JSON, it is under `accepted`, with the entry that matched it.
- The first matching entry wins. `target` and `capability` narrow a match.

## Rules that keep it honest

- **Every entry expires.** From the `expires` date the finding is reported
  again, with a warning that names the owner.
- **A year at most.** An entry that expires more than 366 days after the run
  is refused (exit 2), so every acceptance gets reviewed.
- **No silent typos.** An unknown field is refused, so a misspelt `capabilty`
  cannot widen a match. An entry that matches no finding gives a warning, so
  stale entries get removed.
- **The analysis is not changed.** Accepting a risk changes only the report.
  The analysis stored in the snapshot, the doomsday list and `diff` still
  show every finding. An accepted identity can still wipe the same devices.

The file is policy, not tenant data, so it can be committed and reviewed like
code. Keep tenant IDs out of a public repository.
