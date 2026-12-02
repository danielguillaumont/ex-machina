# Watch: detections (Session 2, offline)

> **Status: proposed (BUILD_PLAN.md §2.7, M12).** The rules run on synthetic
> replays only. No rule has been checked on real logs yet. That happens in the
> lab (M18).

Watch rules spot someone starting to use the management plane as a weapon:
- early moves, such as adding an approver or a secret;
- staging, such as weakening Multi Admin Approval;
- impact, such as a burst of wipes.

## Rules

| ID | Title | Stage | Severity |
|---|---|---|---|
| EXM-W-001 | Member added to an MAA approver group | precursor | high |
| EXM-W-002 | Credential added to a privileged application | precursor | high |
| EXM-W-003 | Destructive role activated through PIM | precursor | medium |
| EXM-W-004 | MAA access policy changed or deleted | staging | high |
| EXM-W-005 | Burst of destructive device actions by one actor | impact | critical |
| EXM-W-006 | Destructive action on a canary device | impact | critical |

Each rule is one file in `catalogs/watch/rules/`. `TestDocsListEveryRule`
keeps this table in step with them.

## How a rule is written

```yaml
id: EXM-W-005
title: Burst of destructive device actions by one actor
stage: impact            # precursor | staging | impact
severity: critical       # critical | high | medium | low
log: intune_audit        # entra_audit | intune_audit | signin | sp_signin | graph_activity
description: >
  Why it matters, in plain words.
where:                   # every condition must hold
  - { field: action, op: in, values: [device.wipe, device.retire, device.delete] }
threshold: { count: 5, window: 10m, by: actor }   # optional
references:
  - { title: "...", url: "https://...", date: "2026-12-02" }   # date read
replays:
  fires: [forged-key-attack]                # replays that must fire it
  quiet: [benign-week, app-credential-abuse]  # replays that must not
```

- **Fields:** `action`, `actor`, `target`, `target_type`, `result` and `props.<name>`.
- **Operators:**
  - `equals`, `not_equals`, `in`, `not_in`, `prefix` and `contains`;
  - `in_list` and `not_in_list`, which check against a named list from the params file, such as the approver groups or the canary devices. A list must have at least one value, with no padding or invisible characters: an empty `canary_devices` list would silently turn off the wipe-on-canary rule. List names may not start with `exm_`.
- **Matching is case-insensitive**, as in KQL's `=~` and Sigma's default.
- **Every rule needs an `action` condition** with `equals` or `in`. Actions come from the vocabulary (`catalogs/watch/vocabulary.yaml`), so a rule never depends on a raw log string.

## The action vocabulary

Rules match normalized actions such as `device.wipe`. The vocabulary maps each
one to the operation names a real log records (`raw`), with a source and a
verified date, as for every catalog (CLAUDE.md rule 3).

- **Entra:** the names come from Microsoft Learn's audit activity reference (page dated 2026-11-16).
- **Intune:** remote actions and MAA policy changes are **not documented** on Microsoft Learn, so their `raw` lists are empty until a lab confirms them (verify list V2-007).

The research is in [research/watch-log-schemas.md](research/watch-log-schemas.md).

## How the engine works

- **Order:** events are sorted by time (stable).
- **Single-event rules:** a rule without a threshold raises one alert per matching event, keyed by actor.
- **Threshold rules:**
  - A threshold rule raises an alert when `count` matching events with the same `by` value fall within `window`. `by` must be `actor` or `action`, which every event has, so events that lack a field are never counted together under an empty key. Grouping ignores case. The window includes both ends: events exactly 10 minutes apart are within a 10-minute window.
  - The events behind an alert are then used up, so the next alert for that key needs `count` new events. A burst of 10 wipes raises 2 alerts at a threshold of 5, not 6.
- **Determinism:** the same input always gives the same alerts. Nothing reads the clock or the network.

## The harness (CI gate)

Fixtures live in `fixtures/watch/`:

| File | What it is |
|---|---|
| `params.yaml` | The lists rules refer to (approver groups, privileged apps, destructive roles, canary devices) |
| `<replay>.jsonl` | A synthetic event stream, one event per line |
| `<replay>.expected.yaml` | Its answer key: every alert, by rule, key and count |

`go test ./internal/watch` (and `exmachina watch test`) fail when any of these happens:
- a replay's alerts differ from its answer key, missing or extra;
- a rule does not fire on a replay listed under `fires`;
- a rule fires on a replay listed under `quiet`;
- a rule names a replay that does not exist;
- a `benign-` replay raises any alert, or there is no `benign-` replay.

### Replays

| Replay | What happens | Alerts |
|---|---|---|
| `forged-key-attack` | Hal activates Groups Administrator, adds a new account to MAA-Approvers, and wipes nine laptops and a canary in eight minutes | W-001, W-003, W-006 once each; W-005 twice |
| `app-credential-abuse` | Oscar adds a secret to an app he owns. The app changes one MAA policy and deletes another, then retires four phones (below the burst threshold) | W-002 once; W-004 twice |
| `benign-week` | Ordinary admin work, with near misses for every rule: four wipes in nine minutes, five over 10 min 1 s, `MAA-Approvers-Archive`, a failed approver add, `CANARY-010` | none |

## Export: KQL and Sigma

`exmachina watch export --format kql|sigma --params params.yaml --out FILE`
writes every rule in one file. Where each log lives, and its columns and
fields, is data in `catalogs/watch/logs.yaml`, with a source per column.

- **KQL** (Microsoft Sentinel / Log Analytics):
  - one query per rule, with `let` statements for the lists;
  - an `extend` that maps the log's columns to normalized names, then one `where` per condition.
  - Threshold rules group without regard to case, as the engine does.
  - Threshold rules count in fixed bins, so a burst split across two bins can be missed. The engine's sliding window is the reference, and the query says so.
- **Sigma 2:**
  - one multi-document stream with stable UUIDv5 IDs;
  - a threshold rule becomes an `event_count` correlation plus a named base rule (Sigma correlation spec v2.1.0);
  - only the correlation carries `status` and `level`.
  - The Sigma taxonomy has no Intune service, so Intune rules are listed in the header and not exported.
  - Sigma cannot fail closed: a `TODO_VERIFY_` field is still valid Sigma, and it would silently match nothing, or everything under `not`. So a rule that needs any unverified field or raw name is listed in the header and not exported. Today that is W-001 to W-003 (the target field and the PIM role field), so the Sigma export holds no rules yet.
  - A field's Sigma name is used only when it is the same as the field's verified Log Analytics column, since `logs.yaml` has no separate verification for Sigma names. Any other field withholds the rule.
  - Values escape Sigma's wildcards (`*`, `?` and the backslash), so they match literally, as in the engine.
- **Fails closed:**
  - A field the rule matches or groups on must be verified. If it is unknown, or mapped but not yet verified, it becomes a `TODO_VERIFY_` token, which does not parse, and a `// TODO(verify)` line gives the candidate. An unverified query fails to run instead of silently matching nothing, or more than the rule means.
  - Raw operation names count only when the vocabulary marks them verified.
  - A field that is only shown (projected) keeps its candidate expression, with a `// TODO(verify)` line, because it does not change what matches.
  - Today that covers the Intune operation names (V2-007), the Entra target and PIM role fields, every Intune column. In Sigma it also covers the target and actor fields.
- **CI checks:**
  - each generator runs a structural check before returning (quotes, brackets, known tables and Sigma required keys, condition terms and correlation references);
  - the output must match the reviewed golden files in `internal/watch/testdata`;
  - list values are escaped, and a control character in a value is refused.

Regenerate the golden files with `go test ./internal/watch -run Export -update`, then review the diff.

## Commands

```bash
exmachina watch test [--dir fixtures/watch]      # the harness
exmachina watch run --events events.jsonl --params params.yaml [--format text|json]
exmachina watch export --format kql|sigma --params params.yaml --out FILE
```

Both commands are offline. They read files and never connect to a tenant.

## Not yet

- **Adapters** from real log records (Log Analytics rows or Graph audit events) into the normalized model. They wait on V2-004 and V2-007.
- **Equivalence**: an exported query is not yet proven to match what the engine matches. That needs lab logs (M18).
- **Lab replays** that prove each rule fires on a real attack (M18).
