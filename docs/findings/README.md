# Findings

Every finding has a stable ID and a page here. Severities and titles live in
[`catalogs/findings.yaml`](../../catalogs/findings.yaml). The rules behind the
Reach findings are in [ADR-006](../adr/006-reach-findings.md) and
[`docs/methodology.md`](../methodology.md).

## Reach (who can destroy how many devices)

| ID | Severity | Finding |
|---|---|---|
| [EXM-R-001](EXM-R-001.md) | critical | Principal can wipe / retire / delete >= threshold % of fleet with no MAA protection |
| [EXM-R-002](EXM-R-002.md) | high | App-only identity holds a destructive capability (no human sign-in needed) |
| [EXM-R-003](EXM-R-003.md) | high | Two-hop escalation: principal can grant itself a destructive capability (RBAC write, role management, app ownership) |
| [EXM-R-004](EXM-R-004.md) | high | Personal devices fall inside a destructive blast radius |
| [EXM-R-005](EXM-R-005.md) | high | Standing (non-PIM) Global Admin / Intune Admin assignments |
| [EXM-R-006](EXM-R-006.md) | medium | Intune role assignment scoped to all devices or all users |
| [EXM-R-007](EXM-R-007.md) | medium | Agent-like identity holds a destructive capability (experimental, labelled) |
| [EXM-R-008](EXM-R-008.md) | medium | Ex Machina's own token holds write permissions |

## Four Eyes (can the MAA second key be forged)

Every Four Eyes finding is **modelled**: it follows from the documented
permission model, not from a lab test. The rules are in
[ADR-008](../adr/008-four-eyes-model.md).

| ID | Severity | Finding |
|---|---|---|
| [EXM-F-001](EXM-F-001.md) | high | No MAA policy covers device wipe / retire / delete |
| [EXM-F-002](EXM-F-002.md) | high | No MAA policy covers scripts |
| [EXM-F-003](EXM-F-003.md) | high | No MAA policy covers apps |
| [EXM-F-004](EXM-F-004.md) | medium | No MAA policy covers Intune RBAC role changes |
| [EXM-F-005](EXM-F-005.md) | medium | No MAA policy protects MAA policy changes themselves |
| [EXM-F-006](EXM-F-006.md) | high | MAA policy has exclusions (list each excluded object and what it bypasses) |

## Status values

- **derived:** computed from the snapshot by documented rules. Some rules are
  modelled, and the page says which ones (see `docs/verify-list.md`).
- **modelled:** Four Eyes findings in Session 1. They describe what the
  permission model allows, not something tested in a lab.

No finding is marked "proven" in Session 1. Only Session 2 lab evidence can
do that.
