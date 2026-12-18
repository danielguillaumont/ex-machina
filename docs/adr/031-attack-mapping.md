# ADR-031: Map findings to MITRE ATT&CK

- Status: accepted
- Date: 2026-12-18

## Context

SOC teams track detection and hardening coverage in MITRE ATT&CK. Without
technique IDs, each Ex Machina finding has to be translated by hand
before it can join that model, and code scanning shows no ATT&CK context.

## Decision

- A finding maps to the ATT&CK Enterprise techniques an attacker could use
  *because of* it. The mapping describes what a configuration enables. It
  never claims that a technique was used, since Ex Machina reads
  configuration, not activity.
- The mapping is data, like every other catalog (CLAUDE.md rule 3):
  `catalogs/attack.yaml` holds technique IDs, names and tactics copied from
  the ATT&CK STIX bundle (v20.1), each with a source and a verified date.
  `findings.yaml` lists each finding's techniques under `attack:`.
- Every finding must map to at least one technique, and every catalogued
  technique must be used. The loader refuses unknown techniques and tactics.
- Reports show the mapping without changing findings: SARIF rule tags
  (`mitre-attack/<ID>`), an optional `attack` section in the JSON report
  (schema v1 stays compatible), links in the HTML report, and a row on each
  finding page. Findings themselves, and so snapshot hashes and stored
  analyses, do not change.
- `exmachina export attack-navigator` writes a Navigator layer (format
  4.5). Each technique is scored by its most severe finding.

## Consequences

- A new ATT&CK release can rename or revoke techniques. Version 20 already
  revoked T1562 Impair Defenses. Updating means refreshing
  `attack.yaml` from the STIX bundle and re-running the tests.
- The mapping is a judgement. `docs/attack.md` gives a reason for each
  row, so a reviewer can challenge it.
- Sub-technique names are stored as "Parent: Sub" so they read on their own.
