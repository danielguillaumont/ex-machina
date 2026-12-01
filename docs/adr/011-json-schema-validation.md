# ADR-011: JSON Schema validation

- Status: accepted
- Date: 2026-12-01

## Context

The JSON report has a versioned schema, `schemas/report.v1.json`, and CI
must validate the output against it (BUILD_PLAN §1.13). The SARIF report
must validate against the SARIF 2.1.0 schema too. The Go standard library
has no JSON Schema validator.

The options were:

- **Write a validator for the subset we use.** Small, but it would test
  our own reading of the spec against itself.
- **Validate in CI with an external tool** (for example `ajv` on Node).
  This adds a second toolchain to the Go gate, and `go test` alone would no
  longer catch a broken report.
- **A Go library in tests:**
  [`github.com/santhosh-tekuri/jsonschema/v6`](https://github.com/santhosh-tekuri/jsonschema).
  It is pure Go, Apache-2.0 licensed, and supports drafts 4 to 2020-12,
  which covers SARIF's draft-07 schema and ours. It depends on
  `golang.org/x/text`, which is already in the module graph, and
  `github.com/dlclark/regexp2` (MIT), for ECMA-262 `pattern` semantics.

## Decision

Use `santhosh-tekuri/jsonschema/v6` (v6.0.3) in tests only. The `exmachina`
binary does not import it.

- `schemas/report.v1.json` uses draft 2020-12. It is strict:
  `additionalProperties: false` and every always-present field is
  required. Any change to the output must therefore come with a schema
  change.
- Tests compile the schema with format assertions on. They validate the
  golden report of every BlueBook fixture and an empty report. They also
  check that the schema rejects a set of mutations.
- A test keeps the schema's `capability` and `severity` enums equal to
  `model.Capabilities` and `catalog.Severities`.

## Consequences

- Two new test-only modules in `go.sum` (`jsonschema/v6` and `regexp2`).
- Additive fields in report v1 need a schema update in the same PR.
  Removing or changing a field needs `report.v2.json`.
