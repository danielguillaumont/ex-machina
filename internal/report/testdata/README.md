# Report test data

- `<fixture>.terminal.txt`, `.json`, `.md`, `.sarif`: golden reports of the
  BlueBook fixtures. Regenerate them with
  `go test ./internal/report -update` and review the diff.
- `sarif-schema-2.1.0.json`: the official OASIS SARIF 2.1.0 JSON schema
  (errata 01), saved unchanged on 2026-12-01 from
  <https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json>.
  SHA-256 `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`.
  Tests validate the SARIF goldens against it.
