# Contributing

Thank you for helping. The most valuable contributions are reports of wrong
results and corrections to claims about Microsoft behaviour, because those are
the parts the tests cannot check.

## Report a wrong result

Use the [wrong result](https://github.com/danielguillaumont/ex-machina/issues/new?template=false-positive.yml)
issue form. Describe the shape of the tenant, never real names, IDs or
snapshots. A report that confirms or disproves an item in
[`docs/verify-list.md`](docs/verify-list.md) is worth more than any feature.

Security problems go through private reporting, as [`SECURITY.md`](SECURITY.md) describes.

## Change the code

Ground rules:

1. **Read-only.** Ex Machina never writes to a tenant. `internal/graphhttp`
   allows `GET`, and `POST /$batch` whose inner requests are all `GET`. A
   change that touches that allowlist needs a test proving writes are still
   refused.
2. **No guessed Microsoft facts.** Graph endpoints, fields, permission names
   and Intune action strings need a Microsoft Learn or Graph source. If you
   can't confirm one, mark it `// TODO(verify): <what and where to check>` and
   add it to `docs/verify-list.md`.
3. **Catalogs are data.** Permission-to-capability rules live in
   `catalogs/*.yaml` with `source:` and `verified:` fields, not in Go.
4. **Fixtures first.** A new collector, capability or finding comes with
   BlueBook fixture data and an answer-key entry. Tests never touch the
   network.
5. **No tenant data.** No tokens, real tenant IDs, secrets, certificates or
   `*.exm.db` files, ever.

Before you open a pull request:

```bash
go build ./...
go test ./... -race
golangci-lint run
go run ./cmd/exmachina fixtures verify --all
```

Then:

- Add an entry under `Unreleased` in [`CHANGELOG.md`](CHANGELOG.md).
- Keep the pull request under about 800 changed lines, not counting fixtures
  and generated files.
- Record a decision with real trade-offs as an ADR in `docs/adr/`.
- A new finding needs a page in `docs/findings/` that covers what it is, why
  it matters, how it is derived, how to fix it, references and status.

## Writing style

Short, plain sentences. Lead with the point. Give numbers with units. Cite
and date every claim about Microsoft behaviour or a reported incident.
