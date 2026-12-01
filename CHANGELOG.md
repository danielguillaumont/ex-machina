# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Each major version
is a Session (see `BUILD_PLAN.md`).

## [Unreleased]

### Added

- M1 read-only Graph client (`internal/graphhttp`): allowlist that refuses
  everything except `GET` and all-`GET` `POST /$batch`, enforced before any
  network I/O; paging over `@odata.nextLink`; retry honoring `Retry-After`
  with capped exponential backoff; JSON batching in chunks of 20 with
  per-request throttling retry; record and replay transports (ADR-002).
- Repository guard test that fails if code outside `internal/graphhttp` sends
  HTTP requests directly.
- `internal/auth`: device code, Azure CLI and certificate credentials (no
  client secrets), token caching, and token self-audit with deny-by-default
  read/write classification of permissions.
- `exmachina auth check [--json]`: shows the identity and its permissions,
  flags write permissions (EXM-R-008) and exits 1 when any are present.
- Global flags `--client-id` and `--cert`; certificate password is read from
  `EXMACHINA_CERT_PASSWORD`, never from a flag.
- M0 scaffold: Go module `github.com/danielguillaumont/ex-machina`, `exmachina`
  CLI skeleton with every Session 1 command and global flag, exit codes,
  golangci-lint configuration and CI (build, race tests, lint, Windows tests).
- `LICENSE` (MIT), `SECURITY.md`, threat model draft, ADR-001 (Go, SQLite
  snapshots, YAML catalogs), verify list.
