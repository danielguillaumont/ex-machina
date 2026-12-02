# Ex Machina

> **When your defense turns on you.**

Ex Machina shows who can turn your Microsoft Intune and Entra management plane
into a weapon: who can wipe, retire, delete, run scripts on or deploy apps to
your devices, how many devices each identity can reach, and every way the
Multi Admin Approval (MAA) second key can be forged.

It is read-only. It never writes to your tenant.

> **Status:** under active development towards v1.0 ("Session 1: Know").
> See [`BUILD_PLAN.md`](BUILD_PLAN.md) for scope and milestones and
> [`CHANGELOG.md`](CHANGELOG.md) for what has shipped.

## Why

On 11 March 2026 attackers reportedly used Intune's own remote wipe to erase
tens of thousands of Stryker devices, with no malware involved (as reported by
[BleepingComputer](https://www.bleepingcomputer.com/news/security/medtech-giant-stryker-offline-after-iran-linked-wiper-malware-attack/)
and [Security Affairs](https://securityaffairs.com/189535/hacking/attack-on-stryker-s-microsoft-environment-wiped-employee-devices-without-malware.html),
March 2026). One identity with Intune power was enough.

Ex Machina answers two questions for your tenant:

1. **Reach:** which identities can destroy devices, how many, and by which path?
2. **Four Eyes:** if MAA protects those actions, can an attacker supply the
   second approval themselves?

## Commands

```
exmachina auth check                       # who am I, which permissions, warn on write perms
exmachina collect --out tenant.exm.db      # read-only collection
exmachina analyze tenant.exm.db            # run Reach and Four Eyes
exmachina report tenant.exm.db --format terminal|json|md|html|sarif
exmachina export opengraph tenant.exm.db   # BloodHound OpenGraph
exmachina diff old.exm.db new.exm.db       # blast radius and findings delta
exmachina stryker-test                     # collect + analyze + report in one shot
exmachina fixtures verify --all            # check the BlueBook answer keys
```

Try it without a tenant, against the synthetic BlueBook fixture:

```bash
go run ./cmd/exmachina stryker-test --replay fixtures/bluebook-forged-key
```

This collects a snapshot from replayed Graph responses, analyzes it and
prints the doomsday list: who can destroy how many devices, by which path,
and who can forge the MAA second key. The snapshot is kept, so you can
report it again with `exmachina report <snapshot>.exm.db`.

`stryker-test` also writes `exmachina-report.html`, a self-contained page
that opens offline. `exmachina report <snapshot> --format md|json|html|sarif`
writes any format again. JSON follows the versioned schema
[`schemas/report.v1.json`](schemas/report.v1.json), and SARIF 2.1.0 is for
GitHub code scanning.

`exmachina export opengraph <snapshot>` writes BloodHound OpenGraph JSON.
It needs BloodHound CE v8.0.0+ on PostgreSQL. See
[`docs/bloodhound.md`](docs/bloodhound.md) for upload steps and Cypher
queries.

`exmachina diff old.exm.db new.exm.db` shows how the blast radius moved
between two snapshots of one tenant. It lists new, resolved and changed
findings, and principals whose reach or brake changed. Use `--format
terminal|json|md`; the JSON follows
[`schemas/diff.v1.json`](schemas/diff.v1.json). With `--fail-on`, exit 1
means a *new* finding at or above that severity.

Exit codes: 0 no findings at or above `--fail-on` (default `none`), 1
findings at or above it, 2 usage or auth error, 3 partial collection.
Experimental findings (EXM-R-007) do not count towards `--fail-on` unless
you add `--fail-on-experimental`. Each finding is explained in [`docs/findings/`](docs/findings/README.md).

The permissions to grant are listed in [`docs/permissions.md`](docs/permissions.md).

## Development

Requirements:

| Tool | Version | Used for |
|---|---|---|
| Go | 1.27+ | build and test |
| [golangci-lint](https://golangci-lint.run/) | v2.15+ | lint (`go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest`) |

```bash
go build ./...
go test ./... -race     # -race needs a C toolchain; CI runs it on Linux
golangci-lint run
go run ./cmd/exmachina fixtures generate --all   # after editing a fixtures/*/tenant.yaml
go run ./cmd/exmachina fixtures verify --all     # answer keys; CI fails on any miss or extra finding
```

Test tenants live in [`fixtures/`](fixtures/README.md). Tests never touch the
network; they replay generated Graph JSON.

## Security

Authorized use only. See [`SECURITY.md`](SECURITY.md) and the
[threat model](docs/threat-model.md).

## License

[MIT](LICENSE)
