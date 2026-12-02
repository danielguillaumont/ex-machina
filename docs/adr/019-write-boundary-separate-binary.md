# ADR-019: Tenant writes live in a separate binary, `exmachina-lab`

- Status: **proposed, needs Daniel's review**
- Date: 2026-12-02

## Context

Session 1's promise is that `exmachina` cannot write to a tenant. The Graph
client refuses every method except `GET`, and `POST /$batch` whose inner
requests are all `GET` (CLAUDE.md rule 1). Users and reviewers rely on that,
and the README and site say it.

Session 2 needs writes, in a lab only (BUILD_PLAN.md §2.3):
- creating canaries;
- running Four Eyes probes;
- filing drill approval requests.

The write code must exist somewhere without weakening the read-only promise
for everyone who runs `exmachina` against production.

## Decision

1. **Writes go in a second binary, `exmachina-lab`** (`cmd/exmachina-lab`). The `exmachina` binary stays read-only, and its allowlist does not change.
2. **The write client is in `cmd/exmachina-lab/internal/write`.** Go's `internal` rule means only code under `cmd/exmachina-lab` can import it. It does not reuse or loosen `internal/graphhttp`'s allowlist. It wraps a transport of its own with the scope checks of ADR-020.
3. **CI proves the separation:**
   - `go list -deps ./cmd/exmachina` must not include any `.../exmachina-lab/...` package.
   - A test builds `exmachina` and checks that its package list matches the read-only set.
   - The existing read-only refusal tests keep running unchanged.
4. **Separate release artifacts.** `exmachina-lab` is not in the default install instructions or the GitHub Action. It ships as its own signed archive with a name that says "lab", and its README section starts with the scope and safety rules.
5. **Shared read code is fine.** `exmachina-lab` may import `internal/...` read packages (scope loading, the read-only client for checks such as the lab-size guard). Nothing flows the other way.

## Consequences

- Someone who installs `exmachina` gets a binary that cannot write, and reviewers can check that from the dependency graph instead of reading flags.
- Two binaries to build, sign and document. The release workflow grows one matrix entry.
- A bug in `exmachina-lab` cannot widen what `exmachina` does.

## Alternatives considered

- **A build tag (`-tags lab`) on one binary.** Less to ship. But the same source tree then compiles to two different safety levels under one name. A user cannot tell from `exmachina --version` which one they have unless we add a marker, and a mistaken build flag in a release job would ship writes to everyone. Rejected in favour of a name the user can see.
- **A runtime flag (`--allow-writes`).** Rejected: the write code would ship in every binary, and the guarantee would depend on a flag check instead of on what is linked.
- **A separate repository.** The strongest separation, but it duplicates the shared read code and the fixtures, and splits the review history. Could be revisited if `exmachina-lab` grows large.

## Open for review

- Is a separate binary the right trade-off, or is a build tag with a visible version marker enough? (BUILD_PLAN.md §2.13, question 1.)

## Review notes (2026-12-02): proposed additions

An independent review of this ADR found the gaps below. Each rule is
stricter than the decision above, and none is accepted yet. Accept, change or
drop each one when this ADR is reviewed.

- **The dependency check is narrower than it looks.** `go list -deps` proves only that `exmachina` does not link `exmachina-lab`'s packages. It does not catch:
  - write code placed in a shared `internal/` package;
  - an HTTP request built outside `graphhttp`. Session 1 already uses `net/http` directly in `cmd/exmachina/record.go`, `internal/auth`, `internal/collect` and `internal/bluebook`;
  - a build tag or GOOS that differs from the release build;
  - `os/exec` starting `exmachina-lab`;
  - `plugin`.

  Reflection is not a way around it: it cannot call code that is not linked. *Proposed rule:* run the check with each release target's flags against an exact golden package list. A lint rule refuses `plugin` and any `http.Request` built outside `graphhttp` and the lab transport, with a reviewed allowlist for the existing uses.
- **Write credentials stay out of CI.** If CI ever runs `exmachina-lab --execute`, its credentials live in a protected environment that needs a manual approval.
