#!/usr/bin/env bash
# Run every Go fuzz target in the module for a short time each.
#
#   scripts/fuzz.sh          # 15s per target
#   scripts/fuzz.sh 2m       # longer, before a release
#
# Targets are discovered with `go test -list`, so a new Fuzz function runs
# without editing this file. A failing input is written to the package's
# testdata/fuzz/<Target>/ directory; commit it so it stays a regression test.
set -euo pipefail
fuzztime="${1:-15s}"
for pkg in $(go list ./...); do
  # A plain assignment, so a package that does not build stops the script
  # (set -e) instead of silently running none of its targets.
  list=$(go test -list '^Fuzz' "$pkg")
  for target in $(grep '^Fuzz' <<<"$list" || true); do
    echo "== $pkg $target ($fuzztime)"
    go test "$pkg" -run '^$' -fuzz "^${target}\$" -fuzztime "$fuzztime"
  done
done
