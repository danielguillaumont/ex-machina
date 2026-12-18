#!/usr/bin/env bash
# coverage-gate.sh <coverprofile> [floors-file]
#
# Fails when total or per-package statement coverage drops below the
# floors in scripts/coverage-floors.txt. Prints a Markdown table to stdout
# (CI appends it to the job summary).
set -euo pipefail

profile=${1:?usage: coverage-gate.sh <coverprofile> [floors-file]}
floors=${2:-"$(dirname "$0")/coverage-floors.txt"}
module=$(go list -m)

# Per-package coverage from the profile: statements covered / statements.
pkgcov=$(awk -v mod="$module/" 'NR > 1 {
  split($1, a, ":"); file = a[1]; sub(mod, "", file)
  n = split(file, parts, "/"); pkg = parts[1]
  for (i = 2; i < n; i++) pkg = pkg "/" parts[i]
  stmts[pkg] += $2; if ($3 > 0) hit[pkg] += $2
  tot += $2; if ($3 > 0) tothit += $2
} END {
  for (p in stmts) printf "%s %.1f\n", p, 100 * hit[p] / stmts[p]
  printf "total %.1f\n", 100 * tothit / tot
}' "$profile" | sort)

fail=0
echo "### Coverage gate"
echo
echo "| Package | Coverage | Floor | |"
echo "|---|---:|---:|---|"
while read -r pkg floor _; do
  [[ -z "$pkg" || "$pkg" == \#* ]] && continue
  got=$(awk -v p="$pkg" '$1 == p {print $2}' <<<"$pkgcov")
  if [[ -z "$got" ]]; then
    echo "| $pkg | missing | $floor | FAIL |"
    fail=1
    continue
  fi
  if awk -v g="$got" -v f="$floor" 'BEGIN { exit !(g + 0 < f + 0) }'; then
    echo "| $pkg | $got% | $floor% | FAIL |"
    fail=1
  else
    echo "| $pkg | $got% | $floor% | ok |"
  fi
done <"$floors"

if [[ $fail -ne 0 ]]; then
  echo
  echo "Coverage is below a floor in $floors. Add tests for the new code."
  echo "coverage gate failed" >&2
  exit 1
fi
