#!/usr/bin/env bash
# Scale test: generate the synthetic bluebook-large tenant and measure each
# stage (docs/performance.md).
#
#   scripts/scale.sh <exmachina>                  # measure one binary
#   scripts/scale.sh <exmachina> <baseline-exe>   # also compare with a baseline
#
# SCALE_USERS sets the size (default 20000 users, 5 devices each = 100,000
# devices). Wall time and peak memory come from GNU time when it is
# installed (/usr/bin/time, as on GitHub's Linux runners); otherwise only
# wall time is shown.
#
# With a baseline, a stage that is more than SCALE_TIME_LIMIT times slower
# (default 1.5) or uses more than SCALE_MEM_LIMIT times the memory (default
# 1.3) prints a GitHub Actions warning. The script never fails on a
# regression: runner timings are noisy, so a person decides.
set -euo pipefail
exe="$1"
base="${2:-}"
users="${SCALE_USERS:-20000}"
time_limit="${SCALE_TIME_LIMIT:-1.5}"
mem_limit="${SCALE_MEM_LIMIT:-1.3}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

"$exe" fixtures large --users "$users" --out "$work/tenant"

gnu_time=""
if /usr/bin/time -f "%e" true >/dev/null 2>&1; then gnu_time=/usr/bin/time; fi

# measure <exe> <args...>: prints "<seconds> <peak KB>". Exit code 1 means
# "findings at or above --fail-on", which is not a failure here.
measure() {
  local code=0
  if [ -n "$gnu_time" ]; then
    "$gnu_time" -o "$work/t" -f "%e %M" "$@" >/dev/null 2>"$work/err" || code=$?
    if [ "$code" -gt 1 ]; then cat "$work/err" >&2; echo "failed ($code): $*" >&2; exit 1; fi
    tail -1 "$work/t"
  else
    local start end
    start=$(date +%s%N)
    "$@" >/dev/null 2>"$work/err" || code=$?
    if [ "$code" -gt 1 ]; then cat "$work/err" >&2; echo "failed ($code): $*" >&2; exit 1; fi
    end=$(date +%s%N)
    awk -v ns="$((end - start))" 'BEGIN { printf "%.2f 0\n", ns / 1e9 }'
  fi
}

# run_all <exe> <tag>: measures every stage into <tag>.txt as
# "<stage> <seconds> <peak KB>" lines.
run_all() {
  local x="$1" tag="$2" db="$work/$2.exm.db"
  {
    echo "collect $(measure "$x" collect --replay "$work/tenant" --out "$db")"
    echo "analyze $(measure "$x" analyze "$db")"
    echo "report-html $(measure "$x" report "$db" --format html --out "$work/$tag.html")"
    echo "report-json $(measure "$x" report "$db" --format json --out "$work/$tag.json")"
  } >"$work/$tag.txt"
}

run_all "$exe" head
[ -z "$base" ] || run_all "$base" base

{
  echo "### Scale test: $users users, $((users * 5)) devices"
  echo
  if [ -z "$base" ]; then
    echo "| Stage | Wall time (s) | Peak memory (MB) |"
    echo "|---|---:|---:|"
    while read -r stage s kb; do
      printf '| %s | %s | %s |\n' "$stage" "$s" "$((kb / 1024))"
    done <"$work/head.txt"
  else
    echo "| Stage | Time, main (s) | Time, this (s) | Memory, main (MB) | Memory, this (MB) |"
    echo "|---|---:|---:|---:|---:|"
    paste -d' ' "$work/base.txt" "$work/head.txt" | while read -r stage bs bkb _ hs hkb; do
      printf '| %s | %s | %s | %s | %s |\n' "$stage" "$bs" "$hs" "$((bkb / 1024))" "$((hkb / 1024))"
    done
  fi
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"

# The answers must not change by accident: compare both JSON reports without
# the fields that differ on every run (snapshot name and hash, times, tool).
if [ -n "$base" ]; then
  strip='del(.snapshot, .analyzedAt, .tool)'
  if command -v jq >/dev/null && ! diff -q <(jq -S "$strip" "$work/base.json") <(jq -S "$strip" "$work/head.json") >/dev/null; then
    echo "::warning title=Scale test::the JSON report differs from main's on the same tenant. Check that the change in answers is intended."
    diff <(jq -S "$strip" "$work/base.json") <(jq -S "$strip" "$work/head.json") | head -40 || true
  elif command -v jq >/dev/null; then
    echo "Answers: identical to main (JSON report, without run-specific fields)." | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  fi
fi

if [ -n "$base" ]; then
  paste -d' ' "$work/base.txt" "$work/head.txt" | while read -r stage bs bkb _ hs hkb; do
    # Stages under a second, or under 64 MB, are ignored: their ratio is noise.
    if awk -v b="$bs" -v h="$hs" -v l="$time_limit" 'BEGIN { exit !(h >= 1 && h > b * l) }'; then
      echo "::warning title=Scale test::$stage took ${hs}s, main ${bs}s (more than ${time_limit}x)"
    fi
    if awk -v b="$bkb" -v h="$hkb" -v l="$mem_limit" 'BEGIN { exit !(b > 0 && h > 65536 && h > b * l) }'; then
      echo "::warning title=Scale test::$stage peaked at $((hkb / 1024)) MB, main $((bkb / 1024)) MB (more than ${mem_limit}x)"
    fi
  done
fi
