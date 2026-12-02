#!/usr/bin/env bash
# Runs a command (by default the unit tests) in a new network namespace
# with no interface but loopback, so any real network attempt fails.
# Linux only; CI uses it in the "build + test (linux, race)" job.
#
#   scripts/offline-test.sh                      # go test ./... -race -count=1
#   scripts/offline-test.sh go test ./internal/graphhttp/
#
# Modules are downloaded first, outside the namespace. Inside, GOPROXY=off
# and GOTOOLCHAIN=local, so Go itself cannot reach the network either.
# Needs root or passwordless sudo, to create the namespace and bring up
# loopback; the command then runs as the calling user.
set -euo pipefail

if [ "$#" -eq 0 ]; then
  set -- go test ./... -race -count=1
fi

go mod download

# The environment inside the namespace is passed explicitly: some sudo
# builds (sudo-rs) reset it and ignore --preserve-env. The Go caches stay
# the calling user's, and Go cannot fetch modules or toolchains.
envs=(
  "PATH=$PATH" "HOME=$HOME" "USER=$(id -un)"
  "GOCACHE=$(go env GOCACHE)" "GOMODCACHE=$(go env GOMODCACHE)" "GOPATH=$(go env GOPATH)"
  "GOPROXY=off" "GOTOOLCHAIN=local" "GOFLAGS=-mod=readonly"
  "OFFLINE_UID=$(id -u)" "OFFLINE_GID=$(id -g)"
)
sudo_cmd=()
if [ "$(id -u)" -ne 0 ]; then
  sudo_cmd=(sudo)
fi

exec "${sudo_cmd[@]}" env -i "${envs[@]}" unshare --net -- bash -euo pipefail -c '
  ip link set lo up
  # Prove the namespace is sealed before trusting it: only loopback is up
  # (some kernels add tunnel devices such as tunl0, which stay down), and
  # there is no route out.
  links=$(ip -o link show up | awk -F": " "{print \$2}")
  if [ "$links" != "lo" ]; then
    echo "offline-test: unexpected interfaces up: $links" >&2
    exit 1
  fi
  if [ -n "$(ip route show default)" ] || [ -n "$(ip -6 route show default 2>/dev/null || true)" ]; then
    echo "offline-test: a default route exists" >&2
    exit 1
  fi
  echo "offline-test: no network (loopback only); running: $*" >&2
  if [ "$OFFLINE_UID" -eq 0 ]; then
    exec "$@"
  fi
  exec setpriv --reuid="$OFFLINE_UID" --regid="$OFFLINE_GID" --init-groups -- "$@"
' offline-test "$@"
