#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { printf 'Run namespace tests as root.\n' >&2; exit 1; }
cd -- "$(dirname -- "$0")/.."
mkdir -p build
CGO_ENABLED=0 go test -c -o build/kernel-engine.test .
ns="nd-engine-$$"
trap 'ip netns del "$ns" 2>/dev/null || true' EXIT
for test in $("$PWD/build/kernel-engine.test" -test.list '^TestKernel'); do
  ip netns add "$ns"
  ip netns exec "$ns" env NATDECK_ISOLATED_NETNS=1 "$PWD/build/kernel-engine.test" -test.v -test.run "^${test}$"
  ip netns del "$ns"
done
