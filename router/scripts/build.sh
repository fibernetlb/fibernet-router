#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
command -v node >/dev/null
command -v npm >/dev/null
command -v go >/dev/null
if [[ -f package-lock.json ]]; then
  npm ci --ignore-scripts --no-audit --no-fund
else
  npm install --ignore-scripts --no-audit --no-fund
fi
npm run build
gofmt -w main.go main_test.go resources.go resources_test.go vlan.go vlan_test.go integration_test.go
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 go vet ./...
mkdir -p build
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o build/natdeck .
printf 'Built and checked: build/natdeck\n'
