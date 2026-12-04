#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== gofmt =="
unformatted="$(gofmt -l cmd internal tests)"
if [[ -n "${unformatted}" ]]; then
  echo "unformatted files:" >&2
  echo "${unformatted}" >&2
  exit 1
fi

echo "== go vet =="
go vet ./...

echo "== go test =="
go test ./... -count=1

echo "== go test -race =="
go test -race ./... -count=1

echo "== integration (verbose) =="
go test ./tests/integration -count=1 -v
