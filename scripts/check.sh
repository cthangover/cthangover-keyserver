#!/bin/sh
# Fast source checks; no production data or running server required.
set -eu
cd "$(dirname "$0")/.."
unformatted=$(gofmt -l cmd internal)
if [ -n "$unformatted" ]; then
    printf 'Run gofmt on:\n%s\n' "$unformatted" >&2
    exit 1
fi
go mod verify
go test -count=1 ./...
go vet ./...
