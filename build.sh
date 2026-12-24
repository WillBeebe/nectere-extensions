#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec env GOWORK=off go run -mod=readonly ./cmd/extbuild "$@"
