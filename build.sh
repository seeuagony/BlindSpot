#!/bin/bash
# Builds both binaries. The result does not depend on the machine or the path.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
mkdir -p dist
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "dist/blindspot-linux-$arch" ./cmd/blindspot
done
cd dist && sha256sum blindspot-linux-* > SHA256SUMS
