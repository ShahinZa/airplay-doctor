#!/bin/bash
# Builds one Mac app for Apple silicon and Intel. Run it on a Mac with Go installed.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p dist
for arch in arm64 amd64; do
  CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "dist/$arch" .
done
lipo -create -output dist/airplay-doctor dist/arm64 dist/amd64
rm dist/arm64 dist/amd64
tar -czf dist/airplay-doctor-macos.tar.gz -C dist airplay-doctor
echo "Built dist/airplay-doctor"
