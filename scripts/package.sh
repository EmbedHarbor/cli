#!/bin/sh
# Run in the repository root on a Unix host with zip and sha256sum.
set -eu
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
export CGO_ENABLED=0
go test -count=1 ./...
go vet ./...
version=$(go run ./cmd/embedharbor version)
name="EmbedHarbor-CLI-$version.zip"
mkdir -p dist
test ! -e "dist/$name"
cp README.md LICENSE NOTICE "$out/"
cp "$(go env GOROOT)/LICENSE" "$out/GO-LICENSE"
for target in darwin-arm64 darwin-amd64 linux-amd64 linux-arm64 windows-amd64 windows-arm64; do
  suffix=""
  case "$target" in windows*) suffix=".exe";; esac
  mkdir -p "$out/$target"
  GOOS=${target%-*} GOARCH=${target#*-} go build -trimpath -buildvcs=false -ldflags="-s -w" \
    -o "$out/$target/embedharbor$suffix" ./cmd/embedharbor
done
archive="$PWD/dist/$name"
(cd "$out" && sha256sum */embedharbor* > SHA256SUMS && zip -q -X -r "$archive" .)
(cd dist && sha256sum "$name" > SHA256SUMS)
