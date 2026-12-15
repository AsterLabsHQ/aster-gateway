#!/bin/sh
# Refresh only the two public projections, using an explicitly reviewed commit.
set -eu
cd "$(dirname "$0")/.."
repo=${1:?supply a local server repository}
revision=${2:?supply the full public server revision}
proto=${3:?supply the full approved contract revision}
for sha in "$revision" "$proto"; do
    printf '%s\n' "$sha" | grep -Eq '^[0-9a-f]{40}$'
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$repo" archive --format=tar -o "$tmp/source.tar" "$revision"
mkdir "$tmp/server"
tar xf "$tmp/source.tar" -C "$tmp/server"
cd "$tmp/server"
export GOWORK=off GOTOOLCHAIN=go1.26.12
go test -mod=readonly ./internal/server -run '^(TestGatewayContractIsolation|TestProtoHTTPInventory)$'
go run -mod=readonly ./cmd/permission-docs -out "$tmp/permissions.md" -gateway-out "$tmp/routes_gen.go"
awk -F '\t' 'BEGIN {OFS="\t"} !/^#/ {print $1,$2,$4,$5,$6}' tools/protogen/baseline.tsv > "$tmp/authorization.tsv"
cd - >/dev/null
cp "$tmp/routes_gen.go" internal/server/gateway/
cp "$tmp/authorization.tsv" internal/server/testdata/
printf '# Public authorization revision %s\n# Approved contract revision %s\n' "$revision" "$proto" > contracts.version
sha256sum internal/server/gateway/routes_gen.go internal/server/testdata/authorization.tsv contracts.version > contracts.sha256
make check
