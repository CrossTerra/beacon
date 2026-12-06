#!/usr/bin/env bash
set -euo pipefail
check=$(cd "$(dirname "$0")" && pwd)/contract-order.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q
git -c user.email=fixture@example.invalid -c user.name=Fixture -c commit.gpgsign=false commit --allow-empty -qm 'empty base'
empty=$(git rev-parse HEAD)
mkdir contracts
printf '%s\n' '{"format":1}' > contracts/manifest.json
vector='{"name":"empty","input":"{}","expected":{"canonical":"{}"}}'
extra='{"name":"null","input":"null","expected":{"canonical":"null"}}'
printf '[%s]\n' "$vector" > contracts/canonical.json
git add contracts
git -c user.email=fixture@example.invalid -c user.name=Fixture -c commit.gpgsign=false commit -qm 'publish vectors'
base=$(git rev-parse HEAD)
"$check" "$empty"
"$check" "$base"
printf '[%s,%s]\n' "$extra" "$vector" > contracts/canonical.json
"$check" "$base"
refuses() {
	if "$check" "$base" >output 2>&1; then
		echo "contract order unexpectedly accepted $1" >&2
		exit 1
	fi
	grep -q 'contract order:' output
}
printf '[%s]\n' "$extra" > contracts/canonical.json
refuses 'a removed vector'
printf '[%s]\n' "${vector/\"canonical\":\"\{\}\"/\"canonical\":\"null\"}" > contracts/canonical.json
refuses 'a changed expected output'
printf '[%s]\n' '{"name":"empty","input":"{}","expected":{"canonical":false}}' > contracts/canonical.json
refuses 'a changed expected output type'
rm contracts/canonical.json
refuses 'a removed vector file'
printf '%s\n' '{"format":2}' > contracts/manifest.json
"$check" "$base"
