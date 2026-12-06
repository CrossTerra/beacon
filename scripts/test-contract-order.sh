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
printf '%s\n' '{"properties":{"version":{"const":1}}}' > contracts/records.schema.json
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
printf '[%s]\n' "$vector" > contracts/canonical.json
printf '%s\n' '{"properties":{"version":{"const":2}}}' > contracts/records.schema.json
refuses 'a changed record schema const'
git show "$base:contracts/records.schema.json" > contracts/records.schema.json
rm contracts/canonical.json
refuses 'a removed vector file'
printf '%s\n' '{"format":2}' > contracts/manifest.json
"$check" "$base"

git show "$base:contracts/manifest.json" > contracts/manifest.json
git show "$base:contracts/canonical.json" > contracts/canonical.json
pair='{"name":"pairing.v2","calls":["pair"],"features":["pairing"],"required_for_pairing":true,"description":"Exchange role keys."}'
questions='{"name":"questions.inbox","calls":["open questions"],"features":["questions"],"required_for_pairing":false,"description":"Read open questions."}'
printf '{"capabilities":[%s]}\n' "$pair" > contracts/capabilities.json
"$check" "$base" # First publication does not require a format bump.
git add contracts
git -c user.email=fixture@example.invalid -c user.name=Fixture -c commit.gpgsign=false commit -qm 'publish capabilities'
base=$(git rev-parse HEAD)
printf '{"capabilities":[%s,%s]}\n' "$questions" "$pair" > contracts/capabilities.json
"$check" "$base" # Adding a name is compatible.
printf '{"capabilities":[%s]}\n' "${pair/\"pairing\"/\"pairing_setup\"}" > contracts/capabilities.json
"$check" "$base" # Beacon's feature labels may change.

changes_meaning() {
	local field=$1 row=$2
	printf '{"capabilities":[%s]}\n' "$row" > contracts/capabilities.json
	refuses "changed capability $field"
	grep -Fq "changed $field for pairing.v2; increase format" output
	printf '%s\n' '{"format":2}' > contracts/manifest.json
	"$check" "$base"
	git show "$base:contracts/manifest.json" > contracts/manifest.json
}
changes_meaning calls "${pair/\"pair\"/\"pair\",\"role verification\"}"
changes_meaning required_for_pairing "${pair/:true/:false}"
changes_meaning description "${pair/Exchange role keys./Verify role keys.}"

printf '{"capabilities":[%s]}\n' "$questions" > contracts/capabilities.json
refuses 'a removed capability name'
grep -Fq 'removed capability names pairing.v2; increase format' output
printf '%s\n' '{"format":2}' > contracts/manifest.json
"$check" "$base"
