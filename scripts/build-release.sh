#!/bin/bash
# Build one tagged commit, repeat from another path, then render pins and generate the SBOM.
set -euo pipefail
# shellcheck source=scripts/install.sh
source "$(dirname "${BASH_SOURCE[0]}")/install.sh"

release_hash() {
	local sum
	sum=$(artifact_hash "$1") || die "Could not hash $1."
	[[ "$sum" =~ ^[a-f0-9]{64}$ ]] || die "Invalid SHA-256 for $1."
	printf '%s\n' "$sum"
}

check_release_template() {
	local template=$1 pin
	for pin in TAG COMMIT HELPER_SHA DARWIN_ARM64_SHA DARWIN_AMD64_SHA LINUX_ARM64_SHA LINUX_AMD64_SHA; do
		awk -v pin="@$pin@" '{ count += gsub(pin, "") } END { exit (count != 1) }' "$template" ||
			die "Release template must contain exactly one @$pin@ placeholder."
	done
}

render_release_installer() {
	local tag=$1 commit=$2 src=$3 assets=$4 helper da di la li
	pilot_tag "$tag" && [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || die 'Invalid tag or commit.'
	check_release_template "$src/scripts/install-release.sh"
	helper=$(release_hash "$src/scripts/install.sh") || return 1
	da=$(release_hash "$assets/beacon-darwin-arm64") || return 1
	di=$(release_hash "$assets/beacon-darwin-amd64") || return 1
	la=$(release_hash "$assets/beacon-linux-arm64") || return 1
	li=$(release_hash "$assets/beacon-linux-amd64") || return 1
	sed -e "s/@TAG@/$tag/" -e "s/@COMMIT@/$commit/" -e "s/@HELPER_SHA@/$helper/" \
		-e "s/@DARWIN_ARM64_SHA@/$da/" -e "s/@DARWIN_AMD64_SHA@/$di/" \
		-e "s/@LINUX_ARM64_SHA@/$la/" -e "s/@LINUX_AMD64_SHA@/$li/" "$src/scripts/install-release.sh"
}

binary_release_hashes() (
	cd "$1"
	local f digest
	for f in beacon-{darwin,linux}-{arm64,amd64}; do
		digest=$(release_hash "$f") || return 1
		printf '%s  %s\n' "$digest" "$f"
	done
)

build_release() (
	[[ $# == 2 ]] || die 'Usage: scripts/build-release.sh PILOT_TAG NEW_OUTPUT_DIR'
	local tag=$1 out=$2 commit copy os arch name digest
	pilot_tag "$tag" || die 'Expected a v0.x.y-pilot.N tag (no leading zeros).'
	commit=$(git rev-parse --verify 'HEAD^{commit}')
	mkdir "$out"
	out=$(cd "$out" && pwd -P)
	work=$(mktemp -d "${TMPDIR:-/tmp}/beacon-release-build.XXXXXXXX")
	trap 'rm -rf "$work"' EXIT
	trap 'exit 1' HUP INT TERM
	for copy in first second; do
		mkdir "$work/$copy"
		git archive "$commit" | tar -x -C "$work/$copy"
	done
	check_release_template "$work/first/scripts/install-release.sh"
	mkdir "$out/release"
	for os in darwin linux; do
		for arch in arm64 amd64; do
			name=beacon-$os-$arch
			build_beacon "$work/first" "$commit" "$out/release/$name" "$tag" "$os" "$arch"
			build_beacon "$work/second" "$commit" "$work/$name" "$tag" "$os" "$arch"
			cmp -s "$out/release/$name" "$work/$name" || die "Not reproducible: $name"
			printf 'Reproducible: %s\n' "$name"
		done
	done
	binary_release_hashes "$out/release" > "$work/binary-sha256"
	(cd "$out" && SYFT_CHECK_FOR_APP_UPDATE=false "${SYFT:-syft}" scan dir:release \
		--source-name beacon --source-version "$tag" -o spdx-json=beacon.spdx.json)
	binary_release_hashes "$out/release" > "$work/after-syft"
	cmp -s "$work/binary-sha256" "$work/after-syft" || die 'A release binary changed during SBOM generation.'
	mv "$out/beacon.spdx.json" "$out/release/"
	digest=$(release_hash "$out/release/beacon.spdx.json")
	cat "$work/binary-sha256" > "$out/release/SHA256SUMS"
	printf '%s  beacon.spdx.json\n' "$digest" >> "$out/release/SHA256SUMS"
	render_release_installer "$tag" "$commit" "$work/first" "$out/release" > "$out/install-release.sh"
	sh -n "$out/install-release.sh"
	printf '%s\n' "$commit" > "$out/build-commit"
)

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then build_release "$@"; fi
