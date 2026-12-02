#!/bin/sh
# CI renders these pins from the tagged build. The unrendered template refuses to install.
set -eu
tag='@TAG@'
commit='@COMMIT@'
helper_sha='@HELPER_SHA@'

die() { printf '%s\n' "$*" >&2; exit 1; }
is_hex() {
	case "$1" in *[!0123456789abcdef]*) return 1 ;; esac
	[ "${#1}" -eq "$2" ]
}

clone_needed() {
	die "$1 Use a separate release clone:
  git clone --branch release https://github.com/CrossTerra/beacon ~/beacon
Choose a different destination if ~/beacon already exists."
}

update_checkout() {
	checkout=$1
	shift
	cd "$checkout" || die 'Could not enter the Beacon release clone.'
	[ -d .git ] && [ "$(git symbolic-ref --quiet HEAD 2>/dev/null)" = refs/heads/release ] ||
		clone_needed 'The checkout installer must be run from a clone on the release branch.'
	canonical=https://github.com/CrossTerra/beacon
	# Check both the stored URL and the effective URL (Git can rewrite it).
	[ "$(git config --get-all remote.origin.url)" = "$canonical" ] &&
		[ "$(git remote get-url --all origin 2>/dev/null)" = "$canonical" ] ||
		clone_needed "The release clone's origin must be exactly $canonical."
	check_clean_checkout
	before=$(git rev-parse --verify 'HEAD^{commit}') || die 'Could not identify the local release commit.'
	if [ "${BEACON_RELEASE_REEXEC+x}" = x ]; then
		[ "$before" = "$BEACON_RELEASE_REEXEC" ] &&
			[ "$(git rev-parse --verify 'FETCH_HEAD^{commit}')" = "$before" ] ||
			die 'Beacon release update changed during restart. Unset BEACON_RELEASE_REEXEC and run the installer again.'
		unset BEACON_RELEASE_REEXEC
		return
	fi
	# Name the branch explicitly so Git cannot substitute a tag named release.
	git fetch origin refs/heads/release || die 'Could not fetch the release branch from origin. No install was attempted.'
	fetched=$(git rev-parse --verify 'FETCH_HEAD^{commit}') || die 'Could not identify the fetched release commit.'
	check_clean_checkout
	git merge --ff-only --no-overwrite-ignore "$fetched" ||
		clone_needed 'Could not fast-forward to the fetched release. Keep your existing checkout.'
	# Git also reports success when the local branch is already ahead; never install from that tip.
	[ "$(git rev-parse --verify HEAD)" = "$fetched" ] ||
		clone_needed 'The local release branch is ahead of the fetched release. Keep your existing checkout.'
	if [ "$before" != "$fetched" ]; then
		[ -f scripts/install-release.sh ] && [ ! -L scripts/install-release.sh ] || die 'The updated release has no regular installer script.'
		export BEACON_RELEASE_REEXEC="$fetched"
		exec sh ./scripts/install-release.sh "$@"
	fi
}

check_clean_checkout() {
	status=$(git status --porcelain --untracked-files=all) || die 'Could not check whether the release clone is clean.'
	[ -z "$status" ] || die 'The Beacon release clone is dirty. Move aside local changes and untracked files, or use a fresh release clone.'
}

os=$(uname -s)
machine=$(uname -m)
case "$os:$machine" in
	Darwin:arm64) asset=beacon-darwin-arm64; digest='@DARWIN_ARM64_SHA@' ;;
	Darwin:x86_64) asset=beacon-darwin-amd64; digest='@DARWIN_AMD64_SHA@' ;;
	Linux:aarch64|Linux:arm64) asset=beacon-linux-arm64; digest='@LINUX_ARM64_SHA@' ;;
	Linux:x86_64) asset=beacon-linux-amd64; digest='@LINUX_AMD64_SHA@' ;;
	*) die "Unsupported Beacon platform: $os/$machine." ;;
esac
if ! printf '%s\n' "$tag" | LC_ALL=C grep -Eq '^v0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-pilot\.(0|[1-9][0-9]*)$' ||
	! is_hex "$commit" 40 || ! is_hex "$helper_sha" 64 || ! is_hex "$digest" 64; then
	clone_needed 'This installer has no valid pilot release pins.'
fi
[ "$(id -u)" != 0 ] || die 'Run as your login user, not root.'

# The commit-pinned one-liner downloads a standalone file and never uses Git.
# Locate a checkout by the script's path, not the caller's working directory.
if [ "${0##*/}" = install-release.sh ]; then
	script_dir=$(CDPATH='' cd -P "$(dirname -- "$0")" && pwd -P) || die 'Could not locate the Beacon installer.'
	case "$script_dir" in
		*/scripts) update_checkout "${script_dir%/scripts}" "$@" ;;
	esac
fi

umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/beacon-release.XXXXXXXX")
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
fetch_checked() {
	url=$1 file=$2 expected=$3 timeout=$4
	curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time "$timeout" -o "$file" "$url" ||
		die "Download failed: $url"
	if command -v sha256sum >/dev/null 2>&1; then
		actual=$(sha256sum < "$file") || die 'Could not compute SHA-256.'
	else
		actual=$(shasum -a 256 < "$file") || die 'Could not compute SHA-256.'
	fi
	[ "${actual%% *}" = "$expected" ] || die "SHA-256 mismatch: $url"
}

helper_url="https://raw.githubusercontent.com/CrossTerra/beacon/$commit/scripts/install.sh"
case "${1:-}" in
	--reissue-code|--uninstall)
		[ "$#" -eq 1 ] || die "$1 takes no other options."
		fetch_checked "$helper_url" "$work/install.sh" "$helper_sha" 300
		bash "$work/install.sh" --release-maintenance "$1"
		exit
		;;
esac
fetch_checked "https://github.com/CrossTerra/beacon/releases/download/$tag/$asset" "$work/beacon" "$digest" 600
fetch_checked "$helper_url" "$work/install.sh" "$helper_sha" 300
bash "$work/install.sh" --verified-release "$tag" "$commit" "$work/beacon" "$digest" "$@"
