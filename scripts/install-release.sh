#!/bin/sh
# CI renders these pins from the tagged build. The unrendered template refuses to install.
set -eu
tag='v0.1.0-pilot.20'
commit='4033e1981dded95b4c424943282ba0b405340535'
helper_sha='642efd48048680e055931030caed22b7c757c12f91b79646e2891d607dd4093e'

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
	cd "$checkout" || die 'install_release_checkout_unavailable: Could not enter the Beacon release clone.'
	# Inspect and update this clone, not a repository, worktree, index or object store inherited from the caller.
	unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_IMPLICIT_WORK_TREE \
		GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_NAMESPACE GIT_GRAFT_FILE \
		GIT_REPLACE_REF_BASE GIT_SHALLOW_FILE GIT_PREFIX GIT_CEILING_DIRECTORIES GIT_DISCOVERY_ACROSS_FILESYSTEM \
		GIT_CONFIG GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
	# Read only the clone's own configuration. A common global or system rewrite such as
	# url.ssh://git@github.com/.insteadOf https://github.com/ must not redirect or block the update.
	export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
	[ -d .git ] && [ "$(git symbolic-ref --quiet HEAD 2>/dev/null)" = refs/heads/release ] ||
		clone_needed 'install_release_branch_required: The checkout installer must be run from a clone on the release branch.'
	canonical=https://github.com/CrossTerra/beacon
	# Preserve the final newline so a second, empty URL is also refused.
	expected_origin=$(printf '%s\n.' "$canonical")
	if ! stored_origin=$(git config --get-all remote.origin.url && printf '.') ||
		[ "$stored_origin" != "$expected_origin" ]; then
		clone_needed "install_release_wrong_origin: The release clone's origin must be exactly $canonical."
	fi
	effective_origin=$(git remote get-url --all origin 2>/dev/null && printf '.') ||
		die 'install_release_origin_unavailable: Could not resolve the origin URL for the release clone.'
	[ "$effective_origin" = "$expected_origin" ] ||
		die "install_release_origin_rewritten: A Git url.<base>.insteadOf rule in the release clone's own configuration rewrites its origin. Remove or narrow that rewrite for $canonical, then retry."
	check_clean_checkout
	before=$(git rev-parse --verify 'HEAD^{commit}') || die 'install_release_revision_unavailable: Could not identify the local release commit.'
	if [ "${BEACON_RELEASE_REEXEC+x}" = x ]; then
		[ "$before" = "$BEACON_RELEASE_REEXEC" ] &&
			[ "$(git rev-parse --verify 'FETCH_HEAD^{commit}')" = "$before" ] ||
			die 'install_release_reexec_changed: Beacon release update changed during restart. Unset BEACON_RELEASE_REEXEC and run the installer again.'
		unset BEACON_RELEASE_REEXEC
		return
	fi
	# Name the branch explicitly so Git cannot substitute a tag named release.
	git fetch origin refs/heads/release || die 'install_release_fetch_failed: Could not fetch the release branch from origin. No install was attempted.'
	fetched=$(git rev-parse --verify 'FETCH_HEAD^{commit}') || die 'install_release_revision_unavailable: Could not identify the fetched release commit.'
	entry=$(git ls-tree "$fetched" -- scripts/install-release.sh) || die 'install_release_inspection_failed: Could not inspect the fetched installer.'
	case "$entry" in
		100644\ blob\ *|100755\ blob\ *) ;;
		*) die 'install_release_installer_not_regular: The fetched release must have a regular scripts/install-release.sh file, not a symlink. The checkout was not advanced.' ;;
	esac
	check_clean_checkout
	git merge --ff-only --no-overwrite-ignore "$fetched" ||
		clone_needed 'install_release_not_fast_forward: Could not fast-forward to the fetched release. Keep your existing checkout.'
	# Git also reports success when the local branch is already ahead; never install from that tip.
	[ "$(git rev-parse --verify HEAD)" = "$fetched" ] ||
		clone_needed 'install_release_local_ahead: The local release branch is ahead of the fetched release. Keep your existing checkout.'
	if [ "$before" != "$fetched" ]; then
		[ -f scripts/install-release.sh ] && [ ! -L scripts/install-release.sh ] ||
			die 'install_release_installer_not_regular: The updated checkout has no regular scripts/install-release.sh file. Do not run it through a symlink.'
		export BEACON_RELEASE_REEXEC="$fetched"
		exec sh ./scripts/install-release.sh "$@"
	fi
}

check_clean_checkout() {
	status=$(git status --porcelain --untracked-files=all) || die 'install_release_inspection_failed: Could not check whether the release clone is clean.'
	[ -z "$status" ] || die 'install_release_dirty: The Beacon release clone is dirty. Move aside local changes and untracked files, or use a fresh release clone.'
}

update_if_checkout() {
	# The commit-pinned one-liner runs a standalone file and never uses Git.
	if [ "${0##*/}" = install-release.sh ]; then
		[ ! -L "$0" ] || die 'install_release_symlink: Refusing a symlinked installer. Run scripts/install-release.sh directly from the release clone.'
		script_dir=$(CDPATH='' cd -P "$(dirname -- "$0")" && pwd -P) || die 'install_release_checkout_unavailable: Could not locate the Beacon installer.'
		case "$script_dir" in
			*/scripts) update_checkout "${script_dir%/scripts}" "$@"; return ;;
		esac
	fi
	printf '%s\n' 'Release checkout update skipped: not running scripts/install-release.sh directly from a release clone. Using the pinned release.' >&2
}

os=$(uname -s)
machine=$(uname -m)
case "$os:$machine" in
	Darwin:arm64) asset=beacon-darwin-arm64; digest='7e41ef457c169da8821e85913936f850cfa5d9430b977a0ab47ef80cca3b99a5' ;;
	Darwin:x86_64) asset=beacon-darwin-amd64; digest='12b1927397bb77c6cf1ff8465dc0f7356226baf3d8cb1ecba27fe74268ba9b9b' ;;
	Linux:aarch64|Linux:arm64) asset=beacon-linux-arm64; digest='d01608e736c2aa01a51321532b6d15bc9cb958220996945c72b642e395bfadca' ;;
	Linux:x86_64) asset=beacon-linux-amd64; digest='15b130c79350d486b8dd7f73aa6f2cc9c910f9f09c196a3cfab342036ee2fe8d' ;;
	*) die "install_unsupported_platform: Unsupported Beacon platform: $os/$machine." ;;
esac
if ! printf '%s\n' "$tag" | LC_ALL=C grep -Eq '^v0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-pilot\.(0|[1-9][0-9]*)$' ||
	! is_hex "$commit" 40 || ! is_hex "$helper_sha" 64 || ! is_hex "$digest" 64; then
	clone_needed 'install_pins_invalid: This installer has no valid pilot release pins.'
fi
[ "$(id -u)" != 0 ] || die 'install_root_refused: Run as your login user, not root.'

update_if_checkout "$@"

umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/beacon-release.XXXXXXXX")
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
fetch_checked() {
	url=$1 file=$2 expected=$3 timeout=$4
	curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time "$timeout" -o "$file" "$url" ||
		die "install_download_failed: Download failed: $url"
	if command -v sha256sum >/dev/null 2>&1; then
		actual=$(sha256sum < "$file") || die 'install_checksum_unavailable: Could not compute SHA-256.'
	else
		actual=$(shasum -a 256 < "$file") || die 'install_checksum_unavailable: Could not compute SHA-256.'
	fi
	[ "${actual%% *}" = "$expected" ] || die "install_checksum_mismatch: SHA-256 mismatch: $url"
}

helper_url="https://raw.githubusercontent.com/CrossTerra/beacon/$commit/scripts/install.sh"
case "${1:-}" in
	--reissue-code|--uninstall)
		[ "$#" -eq 1 ] || die "install_invalid_options: $1 takes no other options."
		fetch_checked "$helper_url" "$work/install.sh" "$helper_sha" 300
		bash "$work/install.sh" --release-maintenance "$1"
		exit
		;;
esac
fetch_checked "https://github.com/CrossTerra/beacon/releases/download/$tag/$asset" "$work/beacon" "$digest" 600
fetch_checked "$helper_url" "$work/install.sh" "$helper_sha" 300
bash "$work/install.sh" --verified-release "$tag" "$commit" "$work/beacon" "$digest" "$@"
