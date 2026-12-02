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
	die 'install_pins_invalid: This installer has no valid pilot release pins. Use the command supplied for the pilot.'
fi
[ "$(id -u)" != 0 ] || die 'Run as your login user, not root.'

umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/beacon-release.XXXXXXXX")
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
fetch_checked() {
	url=$1 file=$2 expected=$3 timeout=$4
	curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time "$timeout" -o "$file" "$url" ||
		die "install_download_failed: Download failed: $url"
	if command -v sha256sum >/dev/null 2>&1; then
		actual=$(sha256sum < "$file") || die 'Could not compute SHA-256.'
	else
		actual=$(shasum -a 256 < "$file") || die 'Could not compute SHA-256.'
	fi
	[ "${actual%% *}" = "$expected" ] || die "install_checksum_mismatch: SHA-256 mismatch: $url"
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
