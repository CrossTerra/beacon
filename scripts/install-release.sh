#!/bin/sh
# CI renders these pins from the tagged build. The unrendered template refuses to install.
set -eu
tag='v0.1.0-pilot.2'
commit='09307758a55184631477b1fe8c65c18bbd2e0ca3'
helper_sha='12e8d442a64f509e80cf751b2cadb83265c6595fa8a26f7485b0d0e0f17b7cad'

die() { printf '%s\n' "$*" >&2; exit 1; }
is_hex() {
	case "$1" in *[!0123456789abcdef]*) return 1 ;; esac
	[ "${#1}" -eq "$2" ]
}

os=$(uname -s)
machine=$(uname -m)
case "$os:$machine" in
	Darwin:arm64) asset=beacon-darwin-arm64; digest='a3ef54442377b8f33f7c732113e10ae7f5b7b64ce5f43cfceda3e6035ed5cfd6' ;;
	Darwin:x86_64) asset=beacon-darwin-amd64; digest='25c7cb699597263452cd16291d8713eef85c1078803b5a982e9d7fe06ff7e918' ;;
	Linux:aarch64|Linux:arm64) asset=beacon-linux-arm64; digest='41c4356b457d490389a83256691d4d5290ee7815f8941bb7914b030d637a0b5e' ;;
	Linux:x86_64) asset=beacon-linux-amd64; digest='55fc971a233bf379489ca1a48a26191ad878fe2836da924752a411ab17afb985' ;;
	*) die "Unsupported Beacon platform: $os/$machine." ;;
esac
if ! printf '%s\n' "$tag" | LC_ALL=C grep -Eq '^v0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-pilot\.(0|[1-9][0-9]*)$' ||
	! is_hex "$commit" 40 || ! is_hex "$helper_sha" 64 || ! is_hex "$digest" 64; then
	die 'This installer has no valid pilot release pins. Use the command supplied for the pilot.'
fi
[ "$(id -u)" != 0 ] || die 'Run as your login user, not root.'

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
