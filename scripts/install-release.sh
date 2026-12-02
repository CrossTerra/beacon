#!/bin/sh
# CI renders these pins from the tagged build. The unrendered template refuses to install.
set -eu
tag='v0.1.0-pilot.1'
commit='102623ec55ef6ce490d2e3e6cfea9d63b355f1d6'
helper_sha='12e8d442a64f509e80cf751b2cadb83265c6595fa8a26f7485b0d0e0f17b7cad'

die() { printf '%s\n' "$*" >&2; exit 1; }
is_hex() {
	case "$1" in *[!0123456789abcdef]*) return 1 ;; esac
	[ "${#1}" -eq "$2" ]
}

os=$(uname -s)
machine=$(uname -m)
case "$os:$machine" in
	Darwin:arm64) asset=beacon-darwin-arm64; digest='05d73d7e4cda8fafd345307a9d4adbfea191718e843977df6714e9c85c24149a' ;;
	Darwin:x86_64) asset=beacon-darwin-amd64; digest='64b752312cf564279d3294dd2b4cd23d6c282d706fc2147a607b75c15f8f5cee' ;;
	Linux:aarch64|Linux:arm64) asset=beacon-linux-arm64; digest='b96715be2930302dba8bf44e0a70b40e7fa848841309e028425c421526e0d7e3' ;;
	Linux:x86_64) asset=beacon-linux-amd64; digest='4e078543d4313c5f210b137655e549a011b2f4e66fdf9ec855ad8a6912f53110' ;;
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
