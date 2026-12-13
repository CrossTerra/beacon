#!/bin/bash
# Exercise the installer transaction with temporary homes and fake managers. No live services or credentials.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
tmp=$(mktemp -d "${TMPDIR:-/tmp}/beacon-install-test.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
repo="$tmp/fixture"
mkdir -p "$repo/scripts"
cp scripts/install.sh "$repo/scripts/"
fixture_commit() { git -C "$repo" -c user.name=Fixture -c user.email=fixture@example.test -c commit.gpgsign=false commit -qm "$1" --allow-empty; }
git -C "$repo" init -q
git -C "$repo" add scripts
fixture_commit first
touch "$repo/untracked"
cat > "$repo/driver" <<'SH'
#!/bin/bash
source "${VERIFIED_HELPER:-${0%/*}/scripts/install.sh}"
[[ "$HOME" == "$FIXTURE"/home-* ]] || exit 99
export FIXTURE_DRIVER_PID=$$
uname() { if [[ $1 == '-s' ]]; then printf '%s\n' "$OS"; else echo arm64; fi; }
id() { echo "${FIXTURE_UID:-501}"; }
mkdir() {
	command mkdir "$@" || return
	# Interrupt only this fixture driver, after mkdir succeeded but before lock ownership is recorded.
	if [[ ${INTERRUPT_LOCK:-} == yes && "$1" == */.beacon-install.lock ]]; then kill -TERM "$$"; fi
}
check_unit() { grep -q 'serve' "$1"; }
# Use fixture diagnostics rather than probe any OpenCode on the host.
check_opencode() {
	case ${OPENCODE_RESULT:-supported} in
		supported) : ;;
		missing) printf 'OpenCode not found; install it yourself and sign in with /connect.\n' >&2 ;;
		failure) return 1 ;;
		*) return 99 ;;
	esac
}
swift_pgrep() { [[ -f "$HOME/swift-running" ]]; }
operator_terminal() {
	case ${NO_TERMINAL:-} in
		yes) return 1 ;;
		real) [[ -t 0 && -t 1 ]] ;;
		*) return 0 ;; # The driver captures a fixture code, never a real one.
	esac
}
if [[ ${INTERRUPT_PATH:-} == yes ]]; then
	# Interrupt the old profile prompt entry point if it ever returns to the success path.
	offer_path() { printf 'Add the line now? [y/N] '; kill -TERM "$$"; }
	read() { kill -TERM "$$"; } # Also catch a prompt implemented inline.
fi
fixture_pid=4242
pid_alive() {
	[[ "$1" == "$fixture_pid" && -f "$HOME/serve-pid" ]] || return 1
	echo 'pid still running' >> "$trace"
}
if [[ -n "${VERIFIED_HELPER:-}" ]]; then
	# The real release binary cannot see the fake manager's simulated instance lock.
	instance_free() { [[ ! -e "$HOME/instance-held" ]]; }
fi
fake_stop() {
	rm -f "$HOME/serve-running"
	echo "stop $1" >> "$trace"
	case ${SLOW_STOP:-} in
		yes) touch "$HOME/serve-loaded" "$HOME/serve-pid" "$HOME/instance-held" ;;
		stuck) touch "$HOME/instance-held" ;;
	esac
	if [[ ${ENROLL_DURING_STOP:-} == yes ]]; then touch "$state/passkeys.json"; fi
	if [[ ${INTERRUPT_RECOVERY_STOP:-} == yes ]]; then kill -TERM "$$"; fi # Only this fixture driver.
	if [[ ${STOP_EXIT:-0} != 0 ]]; then
		printf 'stop returned %s\n' "$STOP_EXIT" >> "$trace"
		printf '%s stop is already in progress\n' "$1" >&2
		return "$STOP_EXIT"
	fi
}
inspect_fails() {
	if [[ ${STOP_INSPECT:-} == transient && -f "$HOME/serve-loaded" ||
		${STOP_INSPECT:-} == persistent && ! -f "$HOME/serve-running" ]]; then
		echo 'manager inspection failed' >> "$trace"
		echo 'Operation now in progress' >&2
		return 0
	fi
	return 1
}
sleep() {
	if [[ ${SLOW_STOP:-} == stuck || ${STOP_INSPECT:-} == persistent || ${BROKEN_MANAGER:-} == yes ]]; then
		SECONDS=$((SECONDS + 61)) # Exercise the deadline without spending a minute in CI.
		return 0
	fi
	command sleep "$1"
	# The manager can forget the job before the PID exits, and its reaper drains last.
	if [[ -f "$HOME/serve-loaded" ]]; then
		rm "$HOME/serve-loaded"
		echo 'job unloaded' >> "$trace"
	elif [[ -f "$HOME/serve-pid" ]]; then
		rm "$HOME/serve-pid"
		echo 'pid exited' >> "$trace"
	elif [[ -f "$HOME/instance-held" ]]; then
		rm "$HOME/instance-held"
		echo 'lock released' >> "$trace"
	fi
}
log_start() {
	if [[ -e "$HOME/serve-loaded" || -e "$HOME/serve-pid" || -e "$HOME/instance-held" ]]; then
		echo 'started before shutdown finished' >&2
		return 99
	fi
	touch "$HOME/serve-running"
	"$bin" version | sed -n 's/^commit:    /start /p' >> "$trace"
}
macctl() {
	[[ ${BROKEN_MANAGER:-} != yes ]] || return 2
	case "$1 $2" in
		'print gui/501') return 0 ;;
		'print-disabled gui/501')
			echo 'disabled services = {'
			if [[ -f "$HOME/service-disabled" ]]; then echo '"dev.beacon.serve" => disabled'; else echo '"dev.beacon.serve" => enabled'; fi
			echo '}'; return 0 ;;
		'print gui/501/dev.beacon.serve')
			if inspect_fails; then return 36; fi
			if [[ -f "$HOME/serve-running" || -f "$HOME/serve-loaded" ]]; then
				local loaded_unit=$unit
				if [[ ${WRONG_SERVICE:-} == yes ]]; then loaded_unit+='.other'; fi
				printf 'gui/501/dev.beacon.serve = {\n\tpid = %s\n\tstate = running\n\tpath = %s\n\tprogram = %s\n\targuments = {\n\t\t%s\n\t\tserve\n\t\t--state-dir\n\t\t%s\n\t\t--config\n\t\t%s\n\t}\n}\n' \
					"$fixture_pid" "$loaded_unit" "$bin" "$bin" "$state" "$config"
				return 0
			fi ;;
		'print gui/501/dev.beacon.agent') if [[ -f "$HOME/legacy-gui" ]]; then return 0; fi ;;
		'print user/501/dev.beacon.agent') if [[ -f "$HOME/legacy-user" ]]; then return 0; fi ;;
		'bootout gui/501/dev.beacon.serve') fake_stop launchd; return "$?" ;;
		'enable gui/501/dev.beacon.serve') echo 'enable launchd' >> "$trace"; return 0 ;;
		'bootstrap gui/501')
			[[ "$3" == "$unit" && -f "$unit" ]] || return 99
			if [[ -f "$HOME/bootstrap-5" ]]; then
				rm "$HOME/bootstrap-5"
				echo 'bootstrap error 5' >> "$trace"
				echo 'Bootstrap failed: 5: Input/output error' >&2
				return 5
			fi
			log_start; return "$?" ;;
		*) return 99 ;;
	esac
	printf 'Could not find service "fixture"\n' >&2
	return 113
}
systemctl() {
	[[ "$1" == --user && ${BROKEN_MANAGER:-} != yes ]] || return 2
	case "$2" in
		show)
			if inspect_fails; then return 1; fi
			if [[ -f "$unit" ]]; then echo LoadState=loaded; else echo LoadState=not-found; fi
			local loaded_unit=$unit
			if [[ ${WRONG_SERVICE:-} == yes ]]; then loaded_unit+='.other'; fi
			printf 'FragmentPath=%s\nDropInPaths=\nNeedDaemonReload=no\n' "$loaded_unit"
			if [[ -f "$HOME/serve-running" ]]; then
				printf 'ActiveState=active\nMainPID=%s\n' "$fixture_pid"
			elif [[ -f "$HOME/serve-loaded" ]]; then
				printf 'ActiveState=deactivating\nMainPID=%s\n' "$fixture_pid"
			else
				printf 'ActiveState=inactive\nMainPID=0\n'
			fi ;;
		stop) [[ "$3" == beacon.service || "$3 $4" == '--no-block beacon.service' ]] || return 99; fake_stop systemd ;;
		start) [[ "$3 $4" == '--no-block beacon.service' ]] || return 99; log_start ;;
		is-enabled)
			if [[ -f "$HOME/service-disabled" ]]; then echo disabled; return 1; fi
			echo enabled ;;
		enable) [[ "$3" == --now && "$4" == beacon.service && -f "$unit" ]] || return 99
			echo 'enable systemd' >> "$trace"
			mkdir -p "${unit%/*}/default.target.wants"
			ln -sfn ../beacon.service "${unit%/*}/default.target.wants/beacon.service"
			log_start ;;
		disable) [[ "$3" == beacon.service && -f "$unit" ]] || return 99
			rm -f "${unit%/*}/default.target.wants/beacon.service" ;;
		daemon-reload) ;;
		*) return 99 ;;
	esac
}
wait_ready() {
	[[ -z $(/usr/bin/printenv recovery_code || :) ]] || return 99
	echo health >> "$trace"
	if [[ ${BAD_RESTART:-} == yes && $(grep -c '^health$' "$trace") == 2 ]]; then return 1; fi
	if [[ ${BAD_HEALTH:-} == yes ]]; then
		if [[ "$OS" == Darwin ]]; then touch "$HOME/bootstrap-5"; fi
		return 1
	fi
}
build_beacon() {
	[[ ! -e "$1/untracked" && -f "$1/scripts/install.sh" ]] || return 99
	printf 'build %s\n' "$2" >> "$trace"
	cat > "$3" <<EOF
#!/bin/bash
set -euo pipefail
if [[ \$1 == version ]]; then echo 'beacon dev'; echo "commit:    $2"; exit; fi
if [[ \$1 == migrate-swift ]]; then
	[[ -f "\$3/app/journal.sqlite" ]]
	[[ ! -e "\$HOME/Applications/Beacon.app/Contents/MacOS/Beacon" && ! -e "\$HOME/Library/LaunchAgents/dev.beacon.agent.plist" ]]
	if [[ -d "\$3/swift-archive" ]]; then
		echo verify >> "\$trace"
	else
		mkdir "\$3/swift-archive"
		echo archive >> "\$trace"
		echo 'Archived jrn_fixture. No Swift actions will be replayed.'
	fi
	exit
fi
[[ \$1 == setup && \$2 == --state-dir ]]
if [[ \$4 == --show-origin ]]; then sed -nE 's/^  "origin": "([a-z0-9.:/-]+)",?$/\1/p' "\$3/settings.json"; exit; fi
if [[ \$4 == --check-stopped ]]; then
	if [[ -e "\$HOME/serve-loaded" || -e "\$HOME/serve-pid" ]]; then echo 'checked lock too early' >> "\$trace"; fi
	if [[ -e "\$HOME/instance-held" ]]; then
		echo 'lock still held' >> "\$trace"
		echo 'beacon: another process holds the approval instance lock' >&2
		exit 1
	fi
	exit
fi
if [[ \$4 == --registration-status ]]; then
	if [[ -e "\$3/passkeys.json" ]]; then echo enrolled; else echo needed; fi
	exit
fi
if [[ \$4 == --check-reissue-code || \$4 == --reissue-code ]]; then
	[[ \$# == 4 && -f "\$3/settings.json" ]]
	if [[ \$4 == --reissue-code ]]; then
		echo 'offline issue' >> "\$trace"
		[[ ! -e "\$HOME/serve-running" && ! -e "\$HOME/instance-held" && ! -e "\$HOME/serve-pid" && ! -e "\$HOME/serve-loaded" ]]
	fi
	if [[ -f "\$3/passkeys.json" ]]; then echo 'beacon: a passkey is already registered' >&2; exit 1; fi
	if [[ \$4 == --reissue-code ]]; then
		if [[ \${ISSUE_FAIL:-} == yes ]]; then echo 'fixture issuance failed' >&2; exit 1; fi
		if [[ \${INTERRUPT_ISSUE:-} == yes ]]; then kill -TERM "\$FIXTURE_DRIVER_PID"; exit 1; fi
		echo 'fixture-only code hash' > "\$3/setup-code.json"
		echo 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
	fi
	exit
fi
[[ \$4 == --origin ]]
printf 'setup %s\n' "\$5" >> "\$trace"
mkdir -p "\$3"
origin=http://localhost:7317
[[ \$5 == localhost ]] || origin=https://fixture.tail.ts.net
printf '{\n  "origin": "%s"\n}\n' "\$origin" > "\$3/settings.json"
if [[ \${SWIFT_RELAUNCH:-} == yes ]]; then touch "\$HOME/swift-running"; fi
EOF
	chmod 755 "$3"
}
main "$@"
SH

export FIXTURE=$tmp TMPDIR=$tmp
unset BEACON_CONFIG XDG_STATE_HOME XDG_CONFIG_HOME
# Resolve the existing Go caches before any fixture switches HOME.
GOMODCACHE=$(go env GOMODCACHE)
GOCACHE=$(go env GOCACHE)
export GOMODCACHE GOCACHE

test_toolchain() {
	# macOS's default TMPDIR ends in a slash. Exercise the equivalent path
	# even when the fixture runner's TMPDIR does not have a trailing slash.
	local tools="$tmp/tools" src="$tmp//go-src" target="$tmp/go-beacon" output="$tmp/go.out"
	mkdir -p "$tools" "$src"
	cat > "$tools/go" <<'SH'
#!/bin/bash
set -euo pipefail
case "$1" in
	env)
		[[ $# == 2 && "$2" == GOVERSION ]] || exit 99
		case "$GOTOOLCHAIN" in
			local) echo "$FAKE_GO_VERSION" ;;
			go1.24.3)
				if [[ ${GOPROXY:-} == off && "$FAKE_GO_VERSION" != go1.24.3 ]]; then
					echo 'fixture toolchain download failure' >&2
					exit 1
				fi
				echo go1.24.3 ;;
			*) exit 99 ;;
		esac ;;
	list)
		[[ . -ef "$FAKE_GO_SRC" && "$GOTOOLCHAIN:$CGO_ENABLED:$GOFLAGS:$GOOS:$GOARCH" == go1.24.3:0::: ]] || exit 99
		[[ $# == 3 && "$2:$3" == '-deps:./cmd/beacon' ]] || exit 99
		if [[ ${FAIL_DEPENDENCY_LIST:-} == yes ]]; then
			echo 'fixture: could not load package graph' >&2
			exit 1
		fi
		printf '%s\n' github.com/CrossTerra/beacon/cmd/beacon
		touch "$FAKE_GO_SRC/listed" ;;
	build)
		[[ . -ef "$FAKE_GO_SRC" && "$GOTOOLCHAIN:$CGO_ENABLED:$GOFLAGS:$GOOS:$GOARCH" == go1.24.3:0::: ]] || exit 99
		[[ $# == 8 && "$2:$3:$4:$5:$6:$8" == '-trimpath:-buildvcs=false:-ldflags:-X github.com/CrossTerra/beacon/internal/buildinfo.commit=fixture:-o:./cmd/beacon' ]] || exit 99
		[[ -f "$FAKE_GO_SRC/listed" ]] || exit 99
		rm "$FAKE_GO_SRC/listed"
		touch "$7" ;;
	*) exit 99 ;;
esac
SH
	chmod +x "$tools/go"
	# shellcheck disable=SC2016 # these are the inner bash's positional arguments
	local run='source "$1"; build_beacon "$2" fixture "$3"'
	local version
	for version in go1.21.0 go1.24.3 go1.27.1; do
		PATH="$tools:$PATH" FAKE_GO_VERSION=$version FAKE_GO_SRC=$src GOPROXY=fixture \
			/bin/bash -u -c "$run" fixture "$repo/scripts/install.sh" "$src" "$target"
		[[ -f "$target" ]]
		rm "$target"
	done
	if PATH="$tools:$PATH" FAKE_GO_VERSION=go1.20.14 FAKE_GO_SRC=$src \
		/bin/bash -u -c "$run" fixture "$repo/scripts/install.sh" "$src" "$target" >"$output" 2>&1; then return 1; fi
	grep -Fq 'Put Go 1.21 or newer on PATH' "$output"
	if PATH="$tools:$PATH" FAKE_GO_VERSION=go1.27.1 FAKE_GO_SRC=$src GOPROXY=off \
		/bin/bash -u -c "$run" fixture "$repo/scripts/install.sh" "$src" "$target" >"$output" 2>&1; then return 1; fi
	grep -Fq 'install Go 1.24.3 from https://go.dev/dl/' "$output"
	[[ $(wc -l < "$output") -eq 1 && ! -e "$target" ]]
	if PATH="$tools:$PATH" FAKE_GO_VERSION=go1.24.3 FAKE_GO_SRC=$src FAIL_DEPENDENCY_LIST=yes \
		GOMODCACHE="$tmp/module cache" GOPATH="$tmp/go path" \
		/bin/bash -u -c "$run" fixture "$repo/scripts/install.sh" "$src" "$target" >"$output" 2>&1; then return 1; fi
	grep -Fxq 'fixture: could not load package graph' "$output"
	grep -Fq 'go list -deps ./cmd/beacon exited 1' "$output"
	grep -Fxq "$(printf 'Go environment overrides: GOOS=%q GOARCH=%q GOFLAGS=%q GOTOOLCHAIN=%q GOMODCACHE=%q GOPATH=%q' \
		'' '' '' go1.24.3 "$tmp/module cache" "$tmp/go path")" "$output"
	grep -Fxq 'release dependency check: could not list Beacon dependencies' "$output"
	[[ ! -e "$target" ]]
}

test_release_dependencies() {
	# Use the actual Go package graph. The same source must build on the
	# other target but fail before writing a binary on the importing target.
	local src="$tmp/release-deps" out="$tmp/release-deps.out" os arch
	# shellcheck disable=SC2016 # these are the inner bash's positional arguments
	local run='source "$1"; build_beacon "$2" fixture "$2/beacon-$3-$4" v0.0.0-pilot.1 "$3" "$4"'
	mkdir -p "$src/cmd/beacon" "$src/internal/testfixture/webauthntest"
	printf 'module github.com/CrossTerra/beacon\n\ngo 1.24.3\n' > "$src/go.mod"
	printf 'package main\nfunc main() {}\n' > "$src/cmd/beacon/main.go"
	printf 'package webauthntest\n' > "$src/internal/testfixture/webauthntest/helper.go"
	cat > "$src/cmd/beacon/fixture_linux_arm64.go" <<'GO'
package main
import _ "github.com/CrossTerra/beacon/internal/testfixture/webauthntest"
GO
	GOPROXY=off GOSUMDB=off GOWORK=off /bin/bash -c "$run" fixture "$repo/scripts/install.sh" "$src" linux amd64
	[[ -f "$src/beacon-linux-amd64" ]]
	if GOPROXY=off GOSUMDB=off GOWORK=off /bin/bash -c "$run" fixture "$repo/scripts/install.sh" "$src" linux arm64 >"$out" 2>&1; then return 1; fi
	grep -Fxq 'release dependency check: Beacon imports test fixtures' "$out"
	[[ ! -e "$src/beacon-linux-arm64" ]]
	mv "$src/cmd/beacon/fixture_linux_arm64.go" "$src/cmd/beacon/fixture.go"
	rm "$src/beacon-linux-amd64"
	for os in darwin linux; do
		for arch in arm64 amd64; do
			if GOPROXY=off GOSUMDB=off GOWORK=off /bin/bash -c "$run" fixture "$repo/scripts/install.sh" "$src" "$os" "$arch" >"$out" 2>&1; then return 1; fi
			grep -Fxq 'release dependency check: Beacon imports test fixtures' "$out"
			[[ ! -e "$src/beacon-$os-$arch" ]]
		done
	done
	echo 'ok release dependency check uses the target package graph'
}

test_install() {
	export OS=$1 HOME="$tmp/home-$1" trace="$tmp/$1.trace"
	local state unit initial now bin before f stop_exit=1 output="$tmp/$1.out"
	mkdir "$HOME"
	bin="$HOME/.local/bin/beacon"
	if [[ "$OS" == Darwin ]]; then
		stop_exit=36
		state="$HOME/Library/Application Support/beacon"
		unit="$HOME/Library/LaunchAgents/dev.beacon.serve.plist"
	else
		state="$HOME/.local/state/beacon"
		unit="$HOME/.config/systemd/user/beacon.service"
	fi
	initial=$(git -C "$repo" rev-parse HEAD)
	/bin/bash "$repo/driver" --origin tailscale
	grep -Fxq "start $initial" "$trace"
	grep -Fq "$bin" "$unit"
	if [[ "$OS" == Darwin ]]; then grep -Fq 'dev.beacon.serve' "$unit"; else grep -Fxq 'KillMode=control-group' "$unit"; fi
	for f in journal.log passkeys.json unattended.kdbx unattended.keyx write-vault.json; do
		printf 'keep %s\n' "$f" > "$state/$f"
	done
	fixture_commit "$OS-upgrade"
	now=$(git -C "$repo" rev-parse HEAD)
	SLOW_STOP=yes STOP_EXIT=$stop_exit STOP_INSPECT=transient /bin/bash "$repo/driver" >"$output" 2>&1 || { cat "$output" >&2; return 1; }
	grep -Fxq "start $now" "$trace"
	grep -Fq 'Waiting for Beacon to finish stopping' "$output"
	grep -Fxq "stop returned $stop_exit" "$trace"
	grep -Fxq 'manager inspection failed' "$trace"
	if grep -Eq 'another process holds|already in progress|Could not inspect' "$output" ||
		grep -q 'checked lock too early' "$trace"; then return 1; fi
	[[ $(grep -c '^pid still running$' "$trace") == 1 && $(grep -c '^lock still held$' "$trace") == 1 ]]
	[[ $(grep -c '^setup ' "$trace") == 1 ]]
	before=$(cat "$trace")
	if /bin/bash "$repo/driver" --origin localhost; then return 1; fi
	[[ $(cat "$trace") == "$before" ]]
	printf '\n# tracked edit\n' >> "$repo/scripts/install.sh"
	if /bin/bash "$repo/driver"; then return 1; fi
	[[ $(cat "$trace") == "$before" ]]
	git -C "$repo" show "$now:scripts/install.sh" > "$repo/scripts/install.sh"
	fixture_commit "$OS-fail"
	if SLOW_STOP=yes STOP_EXIT=$stop_exit STOP_INSPECT=transient BAD_HEALTH=yes /bin/bash "$repo/driver" >"$output" 2>&1; then return 1; fi
	"$bin" version | grep -Fq "$now"
	[[ $(tail -1 "$trace") == "start $now" ]]
	[[ $(grep -c '^pid still running$' "$trace") == 3 && $(grep -c '^lock still held$' "$trace") == 3 ]]
	[[ $(grep -c '^manager inspection failed$' "$trace") == 3 ]]
	if [[ "$OS" == Darwin ]]; then
		[[ $(grep -c '^bootstrap error 5$' "$trace") == 1 ]]
		grep -Fq 'launchd bootstrap returned error 5; retrying' "$output"
	fi
	rm "$unit" # manager still owns the live job
	if BROKEN_MANAGER=yes /bin/bash "$repo/driver" --uninstall >"$output" 2>&1; then return 1; fi
	grep -Fq 'Timed out after 60 seconds waiting for Beacon to stop' "$output"
	[[ -f "$bin" && -f "$HOME/serve-running" ]]
	/bin/bash "$repo/driver" --uninstall
	[[ ! -e "$HOME/serve-running" && ! -L "${unit%/*}/default.target.wants/beacon.service" ]]
	/bin/bash "$repo/driver" --uninstall
	[[ ! -e "$unit" && ! -e "$bin" ]]
	printf 'another binary\n' > "$bin"
	/bin/bash "$repo/driver" --uninstall
	grep -Fxq 'another binary' "$bin"
	for f in journal.log passkeys.json unattended.kdbx unattended.keyx write-vault.json; do
		grep -Fxq "keep $f" "$state/$f"
	done
	[[ $(grep -c '^setup ' "$trace") == 1 ]]
}

test_stop_timeout() {
	local slow=$1 inspect=$2 reason=$3 name="stop-timeout-$2"
	export OS=Darwin HOME="$tmp/home-$name" trace="$tmp/$name.trace"
	local initial bin="$HOME/.local/bin/beacon" output="$tmp/$name.out"
	mkdir "$HOME"
	initial=$(git -C "$repo" rev-parse HEAD)
	/bin/bash "$repo/driver" --origin localhost
	fixture_commit "$name"
	if SLOW_STOP=$slow STOP_INSPECT=$inspect /bin/bash "$repo/driver" >"$output" 2>&1; then return 1; fi
	grep -Fq "Timed out after 60 seconds waiting for Beacon to stop: $reason." "$output"
	"$bin" version | grep -Fq "$initial"
	[[ $(grep -c '^start ' "$trace") == 2 && ! -e "${bin%/*}/.beacon-install.lock" ]]
	rm -f "$HOME/instance-held"
	/bin/bash "$repo/driver" --uninstall
}

test_checkout_terminal() {
	export OS=Darwin HOME="$tmp/home-checkout-no-terminal" trace="$tmp/checkout-no-terminal.trace"
	local output="$tmp/checkout-terminal.out" status=0
	mkdir "$HOME"
	NO_TERMINAL=real /bin/bash "$repo/driver" --origin localhost < /dev/null > "$output" 2>&1 || status=$?
	[[ "$status" == 2 && -x "$HOME/.local/bin/beacon" && -e "$HOME/serve-running" ]]
	[[ ! -e "$HOME/Library/Application Support/beacon/setup-code.json" && $(grep -c '^start ' "$trace") == 1 ]]
	grep -Fq 'Beacon was installed; run ./scripts/install.sh --reissue-code directly in Terminal' "$output"
	if grep -Eq 'passkeys/new|^[A-Za-z0-9_-]{43}$' "$output"; then exit 1; fi

	export HOME="$tmp/home-checkout-issue-failure" trace="$tmp/checkout-issue-failure.trace"
	mkdir "$HOME"
	status=0
	ISSUE_FAIL=yes /bin/bash "$repo/driver" --origin localhost > "$output" 2>&1 || status=$?
	[[ "$status" == 2 && -x "$HOME/.local/bin/beacon" && -e "$HOME/serve-running" ]]
	[[ $(grep -c '^start ' "$trace") == 2 ]]
	grep -Fq 'Beacon was installed; run ./scripts/install.sh --reissue-code directly in Terminal' "$output"
	if grep -Eq 'passkeys/new|^[A-Za-z0-9_-]{43}$' "$output"; then exit 1; fi

	export HOME="$tmp/home-checkout-no-path-prompt" trace="$tmp/checkout-no-path-prompt.trace"
	mkdir "$HOME"
	[[ ":$PATH:" != *":$HOME/.local/bin:"* ]]
	INTERRUPT_PATH=yes /bin/bash "$repo/driver" --origin localhost > "$output" 2>&1
	[[ -x "$HOME/.local/bin/beacon" && -e "$HOME/serve-running" && ! -e "$HOME/.zprofile" ]]
	if grep -Fq 'Add the line now?' "$output"; then exit 1; fi
	grep -Fq 'http://localhost:7317/passkeys/new' "$output"
	tail -n 1 "$output" | grep -Exq '[A-Za-z0-9_-]{43}'

	FIXTURE_UID=0 /bin/bash "$repo/driver" --origin localhost > "$output" 2>&1 && exit 1
	grep -Fq 'not root' "$output"
	if grep -Fq 'run the same install line again' "$output"; then exit 1; fi
	echo 'ok checkout non-interactive install and no interruptible profile prompt'
}

test_opencode_preflight() {
	export OS=Darwin HOME="$tmp/home-opencode" trace="$tmp/opencode.trace"
	local output="$tmp/opencode.out"
	mkdir "$HOME"
	OPENCODE_RESULT=missing /bin/bash "$repo/driver" --origin localhost > "$output" 2>&1
	grep -Fxq 'OpenCode not found; install it yourself and sign in with /connect.' "$output"
	[[ -x "$HOME/.local/bin/beacon" && -e "$HOME/serve-running" ]]
	tail -n 1 "$output" | grep -Exq '[A-Za-z0-9_-]{43}'
	OPENCODE_RESULT=failure /bin/bash "$repo/driver" > "$output" 2>&1
	[[ -x "$HOME/.local/bin/beacon" && -e "$HOME/serve-running" ]]
	echo 'ok OpenCode preflight is advisory'
}

test_reissue() {
	export OS=$1 HOME="$tmp/home-reissue-$1" trace="$tmp/reissue-$1.trace"
	local bin="$HOME/.local/bin/beacon" state unit before flags stdout="$tmp/reissue-$1.out" stderr="$tmp/reissue-$1.err"
	local fixture_code=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
	mkdir "$HOME"
	if /bin/bash "$repo/driver" --reissue-code >"$stdout" 2>"$stderr"; then return 1; fi
	[[ ! -e "$HOME/.local" && ! -s "$stdout" ]]
	/bin/bash "$repo/driver" --origin localhost > /dev/null
	if [[ "$OS" == Darwin ]]; then
		state="$HOME/Library/Application Support/beacon"
		unit="$HOME/Library/LaunchAgents/dev.beacon.serve.plist"
	else
		state="$HOME/.local/state/beacon"
		unit="$HOME/.config/systemd/user/beacon.service"
	fi
	local receipt="${bin%/*}/.beacon-installed.sha256" lock="${bin%/*}/.beacon-install.lock" name
	before=$(cat "$trace")
	mkdir "$tmp/reissue-$OS-before"
	for name in "$bin" "$unit" "$receipt" "$state/settings.json"; do cp "$name" "$tmp/reissue-$OS-before/"; done

	touch "$state/passkeys.json"
	if /bin/bash "$repo/driver" --reissue-code >"$stdout" 2>"$stderr"; then return 1; fi
	grep -Fq 'a passkey is already registered' "$stderr"
	[[ $(cat "$trace") == "$before" && ! -s "$stdout" && ! -e "$lock" && -e "$HOME/serve-running" ]]
	rm "$state/passkeys.json"
	for flags in NO_TERMINAL WRONG_SERVICE; do
		if env "$flags=yes" /bin/bash "$repo/driver" --reissue-code >"$stdout" 2>"$stderr"; then return 1; fi
		[[ $(cat "$trace") == "$before" && ! -s "$stdout" && ! -e "$lock" && -e "$HOME/serve-running" ]]
	done
	printf '\n# modified service\n' >> "$unit"
	if /bin/bash "$repo/driver" --reissue-code >"$stdout" 2>"$stderr"; then return 1; fi
	[[ $(cat "$trace") == "$before" && ! -s "$stdout" && ! -e "$lock" ]]
	cp "$tmp/reissue-$OS-before/${unit##*/}" "$unit"

	# The trap restores the running service on a failed issuance, an enrollment that wins the race,
	# and a signal during either the stop or the offline command.
	local starts=2 slow
	for flags in ISSUE_FAIL ENROLL_DURING_STOP INTERRUPT_RECOVERY_STOP INTERRUPT_ISSUE; do
		slow=''
		if [[ "$flags" == INTERRUPT_RECOVERY_STOP ]]; then slow=yes; fi
		if SLOW_STOP=$slow env "$flags=yes" /bin/bash "$repo/driver" --reissue-code >"$stdout" 2>"$stderr"; then return 1; fi
		starts=$((starts + 1))
		if [[ $(grep -c '^start ' "$trace") != "$starts" || -s "$stdout" || -e "$lock" || ! -e "$HOME/serve-running" ]]; then
			cat "$stderr" >&2
			return 1
		fi
		rm -f "$state/passkeys.json"
	done
	[[ $(grep -c '^offline issue$' "$trace") == 4 ]] # Includes first install; interrupted stop must not issue.
	# Even with shell tracing and an exported variable of the same name, the code goes only to the terminal.
	if [[ "$OS" == Darwin ]]; then touch "$HOME/bootstrap-5"; fi
	recovery_code=placeholder /bin/bash -ux "$repo/driver" --reissue-code >"$stdout" 2>"$stderr"
	[[ $(<"$stdout") == "$fixture_code" && $(grep -c '^start ' "$trace") == 7 ]]
	if [[ "$OS" == Darwin ]]; then grep -Fxq 'bootstrap error 5' "$trace"; fi
	if grep -Fq "$fixture_code" "$stderr" "$trace"; then return 1; fi

	touch "$HOME/service-disabled"
	before=$(cat "$trace")
	if /bin/bash "$repo/driver" --reissue-code >"$stdout" 2>"$stderr"; then return 1; fi
	[[ ! -s "$stdout" && $(cat "$trace") == "$before" && -e "$HOME/serve-running" ]]
	rm "$HOME/serve-running"
	/bin/bash "$repo/driver" --reissue-code >"$stdout" 2>"$stderr"
	[[ $(<"$stdout") == "$fixture_code" && ! -e "$HOME/serve-running" && -e "$HOME/service-disabled" ]]
	grep -Fq 'remains stopped' "$stderr"
	[[ $(grep -c '^start ' "$trace") == 7 && $(grep -c '^enable ' "$trace") == 1 && $(grep -c '^build ' "$trace") == 1 ]]
	[[ $(grep -c '^setup ' "$trace") == 1 && ! -e "$lock" ]]
	for name in "$bin" "$unit" "$receipt" "$state/settings.json"; do cmp -s "$name" "$tmp/reissue-$OS-before/${name##*/}"; done
}

test_legacy() {
	# Fake launchd on both hosts: Linux CI must exercise Bash 5's errexit here.
	export OS=Darwin HOME="$tmp/home-legacy" trace="$tmp/legacy.trace"
	local old_bin="$HOME/.local/bin/beacon" legacy="$HOME/Library/LaunchAgents/dev.beacon.agent.plist"
	local executable="$HOME/Applications/Beacon.app/Contents/MacOS/Beacon"
	local state="$HOME/Library/Application Support/beacon" output="$tmp/legacy.out" lock="${old_bin%/*}/.beacon-install.lock"
	mkdir -p "${old_bin%/*}" "${legacy%/*}" "${executable%/*}"
	printf 'legacy CLI\n' > "$old_bin" # the pre-Swift installer used a regular file
	touch "$HOME/legacy-user"
	if /bin/bash "$repo/driver" --origin localhost >"$output" 2>&1; then return 1; fi
	if ! grep -Fq 'Unload the retired user/501/dev.beacon.agent LaunchAgent before cutover.' "$output" ||
		grep -Fq 'unbound variable' "$output" || [[ -e "$lock" ]]; then
		cat "$output" >&2
		echo 'Legacy job refusal did not exit cleanly and release its lock.' >&2
		return 1
	fi
	if INTERRUPT_LOCK=yes /bin/bash "$repo/driver" --origin localhost; then return 1; fi
	[[ ! -e "$lock" ]]
	mkdir "$lock" # a busy install's lock is not ours to remove
	if /bin/bash "$repo/driver" --uninstall; then return 1; fi
	rmdir "$lock"
	grep -Fxq 'legacy CLI' "$old_bin"
	if grep -q '^start ' "$trace"; then return 1; fi
	rm "$HOME/legacy-user"
	touch "$legacy" "$executable"
	mkdir -p "$state/app"
	touch "$state/app/journal.sqlite"
	if SWIFT_RELAUNCH=yes /bin/bash "$repo/driver" --migrate-swift --origin localhost >"$output" 2>&1; then return 1; fi
	[[ -f "$HOME/Library/dev.beacon.agent.plist.disabled" && -f "$executable.disabled" && ! -e "$legacy" && ! -e "$executable" ]]
	grep -Fxq 'legacy CLI' "$old_bin"
	[[ $(grep -c '^archive$' "$trace") == 1 ]]
	[[ $(grep -c '^Archived jrn_' "$output") == 1 ]]
	if grep -q '^start ' "$trace"; then return 1; fi
	rm "$HOME/swift-running"
	/bin/bash "$repo/driver" --migrate-swift >"$output" 2>&1
	[[ $(grep -c '^verify$' "$trace") == 2 && -f "$HOME/serve-running" ]]
	if grep -q '^Archived ' "$output"; then return 1; fi
	/bin/bash "$repo/driver" >"$output" 2>&1
	[[ $(grep -c '^verify$' "$trace") == 3 && -f "$HOME/serve-running" ]]
	if grep -q '^Archived ' "$output"; then return 1; fi
	/bin/bash "$repo/driver" --uninstall
}

test_orphaned_act() {
	export OS=Darwin HOME="$tmp/home-orphaned-act" trace="$tmp/orphaned-act.trace"
	local state="$HOME/Library/Application Support/beacon"
	mkdir -p "$state"
	printf 'old client trust settings\n' > "$state/act.json"
	/bin/bash "$repo/driver" --origin localhost
	[[ -f "$HOME/serve-running" && ! -e "$state/swift-archive" ]]
	grep -Fxq 'old client trust settings' "$state/act.json"
	/bin/bash "$repo/driver" --uninstall
}

test_build_release() (
	# Run the real build orchestration against a tiny audited archive and reproducible fixture binaries.
	# shellcheck source=scripts/build-release.sh
	source scripts/build-release.sh
	local build_repo="$tmp/build-fixture" tag=v0.1.2-pilot.3 out="$tmp/build-out" pin f digest
	mkdir -p "$build_repo/scripts"
	cp scripts/{install,install-release}.sh "$build_repo/scripts/"
	git -C "$build_repo" init -q
	git -C "$build_repo" add scripts
	repo=$build_repo fixture_commit build-fixture
	cd "$build_repo"
	cp scripts/install-release.sh "$tmp/fixture-template"
	build_beacon() { printf 'fixture %s %s %s %s\n' "$2" "$4" "$5" "$6" > "$3"; }
	cat > "$tmp/syft-fixture" <<'SH'
#!/bin/sh
set -eu
[ "$*" = 'scan dir:release --source-name beacon --source-version v0.1.2-pilot.3 -o spdx-json=beacon.spdx.json' ]
[ ! -e release/beacon.spdx.json ]
if [ "${MUTATE_BINARY:-}" = yes ]; then printf 'changed\n' >> release/beacon-darwin-arm64; fi
printf '{"spdxVersion":"SPDX-2.3"}\n' > beacon.spdx.json
SH
	chmod +x "$tmp/syft-fixture"
	SYFT="$tmp/syft-fixture" build_release "$tag" "$out"
	grep -Fxq "tag='$tag'" "$out/install-release.sh"
	grep -Fxq "commit='$(git rev-parse HEAD)'" "$out/install-release.sh"
	grep -Fxq "helper_sha='$(release_hash scripts/install.sh)'" "$out/install-release.sh"
	for f in beacon-{darwin,linux}-{arm64,amd64}; do
		digest=$(release_hash "$out/release/$f")
		grep -Fq "asset=$f; digest='$digest'" "$out/install-release.sh"
		grep -Fxq "$digest  $f" "$out/release/SHA256SUMS"
	done
	if grep -Eq '@[A-Z0-9_]+@' "$out/install-release.sh"; then exit 1; fi
	if SYFT="$tmp/syft-fixture" MUTATE_BINARY=yes build_release "$tag" "$tmp/build-bad-syft" > "$tmp/build-error" 2>&1; then exit 1; fi
	grep -Fq 'changed during SBOM generation' "$tmp/build-error"
	for pin in TAG COMMIT HELPER_SHA DARWIN_ARM64_SHA DARWIN_AMD64_SHA LINUX_ARM64_SHA LINUX_AMD64_SHA; do
		sed "s/@$pin@/missing/" "$tmp/fixture-template" > scripts/install-release.sh
		git add scripts/install-release.sh
		repo=$build_repo fixture_commit "missing $pin"
		if (build_release "$tag" "$tmp/build-bad-$pin") > "$tmp/build-error" 2>&1; then exit 1; fi
		grep -Fq "exactly one @$pin@ placeholder" "$tmp/build-error"
	done
	echo 'ok release build, all rendered pins, missing pins, and SBOM mutation refusal'
)

# Runs last inside test_release's subshell, with its fixture artifacts and fake managers.
test_release_checkout() {
	local old=$1 new=$2 dir=$3
	local tools="$dir/release-git" repo="$dir/upstream" checkout="$dir/release clone"
	local canonical=https://github.com/CrossTerra/beacon seed latest before
	fixture_git=$(PATH="$real_path" command -v git)
	export fixture_git fixture_origin="file://$repo" git_fetch_trace="$dir/git-fetch.trace"
	export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_ALLOW_PROTOCOL=file
	unset BEACON_RELEASE_REEXEC
	mkdir -p "$tools" "$repo/scripts"
	cat > "$tools/git" <<'SH'
#!/bin/sh
set -eu
# Only the update's literal fetch can use the fixture transport. All hosted transports are disabled.
if [ "$#" -eq 3 ] && [ "$1 $2 $3" = 'fetch origin refs/heads/release' ]; then
	printf '%s\n' "$*" >> "$git_fetch_trace"
	exec "$fixture_git" -c "url.$fixture_origin.insteadOf=https://github.com/CrossTerra/beacon" "$@"
fi
exec "$fixture_git" "$@"
SH
	chmod +x "$tools/git"
	export PATH="$tools:$PATH" HOME="$dir/home-release-clone" trace="$dir/release-clone.trace"
	mkdir "$HOME"
	: > "$fetch_trace"
	: > "$git_fetch_trace"
	git -C "$repo" init -q
	git -C "$repo" symbolic-ref HEAD refs/heads/release
	cp "$remote/$old/install-release.sh" "$repo/scripts/"
	git -C "$repo" add scripts
	fixture_commit seed
	seed=$(git -C "$repo" rev-parse HEAD)
	git clone -q --branch release "$repo" "$checkout"
	git -C "$checkout" remote set-url origin "$canonical"
	checkout_install() { /bin/sh "$checkout/scripts/install-release.sh"; }

	# An incoming symlink must not replace the existing checkout's runnable installer.
	rm "$repo/scripts/install-release.sh"
	ln -s installer-target "$repo/scripts/install-release.sh"
	git -C "$repo" add scripts
	fixture_commit 'symlinked publication'
	reject 'install_release_installer_not_regular: The fetched release must have a regular scripts/install-release.sh file, not a symlink' checkout_install
	[[ ! -s "$fetch_trace" && $(git -C "$checkout" rev-parse HEAD) == "$seed" && ! -L "$checkout/scripts/install-release.sh" ]]
	: > "$git_fetch_trace"
	rm "$repo/scripts/install-release.sh"
	cp "$remote/$new/install-release.sh" "$repo/scripts/"
	git -C "$repo" add scripts
	fixture_commit latest
	latest=$(git -C "$repo" rev-parse HEAD)

	touch "$checkout/untracked"
	reject 'install_release_dirty: The Beacon release clone is dirty' checkout_install
	rm "$checkout/untracked"
	printf '\n# local edit\n' >> "$checkout/scripts/install-release.sh"
	reject 'install_release_dirty: The Beacon release clone is dirty' checkout_install
	cp "$remote/$old/install-release.sh" "$checkout/scripts/"
	git -C "$checkout" remote set-url origin "$canonical.git"
	reject "install_release_wrong_origin: The release clone's origin must be exactly" checkout_install
	git -C "$checkout" remote set-url origin "$canonical"
	git -C "$checkout" config --add remote.origin.url "$fixture_origin"
	reject 'install_release_wrong_origin:' checkout_install
	git -C "$checkout" config --replace-all remote.origin.url "$canonical"
	git -C "$checkout" config --add remote.origin.url ''
	reject 'install_release_wrong_origin:' checkout_install
	git -C "$checkout" config --replace-all remote.origin.url "$canonical"
	# A user's global or system rewrite of every GitHub URL does not apply to the clone; its own still refuses.
	local rewrites="$dir/rewrites.gitconfig" scope
	git config --file "$rewrites" url.ssh://git@github.com/.insteadOf https://github.com/
	for scope in GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM; do
		[[ $(env GIT_CONFIG_NOSYSTEM= "$scope=$rewrites" git -C "$checkout" remote get-url origin) == ssh://git@github.com/CrossTerra/beacon ]]
	done
	user_rewrites() { env GIT_CONFIG_NOSYSTEM= GIT_CONFIG_SYSTEM="$rewrites" GIT_CONFIG_GLOBAL="$rewrites" "$@"; }
	git -C "$checkout" config "url.$fixture_origin.insteadOf" "$canonical"
	reject "install_release_origin_rewritten: A Git url.<base>.insteadOf rule in the release clone's own configuration rewrites" \
		user_rewrites /bin/sh "$checkout/scripts/install-release.sh"
	git -C "$checkout" config --unset "url.$fixture_origin.insteadOf"
	git -C "$checkout" switch -qc other
	reject 'install_release_branch_required:' checkout_install
	git -C "$checkout" switch -q --detach
	reject 'install_release_branch_required:' checkout_install
	git -C "$checkout" switch -q release
	ln -s "$checkout/scripts/install-release.sh" "$dir/install-release.sh"
	reject 'install_release_symlink: Refusing a symlinked installer' /bin/sh "$dir/install-release.sh"
	cp "$checkout/scripts/install-release.sh" "$dir/renamed.sh"
	reject 'Release checkout update skipped: not running scripts/install-release.sh directly' /bin/sh "$dir/renamed.sh" --uninstall extra
	reject 'Release checkout update skipped: not running scripts/install-release.sh directly' /bin/sh -s -- --uninstall extra < "$dir/renamed.sh"
	BEACON_RELEASE_REEXEC="$seed" reject 'install_release_reexec_changed: Beacon release update changed during restart' checkout_install
	[[ ! -s "$git_fetch_trace" && ! -s "$fetch_trace" && $(git -C "$checkout" rev-parse HEAD) == "$seed" ]]

	# Call from outside the clone with Git pointed elsewhere and the user's rewrites in place.
	# Fetch once and use only the newer pins.
	GIT_DIR="$repo/.git" GIT_WORK_TREE="$repo" GIT_INDEX_FILE="$dir/no-index" \
		user_rewrites /bin/sh "$checkout/scripts/install-release.sh" --origin localhost < /dev/null > "$output" 2>&1 || { grep -Ev '^[A-Za-z0-9_-]{43}$' "$output" >&2; exit 1; }
	[[ $(wc -l < "$git_fetch_trace") -eq 1 && $(git -C "$checkout" rev-parse HEAD) == "$latest" ]]
	[[ -z $(git -C "$checkout" status --porcelain) ]]
	[[ $(grep -c /releases/download/ "$fetch_trace") -eq 1 ]]
	grep -Fxq "https://github.com/CrossTerra/beacon/releases/download/$new/beacon-darwin-arm64" "$fetch_trace"
	"$HOME/.local/bin/beacon" version | grep -Fxq "beacon $new"
	grep -Fq '  http://localhost:7317/passkeys/new' "$output"
	touch "$HOME/Library/Application Support/beacon/passkeys.json"
	checkout_install > "$output" 2>&1
	[[ $(wc -l < "$git_fetch_trace") -eq 2 && $(grep -c /releases/download/ "$fetch_trace") -eq 2 ]]

	# A clean local commit is not a publication even if merge --ff-only says it is up to date.
	: > "$fetch_trace"
	repo=$checkout fixture_commit 'local only'
	before=$(git -C "$checkout" rev-parse HEAD)
	reject 'install_release_local_ahead: The local release branch is ahead' checkout_install
	[[ ! -s "$fetch_trace" && $(git -C "$checkout" rev-parse HEAD) == "$before" ]]
	fixture_commit 'different upstream commit'
	reject 'install_release_not_fast_forward: Could not fast-forward' checkout_install
	[[ ! -s "$fetch_trace" && $(git -C "$checkout" rev-parse HEAD) == "$before" ]]

	# A same-named tag must not be fetched as the branch if the branch goes missing.
	git -C "$repo" update-ref refs/tags/release HEAD
	git -C "$repo" symbolic-ref HEAD refs/heads/main
	git -C "$repo" update-ref -d refs/heads/release
	reject 'install_release_fetch_failed: Could not fetch the release branch' checkout_install
	[[ ! -s "$fetch_trace" && $(git -C "$checkout" rev-parse HEAD) == "$before" ]]
	echo 'ok release clone fast-forward, one re-exec, up-to-date run, and checkout refusals'
}

test_release() (
	# Use the real release build and pin rendering with a filesystem-backed curl and the managers above.
	# shellcheck source=scripts/build-release.sh
	source scripts/build-release.sh
	export HOME="$tmp/home-release" OS=Darwin MACHINE=arm64 trace="$tmp/release.trace"
	export TMPDIR="$tmp/release-tmp" DBUS_SESSION_BUS_ADDRESS='' XDG_RUNTIME_DIR=''
	local tools="$tmp/release-tools" output="$tmp/release.out" bin="$HOME/.local/bin/beacon" real_path=$PATH
	local state="$HOME/Library/Application Support/beacon" release_sha old=v0.1.0-pilot.2 new=v0.1.0-pilot.10 tag arch f before
	export remote="$tmp/downloads" driver="$repo/driver" fetch_trace="$tmp/fetch.trace"
	mkdir -p "$tools" "$HOME" "$TMPDIR" "$remote"
	release_sha=$(git rev-parse HEAD)
	export release_sha
	for tag in "$old" "$new"; do
		mkdir "$remote/$tag"
		build_beacon "$PWD" "$release_sha" "$remote/$tag/beacon-darwin-arm64" "$tag" "$(go env GOHOSTOS)" "$(go env GOHOSTARCH)"
		for arch in darwin-amd64 linux-arm64 linux-amd64; do
			ln "$remote/$tag/beacon-darwin-arm64" "$remote/$tag/beacon-$arch"
		done
		render_release_installer "$tag" "$release_sha" "$PWD" "$remote/$tag" > "$remote/$tag/install-release.sh"
	done
	cp scripts/install.sh "$remote/install.sh"
	cat > "$tools/curl" <<'SH'
#!/bin/sh
set -eu
[ "$#" -eq 12 ] && [ "$1" = -qfsSL ] && [ "$2 $3 $4 $5" = '--proto =https --proto-redir =https' ] || exit 99
[ "$6 $7 $8" = '--connect-timeout 15 --max-time' ] || exit 99
timeout=$9
shift 9
[ "$1" = -o ] || exit 99
printf '%s\n' "$3" >> "$fetch_trace"
case "$3" in
	"https://raw.githubusercontent.com/CrossTerra/beacon/$release_sha/scripts/install.sh")
		[ "$timeout" = 300 ] || exit 99
		if [ "${BAD_HELPER:-}" = yes ]; then printf 'exit 77\n' > "$2"; else cp "$remote/install.sh" "$2"; fi ;;
	'https://github.com/CrossTerra/beacon/releases/download/'*)
		[ "$timeout" = 600 ] || exit 99
		asset=${3#*/download/}
		case "${BAD_BINARY:-}" in
			yes) printf 'not the pinned binary\n' > "$2" ;;
			partial) cp "$remote/$asset" "$2"; exit 18 ;; # Even complete-looking bytes cannot mask a curl error.
			*) cp "$remote/$asset" "$2" ;;
		esac ;;
	*) exit 99 ;;
esac
SH
	cat > "$tools/bash" <<'SH'
#!/bin/sh
set -eu
[ "$1" != "${1#"$TMPDIR"/beacon-release.}" ] || exit 99
case "$2" in --verified-release|--release-maintenance) ;; *) exit 99 ;; esac
printf 'entered verified helper\n' >> "$fetch_trace"
export VERIFIED_HELPER=$1
shift
if [ "${TRACE_HELPER:-}" = yes ]; then exec /bin/bash -x "$driver" "$@"; fi
exec /bin/bash "$driver" "$@"
SH
	cat > "$tools/uname" <<'SH'
#!/bin/sh
case "$1" in -s) echo "$OS";; -m) echo "$MACHINE";; *) exit 99;; esac
SH
	cat > "$tools/id" <<'SH'
#!/bin/sh
echo 501
SH
	printf '#!/bin/sh\nexit 99\n' > "$tools/git"
	cp "$tools/git" "$tools/go"
	chmod +x "$tools/"*
	export PATH="$tools:$PATH"
	invoke() { /bin/sh "$remote/$1/install-release.sh" "${@:2}"; }
	reject() {
		local message=$1
		shift
		if "$@" > "$output" 2>&1; then echo "Expected refusal: $message" >&2; return 1; fi
		grep -Fq "$message" "$output" || { echo "Missing refusal: $message" >&2; return 1; }
	}
	reject 'Unsupported Beacon platform' env MACHINE=unknown /bin/sh "$remote/$old/install-release.sh"
	reject 'Unsupported Beacon platform' env OS=unknown /bin/sh "$remote/$old/install-release.sh"
	reject 'install_pins_invalid: This installer has no valid pilot release pins.' /bin/sh scripts/install-release.sh
	grep -Fxq '  git clone --branch release https://github.com/CrossTerra/beacon ~/beacon' "$output"
	[[ ! -e "$fetch_trace" ]]
	BAD_BINARY=yes reject 'install_checksum_mismatch: SHA-256 mismatch' invoke "$old"
	BAD_BINARY=partial reject 'install_download_failed: Download failed' invoke "$old"
	BAD_HELPER=yes reject 'SHA-256 mismatch' invoke "$old"
	if grep -q 'entered verified helper' "$fetch_trace"; then exit 1; fi
	[[ ! -e "$HOME/.local" ]]
	mkdir -p "${bin%/*}"
	# shellcheck disable=SC2016 # sentinel runs only if the installer incorrectly executes this file
	printf '#!/bin/sh\ntouch "$HOME/foreign-ran"\n' > "$bin"
	chmod +x "$bin"
	reject 'not a binary recorded' invoke "$old" --allow-downgrade
	[[ ! -e "$trace" && ! -e "$HOME/foreign-ran" ]]
	rm "$bin"
	TRACE_HELPER=yes invoke "$old" --origin localhost < /dev/null > "$output" 2> "$tmp/release-install-trace"
	if grep -Eq 'Review at localhost|Start the service|Add the line' "$output"; then exit 1; fi
	tail -n 4 "$output" | grep -Fq '  http://localhost:7317/passkeys/new'
	tail -n 1 "$output" | grep -Eq '^[A-Za-z0-9_-]{43}$'
	[[ $(grep -Ec '^[A-Za-z0-9_-]{43}$' "$output") == 1 && -f "$state/setup-code.json" ]]
	if tail -n 1 "$output" | grep -Fqf - "$tmp/release-install-trace"; then exit 1; fi
	awk '/^Open this link/ { if (!ready) exit 1; linked=1 } /Beacon is running and will start/ {ready=1} END {if (!linked) exit 1}' "$output"
	tail -n 10 "$output" | sed -E 's/^[A-Za-z0-9_-]{43}$/[CODE REDACTED]/'
	"$bin" version | grep -Fxq "beacon $old"
	cp "$state/settings.json" "$tmp/release-settings"
	for f in passkeys.json signal-onboarding-fixture; do printf 'fixture sentinel\n' > "$state/$f"; done
	SLOW_STOP=yes STOP_EXIT=36 invoke "$new" > "$output" 2>&1 || {
		grep -Ev '^[A-Za-z0-9_-]{43}$' "$output" >&2
		exit 1
	}
	grep -Fq 'Waiting for Beacon to finish stopping' "$output"
	if grep -Eq 'passkeys/new|setup code|^[A-Za-z0-9_-]{43}$' "$output"; then exit 1; fi
	"$bin" version | grep -Fxq "beacon $new"
	NO_TERMINAL=real invoke "$new" < /dev/null > "$output" 2>&1 # Enrolled reinstall needs no terminal.
	before=$(cat "$trace")
	reject 'Refusing downgrade' invoke "$old"
	if grep -Fq 'run the same install line again' "$output"; then exit 1; fi
	[[ $(cat "$trace") == "$before" ]]
	"$bin" version | grep -Fxq "beacon $new"
	BAD_HEALTH=yes reject 'restoring the previous install' invoke "$old" --allow-downgrade
	"$bin" version | grep -Fxq "beacon $new"
	invoke "$old" --allow-downgrade > "$output" 2>&1
	"$bin" version | grep -Fxq "beacon $old"
	cmp "$state/settings.json" "$tmp/release-settings"
	for f in passkeys.json signal-onboarding-fixture; do grep -Fxq 'fixture sentinel' "$state/$f"; done
	rm "$state/passkeys.json" # The fixture now represents an installation that has not registered a passkey.
	: > "$fetch_trace"
	rm "$HOME/serve-running"
	reject 'run your original Beacon install line again to start it' invoke "$old" --reissue-code
	[[ ! -e "$HOME/serve-running" ]]
	if grep -Eq 'passkeys/new|^[A-Za-z0-9_-]{43}$' "$output"; then exit 1; fi
	touch "$HOME/serve-running" # Restore the fixture's running job for the next reissue checks.
	BAD_HELPER=yes reject 'SHA-256 mismatch' invoke "$old" --reissue-code
	NO_TERMINAL=yes reject 'without redirecting' invoke "$old" --reissue-code
	BAD_BINARY=yes invoke "$old" --reissue-code > "$output" 2>&1
	grep -Fq 'Restarting the previously running Beacon service.' "$output"
	tail -n 1 "$output" | grep -Eq '^[A-Za-z0-9_-]{43}$'
	BAD_BINARY=yes invoke "$old" --uninstall > "$output" 2>&1
	grep -Fq 'Uninstalled Beacon service.' "$output"
	if grep -q /releases/download/ "$fetch_trace"; then exit 1; fi
	[[ ! -e "$bin" && ! -e "$HOME/serve-running" && ! -e "$HOME/Library/LaunchAgents/dev.beacon.serve.plist" ]]
	cmp "$state/settings.json" "$tmp/release-settings"
	grep -Fxq 'fixture sentinel' "$state/signal-onboarding-fixture"

	export HOME="$tmp/home-release-retry" trace="$tmp/release-retry.trace"
	mkdir "$HOME"
	bin="$HOME/.local/bin/beacon"
	state="$HOME/Library/Application Support/beacon"
	BAD_HEALTH=yes reject 'No new version of Beacon was installed; run the same install line again.' invoke "$old" --origin localhost
	[[ -f "$state/settings.json" && ! -e "$state/setup-code.json" && ! -e "$bin" ]]
	if grep -Eq 'passkeys/new|^[A-Za-z0-9_-]{43}$' "$output"; then exit 1; fi
	invoke "$old" --origin localhost > "$output" 2>&1
	[[ -f "$state/setup-code.json" && -x "$bin" && -e "$HOME/serve-running" ]]
	grep -Fq 'http://localhost:7317/passkeys/new' "$output"
	[[ $(grep -Ec '^[A-Za-z0-9_-]{43}$' "$output") == 1 ]]
	tail -n 1 "$output" | grep -Eq '^[A-Za-z0-9_-]{43}$'

	export HOME="$tmp/home-release-no-terminal" trace="$tmp/release-no-terminal.trace"
	mkdir "$HOME"
	local status=0
	NO_TERMINAL=real invoke "$old" --origin localhost < /dev/null > "$output" 2>&1 || status=$?
	[[ "$status" == 2 && -x "$HOME/.local/bin/beacon" && -e "$HOME/serve-running" ]]
	[[ ! -e "$HOME/Library/Application Support/beacon/setup-code.json" && $(grep -c '^start ' "$trace") == 1 ]]
	grep -Fq 'Beacon was installed; run the passkey reissue line' "$output"
	if grep -Eq 'passkeys/new|^[A-Za-z0-9_-]{43}$' "$output"; then exit 1; fi

	export HOME="$tmp/home-release-bad-restart" trace="$tmp/release-bad-restart.trace"
	mkdir "$HOME"
	status=0
	BAD_RESTART=yes invoke "$old" --origin localhost > "$output" 2>&1 || status=$?
	[[ "$status" == 2 && -f "$HOME/Library/Application Support/beacon/setup-code.json" && -x "$HOME/.local/bin/beacon" ]]
	grep -Fq 'Beacon was installed but did not restart' "$output"
	if grep -Eq 'passkeys/new|^[A-Za-z0-9_-]{43}$' "$output"; then exit 1; fi

	export HOME="$tmp/home-release-from-checkout" trace="$tmp/release-checkout.trace"
	mkdir "$HOME"
	PATH=$real_path /bin/bash "$driver" --origin localhost > "$output" 2>&1
	bin="$HOME/.local/bin/beacon"
	state="$HOME/Library/Application Support/beacon"
	"$bin" version | grep -Fx 'beacon dev' > /dev/null
	install -m 600 /dev/null "$state/journal.log" # The fake checkout initialized settings but not a journal.
	touch "$state/passkeys.json"
	reject 'install_version_refused: Cannot order the installed non-pilot build' invoke "$old" --origin localhost
	cp "$state/settings.json" "$tmp/checkout-settings"
	invoke "$old" --origin localhost --allow-downgrade > "$output" 2>&1
	"$bin" version | grep -Fxq "beacon $old"
	cmp "$state/settings.json" "$tmp/checkout-settings"
	if grep -Fq 'passkeys/new' "$output"; then exit 1; fi
	[[ -z $(ls -A "$TMPDIR") && ! -e "${bin%/*}/.beacon-install.lock" ]]
	echo 'ok pilot downloads, first-run and retry codes, non-interactive installs, enrolled upgrades, rollback, recovery and uninstall'
	test_release_checkout "$old" "$new" "$tmp"
)

test_toolchain
test_release_dependencies
test_install Darwin
test_install Linux
test_checkout_terminal
test_opencode_preflight
test_reissue Darwin
test_reissue Linux
test_stop_timeout stuck normal 'the approval instance lock is not available'
test_stop_timeout '' persistent 'the service manager could not confirm the job state'
test_legacy
test_orphaned_act
echo "ok temporary launchd and systemd installs, upgrades, rollback, code recovery and uninstall"
test_build_release
test_release
