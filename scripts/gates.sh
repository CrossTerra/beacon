#!/usr/bin/env bash
# Runs every gate (AGENTS.md): gofmt, go vet, staticcheck, go test with the race detector, and the reproducible
# build check. CI runs this script.
set -euo pipefail

unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
	echo "gofmt: these files need formatting:" >&2
	echo "$unformatted" >&2
	exit 1
fi
echo "gofmt: ok"
# Go 1.24 gates the fake-time deadline tests behind this experiment; analyze them too.
GOEXPERIMENT=synctest go vet ./...
echo "go vet: ok"
GOEXPERIMENT=synctest staticcheck ./...
echo "staticcheck: ok"
race_flags=(-race -count=1)
if [[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_OS:-}" == macOS ]]; then
	# Go's timeout covers a whole package. The CLI race suite can exceed ten minutes on hosted
	# macOS; keep the per-fixture deadlines and the workflow's overall job limit unchanged.
	race_flags+=(-timeout=15m)
fi
BEACON_REQUIRE_SYNCTEST=1 GOEXPERIMENT=synctest go test "${race_flags[@]}" ./...
# Use macOS's system Bash 3.2 even if PATH has a newer bash.
for script in scripts/install.sh scripts/build-release.sh scripts/test-install.sh; do
	/bin/bash -n "$script"
done
/bin/sh -n scripts/install-release.sh
bash scripts/test-checkout.sh
bash scripts/test-contract-order.sh
/bin/bash scripts/test-install.sh
if command -v node >/dev/null; then
	node --test integrations/opencode-gate/test/gate.test.js
	echo "opencode gate: ok"
elif [[ "${GITHUB_ACTIONS:-}" == true ]]; then
	echo "opencode gate: CI needs Node.js 20 or newer for the plugin tests" >&2
	exit 1
else
	echo "opencode gate: Node.js not installed here; CI runs the plugin tests"
fi
if command -v shellcheck >/dev/null; then
	shellcheck scripts/*.sh
	echo "shellcheck: ok"
else
	echo "shellcheck: not installed here; CI runs it on Linux"
fi
scripts/repro.sh
