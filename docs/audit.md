# Audit a Beacon build before installing

Review the exact Git commit the person will run. Record the fork URL, full commit ID, proposed configuration,
blocking findings and evidence with file paths. Do not use the person's real credentials or service for tests.

1. **Build and placement.** [`scripts/install.sh`](../scripts/install.sh) takes Go 1.21 or newer on `PATH` and
   selects the pinned Go 1.24.3 toolchain. Go verifies a download through its checksum database. The installer
   refuses changes to tracked files, builds the Git archive and checks the resulting commit. Review both unit
   definitions, paths, stop and rollback behavior. No signing, Git fetch or installation as root.
2. **Read and send boundaries.** [`beacon egress`](commands.md#beacon-egress) lists the provider and Signal
   hosts. Review [`internal/egress`](../internal/egress), the enabled sources, rules and projected fields;
   `hold` and `never` do not send. An approved action goes only to its bound origin, account and destination.
3. **Approval and recovery.** Follow [`internal/actsocket`](../internal/actsocket),
   [`internal/review`](../internal/review), [`internal/webauthn`](../internal/webauthn) and
   [`internal/approval`](../internal/approval). A proposal is not authority. Verify the canonical origin,
   session, assertion, PRF unwrap, approved hash, durable start, and read-back-only provider recovery. Check
   exact outbox bytes and sequence numbers using the [approval fixtures and tests below](#approval-fixtures).
   A Swift archive is not imported.
4. **Credentials and process lifetime.** Read [`internal/vault`](../internal/vault),
   [`internal/keychain`](../internal/keychain) and [`internal/supervisor`](../internal/supervisor).
   Exporting a key file is an explicit user operation. There is no runtime Keychain access. The one-time
   collector import never prints secret values or deletes old items. Check the child environment and read/write
   separation. Same-user malware is not isolated; see [known limits](trust-model.md#known-limits).

Runtime dependencies added for the Go service: `golang.org/x/sys` for peer credentials, process tables and
`F_FULLFSYNC`; `fxamacker/cbor/v2` for WebAuthn; `godbus/dbus/v5` for Linux Secret Service and notifications;
and `tobischo/gokeepasslib/v3` for KDBX. Under 13.01-D24, Go 1.24.3 remains the compiler pin, not a requirement
for the initially installed Go. CI reads the version from `go.mod`. The KDBX library is pinned at v3.6.1 with
the local Argon2id key derivation patch in [`third_party/gokeepasslib/NOTICE`](../third_party/gokeepasslib/NOTICE).
Its Argon2 dependencies are `golang.org/x/crypto` and
`tobischo/argon2` (including Argon2d). The independent `go-webauthn/webauthn` and Chrome driver are test-only.
There is no dependency for the served pages. Offline migration uses macOS's `/usr/bin/sqlite3`. Details and
operator checks are in [installation and cutover](install.md).

## Approval fixtures

These are Beacon's checked-in fixtures, including its copies of Signal vectors. They show what Beacon's
tests check at this commit, not what a current Signal deployment accepts. No Signal checkout is needed.

| Fixture | What Beacon checks |
| --- | --- |
| [`internal/approval/testdata/hashes.json`](../internal/approval/testdata/hashes.json) | `TestCanonicalHashes` in [`internal/approval/contract_test.go`](../internal/approval/contract_test.go) checks canonical JSON bytes and hashes. |
| [`internal/approval/testdata/journal.json`](../internal/approval/testdata/journal.json) | `TestSignalFixtureDeliveryInExactOrder` drives the journal from the fixture and checks exact outgoing record bytes and sequence order against Beacon's loopback fake. `TestLostReplyAndRestart` separately checks that a lost reply retries the same bytes in place. Both are in [`internal/approval/delivery_test.go`](../internal/approval/delivery_test.go). |
| [`internal/approval/testdata/legacy-jobs.journal`](../internal/approval/testdata/legacy-jobs.journal) and [`internal/approval/testdata/legacy-jobs-result.json`](../internal/approval/testdata/legacy-jobs-result.json) | `TestLegacyJobsEvidenceReplaysGoldenSignalResult` in [`internal/approval/contract_test.go`](../internal/approval/contract_test.go) checks the exact result record when replaying a legacy Go journal. |
| [`internal/approval/testdata/window-hashes.json`](../internal/approval/testdata/window-hashes.json) | `TestSignalWindowHashVectors` in [`internal/approval/windows_test.go`](../internal/approval/windows_test.go) checks window statement hashes. |
| [`internal/approval/testdata/signal-answer-hashes.json`](../internal/approval/testdata/signal-answer-hashes.json) | `TestSignalQuestionAnswerHashVectors` in [`internal/approval/question_answer_test.go`](../internal/approval/question_answer_test.go) checks question-answer hashes. |
