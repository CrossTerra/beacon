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

These are Beacon's checked-in fixtures. See the [protocol](protocol.md) for the wire contract.
The fixtures show what Beacon's tests check at this commit, not what a current deployment accepts.

| Fixture | What Beacon checks |
| --- | --- |
| [`contracts/canonical.json`](../contracts/canonical.json) | `TestProtocolCanonicalVectors` checks exact canonical bytes and rejection of invalid inputs. |
| [`contracts/hashes.json`](../contracts/hashes.json) | `TestCanonicalHashes` in [`internal/approval/contract_test.go`](../internal/approval/contract_test.go) checks canonical JSON bytes and hashes. |
| [`contracts/journal.json`](../contracts/journal.json) | `TestSignalFixtureDeliveryInExactOrder` drives the journal from the fixture and checks exact outgoing record bytes and sequence order against Beacon's loopback fake. `TestLostReplyAndRestart` separately checks that a lost reply retries the same bytes in place. Both are in [`internal/approval/delivery_test.go`](../internal/approval/delivery_test.go). |
| [`contracts/records.schema.json`](../contracts/records.schema.json) | [`TestProtocolRecordSchema`](../internal/approval/record_schema_test.go) checks that emitted journal records match one published record shape and rejects changed versions. |
| [`internal/approval/testdata/legacy-jobs.journal`](../internal/approval/testdata/legacy-jobs.journal) and [`internal/approval/testdata/legacy-jobs-result.json`](../internal/approval/testdata/legacy-jobs-result.json) | `TestLegacyJobsEvidenceReplaysGoldenSignalResult` in [`internal/approval/contract_test.go`](../internal/approval/contract_test.go) checks the exact result record when replaying a legacy Go journal. |
| [`contracts/window-hashes.json`](../contracts/window-hashes.json) | `TestSignalWindowHashVectors` in [`internal/approval/windows_test.go`](../internal/approval/windows_test.go) checks window statement hashes. |
| [`contracts/answer-hashes.json`](../contracts/answer-hashes.json) | `TestSignalQuestionAnswerHashVectors` in [`internal/approval/question_answer_test.go`](../internal/approval/question_answer_test.go) checks question-answer hashes. |
| [`contracts/playbook-proposal-hashes.json`](../contracts/playbook-proposal-hashes.json) and [`contracts/playbook-batch-hashes.json`](../contracts/playbook-batch-hashes.json) | Check draft and withdrawal hashes (excluding display provenance) and the sorted draft references bound by batches of 1 and 50. |
| [`contracts/playbook-restore-hashes.json`](../contracts/playbook-restore-hashes.json), [`contracts/fyi-restore-binding.json`](../contracts/fyi-restore-binding.json), and [`contracts/playbook-owner-hashes.json`](../contracts/playbook-owner-hashes.json) | Check the restore and FYI hashes, including the `null` target, and the hash of the resulting owner list. |
| [`contracts/playbook-release-manifest-hashes.json`](../contracts/playbook-release-manifest-hashes.json) and [`contracts/playbook-instruction-version-hashes.json`](../contracts/playbook-instruction-version-hashes.json) | Check ordered release references and the immutable instruction version hashes used in restore review. |
| [`contracts/playbook-slot-bytes.json`](../contracts/playbook-slot-bytes.json) | [`TestProtocolPlaybookSlotVectors`](../cmd/beacon/mcp_protocol_test.go) checks raw and JSON-encoded output budgets and truncation. |
| [`contracts/claim-envelope.json`](../contracts/claim-envelope.json) | Checks hashing of raw credential ID bytes, UTC millisecond timestamps, and Beacon's local challenge lifetime. |

The canonical and playbook claim vectors are exercised in [`internal/approval/protocol_vectors_test.go`](../internal/approval/protocol_vectors_test.go).
