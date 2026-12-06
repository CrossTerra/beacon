# Beacon protocol fixtures

See [Beacon's protocol](../docs/protocol.md) for the wire behavior and claim shapes.
These are offline fixtures, not evidence of a deployment's behavior. They contain no live credentials.

`manifest.json` uses unprefixed lowercase hexadecimal SHA-256. `files` hashes the exact bytes of each
other `.json` file in this directory. `set_sha256` hashes the UTF-8 concatenation of `<hex>  <filename>\n`
lines in ascending filename order (two spaces, LF, including the last line). `format` is a positive integer;
adding examples is compatible, but changing or removing an existing vector requires a format increase.

Most vectors have a stable `name`, an `input`, and an `expected` object. For `canonical.json` the input is
raw JSON text (or `raw_hex` for invalid UTF-8), so rejected inputs need not be decoded in the fixture itself.
Canonical edge cases apply to all the claim formats; a valid claim cannot put them in constrained fields
such as a UUID, fixed key, hash, or owner ID. The format-specific vectors use the real binding shapes.
`hashes.json`, `window-hashes.json`, `answer-hashes.json`, and `journal.json` retain their distinct shapes.
Journal rows describe an ordered scenario; the tests reconstruct the scenario and compare the actual wire
bytes. The separate schema describes record shapes, not local execution authority.

To update expected outputs and then refresh the manifest, run these in order from the repository root:

```sh
go test ./internal/approval ./cmd/beacon -run 'TestProtocol|TestCanonicalHashes|TestSignal.*(Vectors|FixtureDeliveryInExactOrder)' -args -update-contracts
go test ./internal/contracttest -run TestProtocolManifest -args -update-contracts
```

Review the diff and rerun the same tests without `-update-contracts`. Hand-authored hash assertions in
the Go tests are not regenerated. `signal-calls.json` is a hand-maintained inventory, not a server spec.
