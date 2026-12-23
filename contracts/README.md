# Beacon protocol fixtures

See [Beacon's protocol](../docs/protocol.md) for the wire behavior and claim shapes.
These are offline fixtures, not evidence of a deployment's behavior. They contain no live credentials.

`manifest.json` uses unprefixed lowercase hexadecimal SHA-256. `files` hashes the exact bytes of each
other `.json` file in this directory. `set_sha256` hashes the UTF-8 concatenation of `<hex>  <filename>\n`
lines in ascending filename order (two spaces, LF, including the last line). `format` is a positive integer;
adding examples is compatible, but changing or removing an existing vector or changing the record schema
requires a format increase. [Capability names](capabilities.json) are also append-only within a format.
A name can be published before a Beacon feature uses it, so that a server can advertise it: `attention.get` and
`attention.owed` describe Signal's `get_attention` tool and `/api/attention` routes, and `story.get` its
`get_story` tool and `/api/story` route, which Beacon only forwards through `beacon mcp`, and a server that omits
them leaves no capability gap
(see [protocol](../docs/protocol.md#server-capabilities)).

Most vectors have a stable `name`, an `input`, and an `expected` object. For `canonical.json` the input is
raw JSON text (or `raw_hex` for invalid UTF-8), so rejected inputs need not be decoded in the fixture itself.
Canonical edge cases apply to all the claim formats; a valid claim cannot put them in constrained fields
such as a UUID, fixed key, hash, or owner ID. The format-specific vectors use the real binding shapes.
`hashes.json`, `window-hashes.json`, `answer-hashes.json`, and `journal.json` retain their distinct shapes.
In `decision-hashes.json`, `input` is the decision statement, including kind, subject and version;
`expected` pins its canonical JSON and digest. For a decline, the references in the statement are already sorted.
`review-loop-hashes.json` pins the review loop statement: each row's `input` is the proposal ID, salt, normalized
parameters, GitHub binding, limits texts and the models selected at freeze, and `expected` gives the canonical
statements and digests for `params_hash`, `approved_params_hash` and `approved_hash`, or the refusal for models
that are not independent. `review-loop-records.json` gives example wire records for format 3's
`records.review_loop`; its rows illustrate each shape and are not one scenario.
Journal rows describe an ordered scenario; the tests reconstruct the scenario and compare the actual wire
bytes. The separate schema describes record shapes, not local execution authority.

To update expected outputs and then refresh the manifest, run these in order from the repository root:

```sh
go test ./internal/approval ./cmd/beacon -run 'TestProtocol|TestCanonicalHashes|TestReviewLoopHashVectors|TestSignal.*(Vectors|FixtureDeliveryInExactOrder)' -args -update-contracts
go test ./internal/contracttest -run TestProtocolManifest -args -update-contracts
```

Review the diff and rerun the same tests without `-update-contracts`. Hand-authored hash assertions in
the Go tests are not regenerated. `signal-calls.json` is a hand-maintained inventory, not a server spec.
Its `query_values` records fixed Beacon selectors; `query` keys are required unless listed in
`optional_query`, and cannot repeat unless listed in `repeated_query`.
`send` is an allow-list of body fields, not a required-field schema. The request checker can
reject an extra field, but a missing claim field is checked by the wire-format tests, not by
the allow-list.

For the fixed MCP reads earlier builds made, the fixture checker recognizes the `beacon-start-` request ID prefix
and checks tool names and arguments against `start_session_tools`, `get_routine_tools` and
`get_system_status_tools`. Beacon no longer makes these reads (DEC-140); the entries stay until contract format 4. The placeholders describe bounded reply-derived selectors and pinned releases;
the role release is optional. Ordinary forwarded requests are checked against the JSON-RPC envelope only;
`fixed_mcp_only` entries do not match forwarded requests. The `event_type` and `excluded_event_types`
selectors let fixtures distinguish specialized event writes from other calls on the same route.

`calls` describes Beacon's own traffic, including calls exercised by hostile-reply and end-to-end
tests. The `reader` bearer's calls are the exception: Beacon no longer makes them, and they stay only until
a later format increase (see [protocol](../docs/protocol.md#server-capabilities)). `fixture_calls` separately describes the loopback end-to-end harness's read-back and setup
probes; these do not extend Beacon's egress or its bearer roles.
Top-level `request_headers` are required on checked Beacon requests, not on harness probes.
The fixture checker compares `User-Agent` with the running build and the registered bearer role.
In the full end-to-end fixture run, the production call checker also covers pairing, questions,
playbook, approval records, and MCP. The harness pins issued fixture keys to their pairing roles
by digest and does not log them.

Use `egresstest.NewSignalServer`, `NewSignalTLSServer`, or `SignalTransport` for Signal fixtures.
Pass a feature name to `NewSignalServer` or `SignalTransport` to check that feature's fixture traffic
against just the calls its capabilities cover.
Fixtures that exercise several features together, such as playbook FYI, restore and owner review,
check only the union of their calls. They do not verify which of those features made a given request.
Use a single-feature fixture when testing that distinction.
Register the fixture tokens by role, including any token a test expects Beacon to present to get a refusal.
The fixture guard flags new bare HTTP fake constructors and test transports; a bare non-Signal fixture
can be marked with a preceding `// Non-Signal fixture: ...` comment explaining its purpose.
