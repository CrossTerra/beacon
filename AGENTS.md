# Beacon agent guide

Beacon collects activity from one person's accounts and sends only rule-projected items to Signal.
Its local review service uses passkeys to authorize provider writes and agent runs, and can deliver their records to Signal.

Read this file first. Before writing code, read [`plans/README.md`](plans/README.md) in full, especially
[Decisions](plans/README.md#decisions), and [`docs/trust-model.md`](docs/trust-model.md). Then read the docs for your intent below.

- The [trust model](docs/trust-model.md) is the product.
- [Default deny](docs/trust-model.md#properties): item content leaves only through rules and projection.
- Agents and CI [never read the person's Keychain, vault, or configuration or touch the live service](docs/development.md#fixture-environments).
- [All gates must pass in CI](docs/development.md#gates).
- [Docs change with behaviour](docs/development.md#changes).

| Intent | File |
| --- | --- |
| Add or change a source | [Adapter guide](docs/adapters.md), [source reference](docs/sources.md) |
| Change rules, projection, or sealing | [Rules](docs/rules.md), [request projection](docs/events.md#the-request-body) |
| Change the outbox, retries, leases, or sending to Signal | [Collector outbox](docs/events.md#the-outbox), [send path](docs/architecture.md#the-path-of-an-item), [approval record delivery](docs/go-approvals.md#journal-and-record-delivery) |
| Change approvals, passkeys, or approve-all | [Approvals](docs/approvals.md), [passkeys](docs/go-approvals.md#passkey-setup), [approval windows](docs/go-approvals.md#approval-windows) |
| Change review pages or browser sessions | [Browser review](docs/go-approvals.md#browser-review) |
| Change actions or runners | [Go approval service](docs/go-approvals.md), [supervision](docs/supervision.md) |
| Change MCP tools or `start_session` | [MCP command and tools](docs/commands.md#beacon-mcp), [session playbook](docs/go-approvals.md#session-playbook) |
| Change pairing | [Offline Signal pairing](docs/install.md#connect-signal-offline-on-a-new-installation) |
| Change installation or the service | [Install and service controls](docs/install.md), [supervision](docs/supervision.md) |
| Change configuration | [Configuration](docs/configuration.md) |
| Change items or events | [Events](docs/events.md) |
| Develop, test, or run gates | [Development](docs/development.md) |
| Anything touching Signal: start here as well as with the Beacon row above | `CrossTerra/signal: docs/system/README.md` |
| Identify components or trust boundaries across the two repos | `CrossTerra/signal: docs/system/map.md` |
| Trace an end-to-end flow across both repos | `CrossTerra/signal: docs/system/flows.md` |
| Check what assistants can see | `CrossTerra/signal: docs/system/flows.md`, `CrossTerra/signal: docs/system/guarantees.md` |
| Check which side enforces and tests a guarantee | `CrossTerra/signal: docs/system/guarantees.md` |
| Change a Signal route Beacon calls, a boundary MCP tool, a claim or hash format, or an event type Signal interprets | `CrossTerra/signal: docs/system/contracts.md` |
| Check Beacon ↔ Signal version requirements | `CrossTerra/signal: docs/system/contracts.md` |
| Find evidence for a cross-system guarantee or flow | `CrossTerra/signal: docs/system/evidence.md` |

Read Signal's files locally with `git -C <signal checkout> show origin/main:docs/system/<file>`, using the path
to the Signal checkout on your machine. If that ref doesn't have the docs yet, ask for the review ref rather
than assuming the contract.
