# Beacon agent guide

Beacon's collector sends rule-projected activity from one person's accounts to Signal.
Its local review service uses passkeys to authorize provider writes and agent runs, including through approve-all
windows, and can deliver their records to Signal.

Read this file first. Before writing code, read [`plans/README.md`](plans/README.md) in full, especially
[Decisions](plans/README.md#decisions), and [`docs/trust-model.md`](docs/trust-model.md). Then read the docs for your intent below.

- The [trust model](docs/trust-model.md) is the product.
- [Default deny](docs/trust-model.md#properties): collected item content goes through rules and projection.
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
| Audit Beacon or find evidence for a guarantee | [Audit brief](docs/audit.md), [trust model](docs/trust-model.md), [fixture environments](docs/development.md#fixture-environments) |
| Trace a flow or identify a component or trust boundary | [Architecture](docs/architecture.md), [what crosses the boundary](docs/trust-model.md#what-crosses-the-boundary) |
| Check what assistants can see or do | [MCP command and tools](docs/commands.md#beacon-mcp), [AI app trust model](docs/trust-model.md#connecting-an-ai-app-to-signal) |
| Change or check compatibility for a Signal route, boundary tool, claim, hash or event | [Architecture](docs/architecture.md), [events](docs/events.md), [MCP command and tools](docs/commands.md#beacon-mcp), [record delivery](docs/go-approvals.md#journal-and-record-delivery), [playbook review](docs/go-approvals.md#review-signal-playbook-changes), [checked-in fixtures](docs/audit.md#approval-fixtures) |
| Read about the Signal side (optional, for maintainers with access) | The system model in `docs/system/` in the private Signal repository (`CrossTerra/signal`). No Beacon audit or change requires it. |
