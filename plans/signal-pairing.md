# Signal pairing (DEC-44)

**Status:** built · **Depends on:** Signal 13.02 and initialized Beacon setup (localhost or Tailscale, DEC-71)

## Goal and scope

Connect an initialized Beacon to Signal from one hidden v2 code. Keep v1 verification and setup available.
Out of scope: source enrollment, service management, assistant/MCP use, and multiple Macs per account.

## Design

- Pin or confirm the code's origin before the exchange. Verify the returned role keys by independent reads,
  and confirm the verified person before any local credential publication. Signal rotates at exchange time,
  so declining afterwards is not a remote rollback.
- Use the offline instance lock, inert starter preparation and one encrypted vault replacement. Rotate only
  the same actors. On a legacy install, use the configured collector and request only the other two roles;
  neither send its key nor apply the new collector grant rules to it.

## Tests and exit gate

Use local HTTP fixtures for origin and person refusals, the response checks, atomic storage and same-actor
rotation, unchanged legacy state, redaction, and v1 compatibility. Run changed-package race tests, vet,
staticcheck and the reproducible build check.
