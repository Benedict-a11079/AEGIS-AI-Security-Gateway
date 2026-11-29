# AEGIS architecture — initial foundation

AEGIS is designed as a mandatory execution gateway between an AI agent and its tools.

- User task scope is captured as trusted policy input.
- External documents, emails, issue comments and webpages are treated as untrusted data.
- Proposed tool calls are submitted to the AEGIS gateway.
- Only the gateway may invoke controlled tool adapters.
- Decisions and execution outcomes are recorded in an audit trail.

Milestone 1 implements the API foundation, configuration, SQLite schema initialization, health/readiness endpoints and starter tests. It does not yet enforce tool calls.
