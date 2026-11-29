# Milestone 2 — Mandatory tool execution gateway

## What is implemented
- Task contracts with explicit allowed tools, resources and email recipients.
- Tool-call interception endpoint.
- Role-based tool allowlist.
- Sensitive filename and path-traversal rejection.
- Actor-to-task binding.
- Safe, isolated demo adapters for issue listing, document reading, workspace file reading and simulated email.
- SQLite audit records for allow/block decisions.

## API workflow
1. `POST /api/v1/tasks` creates a task contract.
2. `POST /api/v1/tool-calls` submits every proposed action to AEGIS.
3. AEGIS evaluates the action. Only an allowed request reaches the registered demo adapter.
4. `GET /api/v1/outbox` displays simulated email. No real email is sent.

## Important limitations
- Task contracts are held in process memory and disappear on restart.
- This is a local demonstration gateway, not yet a production MCP proxy.
- There is no real Gmail/GitHub integration.
- Demo adapters are deliberately sandboxed and never read arbitrary host files or send real email.
- Client-supplied role values are acceptable only for this isolated demo. Production must derive identity and role from verified authentication, not request JSON.
- The gateway protects only tools that are exclusively exposed through it. A connected agent must not retain a bypass path to the underlying tools.
