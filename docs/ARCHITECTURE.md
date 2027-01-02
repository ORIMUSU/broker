# Architecture

```mermaid
flowchart TD
    A[AI agent: operation intent, no write credential] --> S[MCP shell]
    A --> G[MCP gate]
    A --> H[HTTP surface]
    A --> B[Broker execution engine]
    S --> B
    O[Owner: SSH key approval, grants, signed pins] -.-> B
    O -.-> G
    O -.-> H
    B --> P[Protected system]
    G --> U[Wrapped MCP server]
    H --> E[Owner-pinned executor]
```

- **Broker** (`guard up`, `src/actuate.mjs`): checks delegation, approval or grant, the kill switch, DLP and information-flow labels, runs the operation with credentials it holds, reads the result back where supported, and records it in an HMAC-chained journal. The MCP shell (`guard-mcp`) forwards its gated tools to this engine.
- **MCP gate** (`guard mcp wrap-config`, `src/mcp/generic-gate.mjs`): sits in front of stdio MCP servers and decides each call by the owner-signed pin and optional argument rules.
- **HTTP surface** (`guard http-serve`, `src/http/http-surface.mjs`): the same kind of decisions over a loopback API, run by an executor fixed in the HTTP pin.
- **Shared state**: the kill switch, and, when one OS user runs them, information-flow labels. The gate and HTTP also share their journal, budgets, cooldown and idempotency keys.

In the default `light` profile all of this runs as one OS user, so credentials are not isolated from an agent with a shell. Isolation needs the `strict` profile on Linux with a separate Broker user. The agent must not control identity, policy, the owner key or a bypass credential. See [LIMITATIONS.md](LIMITATIONS.md) and [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md).
