# Security model

ORIMUSU Broker trusts the owner, the owner SSH key, the host and OS user that run the Broker, the configured upstreams and executors, durable storage and the clock. The agent is an untrusted requester. Tenant and agent identity come from server-side configuration, not from the caller.

**Authorization.** The Broker's execution engine runs an operation only within a delegation and with an owner-signed approval card for that exact operation or an owner-signed grant that covers it. The MCP gate and the HTTP surface decide calls by an owner-signed pin of tool definitions, levels and policy. A changed tool definition or a changed safety setting makes the pin stale until the owner signs again.

**Credentials.** The Broker holds service credentials; the agent is not given them. In the default `light` profile the agent and the Broker share one OS user, so a program of that user with a shell can read those credentials and the local owner key. The `strict` profile on Linux runs the Broker as a separate OS user. Operation with two real OS users has not been verified. A compromised Broker user or root can cross this boundary.

**Execution.** An intent is journaled before an operation runs. The kill switch, denials and pins are checked again right before execution. An attempt whose outcome is unknown is recorded as `UNKNOWN` and is not re-run automatically. Where an operation supports it, the result is read back from the target. This is not a general exactly-once guarantee across external systems. On the MCP gate and HTTP, duplicate execution is prevented only when the caller supplies an idempotency key.

**Evidence.** Journals are HMAC-chained. An optional external anchor detects truncation and rollback of signed pins up to the last anchored point. Without an anchor, entries removed while the processes are stopped are not detected.

**Known bypasses.** Another write credential, another route to the target, a compromised host, and insufficient restrictions on the remote service. The Broker cannot stop actions that do not pass through it. No universal prompt-injection defense is claimed. See [LIMITATIONS.md](LIMITATIONS.md) and [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md).
