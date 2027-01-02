# Threat model

**Assets:** service credentials, the owner SSH key, the exact operation that runs, approvals and grants, policy and pins, and the journals.

**Untrusted:** the AI agent and the content it handles, including output from upstream tools. An upstream MCP server may change its tool definitions or responses.

**Trusted:** the owner, the Broker process and its OS user, the host, configured executors and external adapters, storage and the clock.

**Tested locally and offline on Linux** through the normal entries: out-of-scope and unapproved requests are refused; approvals and requests are not reused; kill-switch stops hold on every entry; recognized secrets are blocked; outward calls after a recorded secret are held; changed tool definitions are refused; journal tampering is detected within the documented limits. See [WAVE1-MATRIX-REPORT.md](WAVE1-MATRIX-REPORT.md).

**Deployment goal, not yet proven on a real host:** in the `strict` profile an agent cannot obtain the Broker's credentials. In `light` a same-user agent with a shell can read them.

**Out of scope:** root or host compromise, malicious administrators, kernel or hardware compromise, actions that bypass the Broker, and every prompt injection. An approved operation can still be unwise. Local tests are not measurements of detection against hostile production traffic.
