# Documentation index (`0.8.0-rc1`)

Start with the top-level [README](../README.md) and [Quickstart](../QUICKSTART.md). Supported systems: Linux (`light` and `strict`), macOS (`light` only), Windows via WSL2 on the Linux filesystem.

## Get started

| Goal | Document |
|---|---|
| Understand what ORIMUSU Broker protects and try it in 1 minute | [README](../README.md) |
| Install from the release archive, create a workspace, connect a client | [Quickstart](../QUICKSTART.md) |
| Connect Cursor / Claude Desktop to the Broker MCP server, pin tools, configure the generic MCP gate | [MCP Quickstart](MCP-QUICKSTART.md) |
| Try 3 ready-to-use argument-policy presets in 5 minutes (`github-pr-guard`, `outbound-allowlist`, `refund-cap`) | [Built-in Presets](PRESETS.md) |
| Adopt in <5 minutes: Shadow -> Policy Draft -> CI Replay -> Enforce, Outbound DLP, 3-Second Approval UX | [Wave 2 Adoption Guide](WAVE2-ADOPTION.md) |
| Connect Claude Desktop, Cursor MCP, LangGraph, or OpenAI Agents SDK | [Integration Recipes](recipes/README.md) |
| Configure argument-level MCP gate policies, Grant v2 bindings, HMAC journals, and information-flow tracking | [MCP Argument Policy](MCP-ARG-POLICY.md) |
| Connect non-MCP agents via the loopback HTTP API and zero-dependency JS/TS & Python SDKs | [Local HTTP API & SDKs](HTTP-SDK.md) |
| Approve actions remotely over HTTPS/mTLS with multi-approver `sshsig` attribution and Slack relay | [Remote Approval](REMOTE-APPROVAL.md) |
| Reference Docker Compose and systemd deployment kits and fail-closed preflight checks | [Strict Deployment](STRICT-DEPLOY.md) |
| Fix a first-run error | [Troubleshooting](TROUBLESHOOTING.md) |
| Common questions | [FAQ](FAQ.md) |

## Add and verify operations

| Goal | Document |
|---|---|
| Enable one of the 13 built-in operations, or add a custom external operation | [Add-Operation Guide](ADD-OPERATION-GUIDE.md), `node bin/guard.mjs add --list` |
| The Common Spec v2 contract (Manifest v2, Grant v2, Evidence Tiers, async jobs and read-back) | [Common Spec v2](COMMON-SPEC-V2.md) |
| Reference archetypes: Money, State Change, Delete, Send | [Stripe Refund](../examples/ops/stripe-test-refund/README.md), [Issue Update](../examples/ops/ghstate-issue-update/README.md), [Object Delete](../examples/ops/objstore-delete/README.md), [Webhook Send](../examples/ops/webhook-send/README.md) |
| Async staging deployment with independent artifact SHA read-back | [Staging Deploy](../examples/ops/staging-deploy/README.md) |
| Broker actuator configuration examples | [Actuator config](../examples/actuator-config/README.md) |
| Memory servers behind the generic MCP gate: ledger, grant_id rule, hand clean-up | [Memory operations](MEMORY-OPS.md) |

## Security, limits and verification

| Goal | Document |
|---|---|
| Security model and threat model | [Security Model](SECURITY-MODEL.md), [Threat Model](THREAT-MODEL.md) |
| Wave 1 safety controls (Kill Switch, 3-Axis Manifest, Tool Integrity, Attack Matrix) | [Wave 1 Safety](WAVE1-SAFETY.md), [Attack Matrix Report](WAVE1-MATRIX-REPORT.md) |
| What ORIMUSU Broker does not protect, and known limits | [Limitations](LIMITATIONS.md) |
| Operational commands: policy, evidence, backup, tenant, chains and circuit breaker | [v0.9 Operations](V09-OPERATIONS.md) |
| Verified local guarantees vs. unverified external boundaries | [Guarantee Boundaries](GUARANTEE-BOUNDARIES.md) |
| Implementation and verification levels of the 19 domains | [19-Domain Review](DOMAIN-19-GAP-AUDIT-20261226.md) |
| Offline verification playbook and live-run prerequisites | [Empirical Verification Checklist](EMPIRICAL-VERIFICATION-CHECKLIST.md) |
| Records of earlier verification | [Verification](VERIFICATION.md) |
| Wave 3 defenses, default and opt-in | [Wave 3 Defenses](WAVE3-L3L5-DEFENSE.md) |
| Conformance kit and governance invariants | [Conformance Kit](CONFORMANCE-KIT.md), [Governance Invariants](GOVERNANCE-INVARIANTS.md) |
| Data handling | [Privacy](PRIVACY.md) |
| Report a vulnerability | [Security policy](../SECURITY.md) |

## Reference and background

| Topic | Document |
|---|---|
| Architecture | [Architecture](ARCHITECTURE.md) |
| Earlier Guard CLI package (`0.1.0-preview.x`), historical | [Explain](EXPLAIN.md), [API](API.md), [Demo](DEMO.md), [GitHub](GITHUB.md), [Metrics](METRICS.md) |
| Discord Webhook Broker pack: setup and limits | [Discord Quickstart](DISCORD-QUICKSTART.md) |
| Generic Actuator v1 (historical v1 summary) | [Generic v1 Summary](GENERIC-V1-SUMMARY.md) |
| Versions and release history | [Versioning](VERSIONING.md), [Changelog](../CHANGELOG.md) |
| Advanced capabilities (not in this repository) | [Advanced](ADVANCED.md) |
| Shadow Pilot | [Pilot](PILOT.md) |
| Roadmap (no commitments) | [Roadmap](../ROADMAP.md) |
| Contributing | [CONTRIBUTING](../CONTRIBUTING.md), [Code of Conduct](../CODE_OF_CONDUCT.md) |
