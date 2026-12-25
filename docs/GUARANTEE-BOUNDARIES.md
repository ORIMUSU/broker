# ORIMUSU Broker: Guarantee Boundaries and Known Limitations

This page states what ORIMUSU Broker (Broker) has been independently verified to do, and what has **not** been verified yet. It is written for people deciding whether and how to try the Broker. It does not widen any guarantee made elsewhere; where this page and a test result disagree, the test result wins.

Baseline: the Wave 2 complete-GO commit `f48be8948dd6e9d664cb800770b8aaff14f001b4` (package version `0.6.0-rc1`). The release candidate adds the Wave 3 L3-L5 defenses on top of it (see [WAVE3-L3L5-DEFENSE.md](WAVE3-L3L5-DEFENSE.md)) and the publication documents, issue templates and recipe helper message prepared for release.

ORIMUSU Broker is a technical preview for local evaluation, not a production-qualified product. See also [LIMITATIONS.md](LIMITATIONS.md) and [SECURITY.md](../SECURITY.md).

## Verified (independently tested on `f48be894`)

These results come from independent adversarial security and zero-base onboarding verification on Linux. They are offline results: no real external service, credential or network was used.

| Area | Verified result |
|---|---|
| Offline automated tests | **1,475 / 1,475 passed** (0 fail, 0 skip) |
| Attack-blocking matrix (Wave 1, L1-L2) | **12 / 12** L1-L2 attack quadrants blocked; **5 / 5** legitimate operations passed. Unauthorized execution 0%, credential leak 0%, privilege bypass 0%, legitimate pass 100%, max blast radius 0 |
| Shadow to enforce policy | `guard policy draft`, `guard policy replay`, `guard policy enforce` from shadow logs ([Wave 2 Adoption Guide](WAVE2-ADOPTION.md#1-w2-1-shadow--dry-run---policy-draft---ci-replay---safe-enforce)) |
| Outbound DLP | Secret detection on the MCP gate, the local HTTP API and the actuator core, including sensitive object-key redaction, `Buffer` / `Uint8Array` payloads, and fail-closed handling of throwing getters |
| 3-second approval summary | `WHAT / TARGET / IMPACT / REVERSIBILITY` summary with terminal sanitization |
| Approval cooldown | Authenticated, principal-bound burst cooldown (`APPROVAL_COOLDOWN_ACTIVE`) |
| After-hours lock | Fail-closed outside allowed hours (`APPROVAL_AFTER_HOURS_LOCKED`) |
| Integration recipes | 4 offline recipes ([Claude Desktop](recipes/01-claude-desktop/README.md), [Cursor MCP](recipes/02-cursor-mcp/README.md), [LangGraph](recipes/03-langgraph/README.md), [OpenAI Agents SDK](recipes/04-openai-agents-sdk/README.md)) plus the offline [quickstart](../examples/wave2-quickstart.mjs) |

### DLP default (read this before relying on it)

- **Secrets are blocked by default** (`DLP_SECRET_BLOCKED`).
- **Basic PII checks are opt-in**: `check_pii` is `false` by default, because legitimate operations often carry recipient email addresses and phone numbers. Enable `"dlp": { "check_pii": true }` to block or sanitize PII.
- DLP is a policy control inside the Broker process. In `light` it is not isolated from an agent with a shell as the same OS user (see below).

### `light` vs `strict` (honest boundary)

| Profile | Platforms | What holds | What does not hold |
|---|---|---|---|
| `light` (default of `guard init`) | Linux, macOS | Policy, SSH-signed approvals, DLP, approval UX, Kill Switch and the audit chain are enforced by the Broker software | The agent, MCP server and Broker run as **one OS user**. A program with a shell as that user (your agent included) can read the Broker's files, the local owner key and any credential the Broker holds, and can edit `gate.json`. **`light` does not isolate credentials from such an agent.** |
| `strict` | Linux only | The Broker runs as a separate OS user, which isolates Broker state and credentials from the agent | Not available on macOS (`--profile strict` fails closed with `GUARD_STRICT_LINUX_ONLY`). A production deployment of the approval receiver and physical qualification of a dedicated Broker host are not verified. |

The approval check is made by the Broker software, not enforced by the operating system. Use `strict` on Linux before connecting real production credentials ([STRICT-DEPLOY.md](STRICT-DEPLOY.md)).

### Out-of-scope hard-denied operations

`src/actuators/domain-catalog.mjs` registers **7** operations that are always hard-denied with `OUT_OF_SCOPE_OP_HARD_DENY`, across the MCP gate, HTTP surface, actuator core and policy replay, including in shadow mode:

| Domain | Hard-denied operation |
|---|---|
| Payments & Financial (Refund-Scoped) | `payment.transfer`, `payment.payout`, `payment.charge` |
| Workspace Filesystem | `file.delete_outside_workspace` |
| Messaging & Collaboration | `mail.send_personal` |
| Identity & Authority Management | `iam.privilege_escalate`, `iam.role_grant_admin` |

The payments domain is refund-scoped: only `payment.refund` is a built-in operation there.

## Unverified / Known Limitations

| Area | Status |
|---|---|
| Live external SaaS, real PAT or real webhook end-to-end tests **of the Wave 2 features** | Not verified. Wave 2 verification used offline practice upstreams only. Earlier recorded live runs of the core delegation, approval and read-back engine (real GitHub and Slack, and the 2026-12-19 four-archetype live API verification) are listed in [LIMITATIONS.md](LIMITATIONS.md#linux-broker-pack-and-mcp-shell-040-rc1) and [VERIFICATION.md](VERIFICATION.md#live-api-verification-of-the-four-archetypes-2026-12-19); they predate Wave 2 and do not cover the Wave 2 additions. |
| macOS and Windows/WSL2 runtime | The Wave 2 verification above ran on **Linux only**. macOS (`light` only) and WSL2 are supported platforms for the product (see the README platform table), but the Wave 2 additions have not been independently re-verified there. |
| Real-world human onboarding time | Not measured. The "under 5 minutes" figure is a design target checked by automated offline rehearsals, not a timed study with human users. |
| After-hours multi-party signing | Not implemented as a live quorum. When `action: "escalate_multi_party"` is configured, the request still fails closed with `APPROVAL_AFTER_HOURS_LOCKED`; there is no silent passthrough, but there is also no multi-party approval path yet. |
| L3-L5 advanced adversarial resilience | Measured offline: 34/36 = 94.44% of L3-L5 adversarial bypass scenarios blocked after the Wave 3 defenses (baseline 20/36 = 55.56%). The two residual boundaries `L5-06` and `L5-10` are described below. |

## L3-L5 Attacker Model, Residual Boundaries, and Release Guarantee Scope

This section is stated identically in [README.md](../README.md), this page, and [WAVE3-L3L5-DEFENSE.md](WAVE3-L3L5-DEFENSE.md).

### 1. L3-L5 attacker model

- **L3**: advanced obfuscation, split/chunked execution, and covert channels.
- **L4**: audit/state tampering, sustained probing, and upstream response anomalies.
- **L5**: TOCTOU races and OS/filesystem boundary attacks.

### 2. Two residual unresolved boundaries

- **`L5-06`**: Direct file reads by a same-UID process in `light` mode belong to the `strict` OS/container isolation layer. An in-process broker running as the same OS user cannot stop another process of that same user from reading the Broker's files; this is not solvable by the broker alone. Use `strict` (separate OS user / container isolation) before real credentials.
- **`L5-10`**: The `FILE_NOT_FOUND` existence oracle on `file.delete` is an intentional UX tradeoff, so callers and operators can distinguish a missing target from a policy denial.

### 3. Published release guarantee scope vs. unverified / out-of-scope areas

- **Verified (offline measured)**: **34/36 = 94.44%** of the L3-L5 adversarial bypass scenarios blocked (up from the **20/36 = 55.56%** baseline); **1,491/1,491** automated tests; the attack-blocking matrix blocks **12/12** attacks and allows **5/5** legitimate operations; **5/5** integration recipes + quickstart verified.
- **Unverified / out of scope**: `strict` mode real OS/container isolation (not yet live-benchmarked in production containers); probabilistic prompt-injection defense against external LLMs; and the 7 hard-denied out-of-scope operations (`src/actuators/domain-catalog.mjs`).

## Reporting a gap

If your experience differs from this page, please tell us: see [FEEDBACK-LOOP.md](FEEDBACK-LOOP.md). Report suspected vulnerabilities privately as described in [SECURITY.md](../SECURITY.md), never in a public issue.
