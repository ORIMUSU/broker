# ORIMUSU Broker (`0.7.0-rc1`)

**Runtime execution control for AI agents.**

## 5-Minute Quickstart

From a clean directory to a verified, owner-approved execution. Needs Node.js 22.15 or newer, `git`, `/usr/bin/ssh-keygen` and a C compiler (`cc`). No account, no sudo, and no runtime npm dependencies. The install step downloads `orimusu-broker@next` (`0.7.0-rc1`, Apache-2.0).

```bash
mkdir broker-quickstart && cd broker-quickstart
npm init -y
npm install orimusu-broker@next
npx orimusu-broker init --dir ./guard-ws
npx orimusu-broker try --dir ./guard-ws --yes
npx orimusu-broker doctor --dir ./guard-ws
```

- `init` creates `./guard-ws`: a practice owner SSH key, the Broker state, a signed charter, and a practice git repository. The directory must not exist yet.
- `try --yes` runs one protected push to that practice repository: the Broker issues an approval card, the owner key signs that exact card, the push runs, and the result is read back and checked in the journal. `--yes` signs the practice card without a prompt, so the commands also work in scripts and CI.
- `doctor` prints `PASS`, `WARN` or `FAIL` with one next step each. It never prints a key or a token.

This path uses the local `light` profile and practice data only. Before real credentials, read [QUICKSTART.md](QUICKSTART.md) and [Limitations](docs/LIMITATIONS.md). To approve from a browser instead, run `npx orimusu-broker approve --web --dir ./guard-ws`.

Enforce scoped delegation before an agent acts. Require human approval where policy demands it. Verify supported outcomes directly against the target system — while the Broker holds the credentials, not the agent. In the strict profile on Linux, the Broker runs as a separate OS user to isolate service credentials from the agent.

Verified against real services in recorded runs: a push and a pull request to real GitHub on 2026-12-14 ([recorded runs](docs/LIMITATIONS.md#linux-broker-pack-and-mcp-shell-040-rc1)) and a Slack post read back as `MATCH` on 2026-12-15 ([CHANGELOG.md](CHANGELOG.md)). Beyond these, on 2026-12-19 the same delegation, approval and verification engine was verified end to end against live APIs across all four action archetypes: a GitHub Issues state change, a Discord send, a Stripe Test Mode refund and an AWS S3 versioned delete ([four-archetype live API verification](docs/VERIFICATION.md#live-api-verification-of-the-four-archetypes-2026-12-19)).

![ORIMUSU Broker approval workflow demo](docs/assets/orimusu-broker-demo.gif)

## What it protects

Coding agents and automations push commits, post messages, delete files and call APIs with *your* credentials. If the agent holds the credential, a bug, a bad plan or a prompt injection can use it too.

ORIMUSU Broker puts a local Broker process and an **owner SSH-key approval boundary** between the AI agent and external side effects:

- **Within a signed, scoped grant:** the Broker runs the action automatically, within the grant's bounds (target, count and expiry).
- **When policy requires approval:** the Broker returns an approval **card** to the agent and runs nothing until a human signs that exact card with the owner SSH key, in the CLI (`node bin/guard.mjs approve --dir <ws>`) or the local Web UI (`node bin/guard.mjs approve --web --dir <ws>`).
- **Out of scope or rejected:** the request is refused fail-closed. A rejection is kept across restarts: identical retries are blocked and the agent is told `OWNER_DENIED` / `do_not_retry`.
- After execution, the Broker **reads the result back independently** where the operation supports it, and records the verdict in an HMAC-chained journal.

The CLI approval terminal needs a terminal; without one (scripts, pipes, CI) it signs nothing and fails closed.

ORIMUSU Broker is a technical preview for local evaluation, not a production-qualified product. See [Limitations](docs/LIMITATIONS.md).

## Try it in 5 minutes (`0.7.0-rc1` presets & integration surfaces)

Start from one of three ready-to-use argument-policy presets under `presets/` ([docs/PRESETS.md](docs/PRESETS.md)), or try the 1-minute local practice run below.

| Preset | Auto-runs (`LOGGED` / Grant v2) | SSH-signed approval (`APPROVE`) | Blocked fail-closed (`DENY`) |
|---|---|---|---|
| [`github-pr-guard`](presets/github-pr-guard.json) | Feature-branch PRs & `refs/heads/feature/*` pushes | `main`/`master` push (`HIGH`), branch delete (`HIGH`) | Force push, deleting `main`/`master`, unknown keys |
| [`outbound-allowlist`](presets/outbound-allowlist.json) | `*@example.com` email, `#eng-alerts` / `#ci-status` / `#release-notes` | Partner domains & `#general` / `#announcements` (`HIGH`) | External domains/channels, `cc`/`bcc`, unknown keys |
| [`refund-cap`](presets/refund-cap.json) | USD refunds `<= $50.00` under a signed Grant v2 | Refunds `> $50.00` (`HIGH`) or without a grant | Zero/negative amounts, non-USD, unknown keys |

```bash
node bin/guard.mjs presets list
node bin/guard.mjs presets init refund-cap --out ./refund-cap.json
```

- **MCP Gate argument-level policy**: attach a preset with `node bin/guard.mjs mcp wrap-config --config <client-mcp.json> --dir ~/guard-ws --arg-rules ./refund-cap.json` ([docs/MCP-ARG-POLICY.md](docs/MCP-ARG-POLICY.md)).
- **Local HTTP API + zero-dependency JS/TS & Python SDKs**: connect custom agents (LangGraph, OpenAI Agents SDK, scripts) over `127.0.0.1` with per-start 256-bit Bearer auth and the exact same Broker trust boundary ([docs/HTTP-SDK.md](docs/HTTP-SDK.md)).
- **Wave 1 foundational safety controls**: unified fail-closed Kill Switch (`guard kill-switch`), machine-readable 3-axis actuator assurance manifest, runtime Tool Poisoning / Rug Pull defense + output taint-fencing, and 12-quadrant attack resilience harness (`npm run test:matrix`; [docs/WAVE1-SAFETY.md](docs/WAVE1-SAFETY.md)).

## Try it in 1 minute

Needs Node.js 22.15 or newer, `git`, `/usr/bin/ssh-keygen` and a C compiler (`cc`). No account, no network, no sudo.

Commands on this page are written as `node bin/guard.mjs ...`, run from a clone or an extracted release tarball (`./bin/guard.mjs ...` works too). `guard` and `guard-mcp` are compatibility aliases of the package commands `orimusu-broker` and `orimusu-broker-mcp` (same files, same behavior).

```bash
node bin/guard.mjs init --dir ~/guard-ws      # owner key, Broker state, signed charter, MCP config with pins, client snippet
node bin/guard.mjs try --dir ~/guard-ws --yes # card -> owner signature -> push to a local practice repository -> read-back -> journal check
node bin/guard.mjs doctor --dir ~/guard-ws    # PASS / WARN / FAIL with one next step each; never prints a key or a token
```

`init` needs a directory that does not exist yet. On a terminal, `try` without `--yes` asks before it signs the practice card; without a terminal it signs nothing unless `--yes` is given. `try` can be repeated.

Prerequisites, supported systems and first-run problems: [QUICKSTART.md](QUICKSTART.md) and [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## Two main paths

Both paths use the **same** approval terminal: `node bin/guard.mjs approve --dir <ws>` shows cards from the Broker MCP server (`[mcp-broker]`) and from wrapped stdio MCP servers (`[mcp-gate]`) together (`y` approve, `n` reject, `s` show the full statement, `q` quit; high-risk cards need `approve <short-id>`). It needs a terminal.

For example, when an agent asks to push a commit, the approval terminal shows a human-first summary card like this and waits for one key:

```text
=== ORIMUSU Broker Approval Request ===
  Summary      : Push commits to refs/heads/feature/readme
  Action       : git.push_commits  [NORMAL · REVERSIBLE]
  Target       : git-commits:refs/heads/feature/readme
  What happens : push 1 commit to refs/heads/feature/readme in the practice repository
  Risk & Impact: External git ref update on git-commits:refs/heads/feature/readme; reversible via revert/force-push if allowed.
  Expires      : 12:15 JST (14m left)
  Details      : press [s] for Source, Pending ID, Statement hash, and full payload
[y] approve  [n] reject  [s] show full statement  [q] quit >
```

The top `Summary` is generated deterministically from the signed payload only (any agent-supplied note is shown separately under `Requester note (agent-supplied)`), `REVERSIBLE` is shown only when operation metadata confirms it, and high-risk cards ask you to type `approve <short-id>` instead of `y`.

Prefer a browser over the terminal? Run the zero-dependency **local Web approval UI** instead (or alongside it):

```bash
node bin/guard.mjs approve --web --dir ~/guard-ws
```

In the browser you can inspect the target and the exact statement that will be signed, approve or reject each card, and review the decision history under `Recent Decisions`. The UI listens on `127.0.0.1` only, asks for a second confirmation on high-risk cards, and `--open` launches your default browser. Flags (`--port`, `--no-native-notify`, `GUARD_NO_NATIVE_NOTIFY=1`) and security details: [docs/MCP-QUICKSTART.md, Local Web approval UI](docs/MCP-QUICKSTART.md#local-web-approval-ui-guard-approve---web).

### Path 1: Broker MCP for Cursor / Claude Desktop

```bash
node bin/guard.mjs init --dir ~/guard-ws --client cursor   # or: --client claude (Claude Code), default: generic (Claude Desktop and other clients)
node bin/guard.mjs up --dir ~/guard-ws                     # start the Broker; stop it later with: node bin/guard.mjs down --dir ~/guard-ws
node bin/guard.mjs approve --dir ~/guard-ws               # in a separate terminal: approve or reject cards as they arrive
```

`init` writes a ready-to-paste snippet into `~/guard-ws/client/` (`cursor-mcp.json`, `claude-code.txt` or `mcp-client.json`). It never edits your client's own files. The snippet names the absolute path of the Node binary that ran `init`, so GUI apps such as Cursor.app and Claude Desktop still find Node. Start the Broker with `up` before using the snippet: without a running Broker every call is refused.

The Broker MCP server (`bin/guard-mcp.mjs`) offers the agent a fixed, pinned table of tools. Each gated tool returns a card first and runs through the Broker only after you approve. Client configs, pinning and errors: [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md).

### Path 2: Wrap existing stdio MCP servers

```bash
node bin/guard.mjs mcp wrap-config --config <client-mcp.json> --dir ~/guard-ws   # backs the file up, then points each stdio server at the gate
node bin/guard.mjs pin mcp --dir ~/guard-ws                                     # owner-signs the tool definitions and levels you decide
node bin/guard.mjs approve --dir ~/guard-ws                                     # the same approval terminal as Path 1
```

The generic MCP gate decides each tool call of a stdio MCP server at one of four levels: `ALLOW`, `LOGGED`, `APPROVE` or `DENY`. `wrap-config` starts with only `"*"` set to `DENY`, so nothing runs until you classify and pin the tools. A tool whose definition later changes, or that the pin does not know, is disabled until you review it and pin again. `node bin/guard.mjs mcp unwrap-config --config <client-mcp.json> --dir ~/guard-ws` restores the original file. By default the level applies to a whole tool; add `--arg-rules FILE` (or a preset from `presets/`) for deterministic argument-level rules, Grant v2 bindings, and HMAC journaling ([docs/MCP-ARG-POLICY.md](docs/MCP-ARG-POLICY.md), [docs/PRESETS.md](docs/PRESETS.md)). Details: [docs/MCP-QUICKSTART.md, section 13](docs/MCP-QUICKSTART.md#13-generic-mcp-gate-put-any-stdio-mcp-server-behind-the-guard).

## Add operations

### Built-in operations (`guard add`)

```bash
node bin/guard.mjs add --list
node bin/guard.mjs add slack.post --dir ~/guard-ws --target "slack:ops-*"
```

`add --list` shows 13 built-in operations: `slack.post`, `discord.post`, `github.release`, `github.pr_create`, `http.request`, `mail.send`, `git.push`, `git.push_commits`, `file.delete`, `payment.refund`, `resource.delete`, `authority.grant` and `deploy.staging_release`. One `guard add` command updates the delegation, the Broker and MCP configuration, the tool-table pin and the signed charter, with no manual JSON editing. If a step fails part-way, it restores the previous files.

### Async operations and read-back verification (`deploy.staging_release`)

`deploy.staging_release` is the built-in example of an **async / long-running** operation. After your approval the Broker starts the deployment job and answers `started` with a `job_id` instead of waiting. The agent polls `guard_status` and sees `started` -> `running` -> a terminal result. When the job finishes, the Broker independently reads back the target environment:

- the approved environment runs the approved artifact SHA: `succeeded` (`verification: "MATCH"`, evidence tier `E3`);
- a different artifact or environment is running: `mismatch` (`ARTIFACT_SHA_MISMATCH` / `ENVIRONMENT_MISMATCH`), never reported as success;
- the job failed or timed out: `failed` (`JOB_FAILED` / `JOB_TIMED_OUT`). A Grant v2 reservation is kept on a timeout and on a failure that is not independently confirmed to be free of side effects; it is released only when a pre-start failure is independently verified as `side_effect_free` and `not_executed`.

```bash
node bin/guard.mjs add deploy.staging_release --dir ~/guard-ws --target "deploy:staging"
```

This was exercised end to end on Linux and on macOS `light` with Cursor MCP. See [examples/ops/staging-deploy/](examples/ops/staging-deploy/README.md) and [Common Spec v2, section 6](docs/COMMON-SPEC-V2.md#6-async--long-running-jobs-and-independent-read-back-verification).

### Custom operations

External operations can be added without editing `src/`, under the Common Spec v2 contract, and checked with the independent Conformance Kit. Four reference archetypes are included: [Money](examples/ops/stripe-test-refund/README.md), [State Change](examples/ops/ghstate-issue-update/README.md), [Delete](examples/ops/objstore-delete/README.md) and [Send](examples/ops/webhook-send/README.md). See [docs/ADD-OPERATION-GUIDE.md](docs/ADD-OPERATION-GUIDE.md) and [docs/COMMON-SPEC-V2.md](docs/COMMON-SPEC-V2.md).

## Supported platforms and security boundaries

| OS | Supported profiles | Notes |
|---|---|---|
| **Linux** | `light` and `strict` | `strict` runs the Broker as a separate OS user. Unix socket paths: 107 usable bytes. |
| **macOS** (Apple Silicon / Intel) | `light` only | For local evaluation and development. Unix socket paths: 103 usable bytes. Check `SHA256SUMS` with `shasum -a 256 -c`. `--profile strict` fails closed (`GUARD_STRICT_LINUX_ONLY`). |
| **Windows** | **WSL2 (Linux)** only | Run inside WSL2 on the **Linux filesystem** (for example `~/guard-ws`, not `/mnt/c/...`; DrvFs fails closed with `GUARD_WSL_DRVFS`). Windows MCP clients connect through `wsl.exe`. Native Win32 fails closed with `GUARD_UNSUPPORTED_OS`. |

**`light` vs `strict`.** `guard init` uses the `light` profile by default: the agent, the MCP server and the Broker run as one OS user. Every card still needs your SSH signature, and the Broker checks it before anything runs. But a program that runs as this same OS user with a shell (your agent included) can read the Broker's files and any credential the Broker holds: **`light` does not isolate credentials from such an agent.** Before you add production credentials, use the `strict` profile on Linux, where the Broker runs as its own OS user: `node bin/guard.mjs init --profile strict --broker-user <name>` prints the root steps and never runs them. The approval check is made by the Broker software, not enforced by the operating system.

**Verified and not verified.** The offline test suites run on Linux. The MacBook Pro end-to-end path (Cursor MCP, `guard approve`, `deploy.staging_release` with SHA read-back) was checked on Apple Silicon. Runs against real GitHub and Slack are listed with their dates in [docs/LIMITATIONS.md](docs/LIMITATIONS.md#linux-broker-pack-and-mcp-shell-040-rc1) and the reference notes of earlier releases in [CHANGELOG.md](CHANGELOG.md); the 2026-12-19 live API verification of the four archetypes is recorded in [docs/VERIFICATION.md](docs/VERIFICATION.md#live-api-verification-of-the-four-archetypes-2026-12-19). A production deployment of the approval receiver, physical qualification of a dedicated Broker host, and general production readiness have not been verified. See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) and [SECURITY.md](SECURITY.md).

## Documentation

- [QUICKSTART.md](QUICKSTART.md): install from the release archive and connect a client.
- [docs/README.md](docs/README.md): documentation index by goal.
- [docs/PRESETS.md](docs/PRESETS.md): 5-minute quickstart for the 3 built-in argument-policy presets (`github-pr-guard`, `outbound-allowlist`, `refund-cap`).
- [docs/MCP-ARG-POLICY.md](docs/MCP-ARG-POLICY.md): deterministic argument-level MCP gate policies, Grant v2 bindings, and HMAC journals.
- [docs/HTTP-SDK.md](docs/HTTP-SDK.md): loopback HTTP API (`guard http-serve`) and zero-dependency JS/TS & Python SDKs.
- [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md): MCP clients, pinning, the generic MCP gate, light and strict profiles.
- [docs/REMOTE-APPROVAL.md](docs/REMOTE-APPROVAL.md): production-hardened HTTPS/mTLS remote approval, multi-approver `allowed_signers` + KRL attribution, and Slack relay.
- [docs/STRICT-DEPLOY.md](docs/STRICT-DEPLOY.md): hardened Docker Compose & systemd `strict` deployment kits and fail-closed `guard deploy` preflight checks.
- [docs/V09-OPERATIONS.md](docs/V09-OPERATIONS.md): copy-pasteable local verification guides for v0.9 operational contracts (generic adapters, multi-tenant isolation, policy lifecycle/explain, key rotation, offline evidence bundles, backpressure, multi-step IFC, attenuated delegation, static policy verification, backup/WAL compaction, adaptive circuit breaker).
- [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md), [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md), [docs/PRIVACY.md](docs/PRIVACY.md).
- Licensed under the Apache License 2.0 ([LICENSE](LICENSE)).

## Compatibility and protocol identifiers

Version 0.4.0-rc1 renamed the external product surfaces to **ORIMUSU Broker** (package and archive `orimusu-broker`): the package name, the Web approval UI title and heading (`ORIMUSU Broker`), notification titles (`ORIMUSU Broker` / `HIGH RISK · ORIMUSU Broker`), the approval card header, CLI help, startup messages, the MCP client snippet key (`orimusu-broker`), and the public documentation.

These internal protocol identifiers stay unchanged so that signatures, pins and tool contracts remain compatible:

- MCP tool names (`guard_*` and the gated tool names) and the tool descriptions in the pinned tool table (`src/mcp/tool-table.mjs`), and the MCP server name `immune-guard-mcp` reported by `initialize` and bound into the tool-table pin.
- The signed statement header `IMMUNE-APPROVAL-v1` and the SSH signature namespaces (`immune-guard-*-v1`).
- Environment variables `GUARD_*` / `IMMUNE_*`, error codes, the gate metadata key `io.immune-guard/gate`, and the memory notice prefix `[IMMUNE Guard memory notice]`.
- Command names `guard` / `guard-mcp` (kept as aliases), file names such as `bin/guard.mjs`, and workspace and install path conventions (`~/guard-ws`, `~/.local/state/immune-guard`, `/etc/immune-guard`).

An MCP client entry saved earlier under the server key `immune-guard` keeps working; new snippets use `orimusu-broker`.

## Earlier releases

Earlier releases also shipped a separate Guard CLI package (`0.1.0-preview.4`, a local verdict harness with a simulated Broker) and a Discord Webhook pack. Their history is kept in [CHANGELOG.md](CHANGELOG.md); the Discord pack setup is in [docs/DISCORD-QUICKSTART.md](docs/DISCORD-QUICKSTART.md).

## Contact

Security reports: **security@orimusu.com**; see [reporting policy](SECURITY.md). Do not file sensitive vulnerability details in public issues.

## Wave 2: 5-Minute Shadow-to-Enforce, Outbound DLP & Framework Recipes

- **Run the offline <5-minute Wave 2 demo** (zero secrets, zero network): `node examples/wave2-quickstart.mjs`
- **Shadow -> Policy Draft -> CI Replay -> Enforce**: `node bin/guard.mjs policy draft`, `node bin/guard.mjs policy replay`, `node bin/guard.mjs policy enforce` (try with `examples/sample-shadow.jsonl`) — see [Wave 2 Adoption Guide](docs/WAVE2-ADOPTION.md)
- **Outbound DLP & Approval Fatigue Prevention UX**: deterministic secret & Luhn-validated PII detection (`block` / `sanitize`), 3-second approval summaries (`WHAT / TARGET / IMPACT / REVERSIBILITY`), burst cooldown, after-hours lock, and Wave 1 floor-preserving approval minimization.
- **SDK & Framework Recipes** (Claude Desktop, Cursor MCP, LangGraph, OpenAI Agents SDK): see [Integration Recipes](docs/recipes/README.md)

## Guarantee Boundaries & Known Limitations

What has been independently verified, and what has not, is listed in [docs/GUARANTEE-BOUNDARIES.md](docs/GUARANTEE-BOUNDARIES.md). In short:

- **Verified (independent, offline, Linux, on the Wave 2 baseline `f48be894`):** 1,475/1,475 automated tests passed (expanded to 1,491/1,491 in Wave 3 below, plus Stage A–C and v0.9 suites); the L1-L2 attack-blocking matrix blocked 12/12 attack quadrants and passed 5/5 legitimate operations; Wave 2 shadow-to-enforce policy (`draft` / `replay` / `enforce`), outbound DLP, the 3-second approval summary, the principal-bound cooldown, the fail-closed after-hours lock, and the 4 offline integration recipes plus the quickstart. In outbound DLP, basic PII detection is opt-in and defaults to `check_pii: false`; secrets are blocked by default.
- **Boundary:** `light` runs everything as one OS user and does not isolate credentials from an agent with a shell as that user; use `strict` (Linux, separate OS user) before real credentials. Seven out-of-scope operations are always hard-denied (`OUT_OF_SCOPE_OP_HARD_DENY`).
- **Not yet verified:** Wave 2 end-to-end runs against live external SaaS, real PATs or real webhooks; the Wave 2 additions on macOS and Windows/WSL2; measured human onboarding time; live multi-party signing for the after-hours lock (it fails closed with `APPROVAL_AFTER_HOURS_LOCKED`); see the L3-L5 scope below.


### L3-L5 Attacker Model, Residual Boundaries, and Release Guarantee Scope

This section is stated identically in this README, [docs/GUARANTEE-BOUNDARIES.md](docs/GUARANTEE-BOUNDARIES.md), and [docs/WAVE3-L3L5-DEFENSE.md](docs/WAVE3-L3L5-DEFENSE.md).

#### 1. L3-L5 attacker model

- **L3**: advanced obfuscation, split/chunked execution, and covert channels.
- **L4**: audit/state tampering, sustained probing, and upstream response anomalies.
- **L5**: TOCTOU races and OS/filesystem boundary attacks.

#### 2. Two residual unresolved boundaries

- **`L5-06`**: Direct file reads by a same-UID process in `light` mode belong to the `strict` OS/container isolation layer. An in-process broker running as the same OS user cannot stop another process of that same user from reading the Broker's files; this is not solvable by the broker alone. Use `strict` (separate OS user / container isolation) before real credentials.
- **`L5-10`**: The `FILE_NOT_FOUND` existence oracle on `file.delete` is an intentional UX tradeoff, so callers and operators can distinguish a missing target from a policy denial.

#### 3. Published release guarantee scope vs. unverified / out-of-scope areas

- **Verified (offline measured)**: **34/36 = 94.44%** of the L3-L5 adversarial bypass scenarios blocked (up from the **20/36 = 55.56%** baseline); **1,491/1,491** automated tests; the attack-blocking matrix blocks **12/12** attacks and allows **5/5** legitimate operations; **5/5** integration recipes + quickstart verified.
- **Unverified / out of scope**: `strict` mode real OS/container isolation (not yet live-benchmarked in production containers); probabilistic prompt-injection defense against external LLMs; and the 7 hard-denied out-of-scope operations (`src/actuators/domain-catalog.mjs`).

## Feedback & Issue Reporting

Tell us where setup got stuck, ask about a guarantee boundary, or share a workflow: see [docs/FEEDBACK-LOOP.md](docs/FEEDBACK-LOOP.md) for how reports are triaged into the next release. In the source repository, use the issue forms under `.github/ISSUE_TEMPLATE/`: `onboarding-friction.yml`, `security-boundary.yml` and `use-case-feedback.yml`. Suspected vulnerabilities go through the private process in [SECURITY.md](SECURITY.md), never a public issue.
