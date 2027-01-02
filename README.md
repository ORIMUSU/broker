# ORIMUSU Broker (`0.8.0-rc1`)

**Runtime execution control for AI agents.**

## 5-Minute Quickstart

From a clean directory to a verified, owner-approved execution. Needs Node.js 22.15 or newer, `git`, `/usr/bin/ssh-keygen` and a C compiler (`cc`). No account, no sudo, and no runtime npm dependencies. The install step downloads `orimusu-broker@next` (`0.8.0-rc1`, Apache-2.0).

```bash
mkdir broker-quickstart && cd broker-quickstart
npm init -y
npm install orimusu-broker@next
npx orimusu-broker init --dir ./guard-ws
npx orimusu-broker try --dir ./guard-ws --yes
npx orimusu-broker doctor --dir ./guard-ws
```

- `init` creates `./guard-ws`: a practice owner SSH key, the Broker state, a signed charter, and a practice git repository. The directory must not exist yet.
- `try --yes` runs one protected push to that practice repository: an in-process copy of the Broker's execution engine issues an approval card, the owner key signs that exact card, the push runs, and the result is read back and checked in the journal. `--yes` signs the practice card without a prompt, so the commands also work in scripts and CI. `try` does not go through the running Broker: it runs the execution engine inside its own process and writes a separate journal under `try-run/`. A successful `try` therefore does not check the path served by `guard up`.
- `doctor` prints `PASS`, `WARN` or `FAIL` with one next step each. It never prints a key or a token.

This path uses the local `light` profile and practice data only. Before real credentials, read [QUICKSTART.md](QUICKSTART.md) and [Limitations](docs/LIMITATIONS.md). To approve from a browser instead, run `npx orimusu-broker approve --web --dir ./guard-ws`.

Enforce scoped delegation before an agent acts. Require human approval where policy demands it. Verify supported outcomes directly against the target system — while the Broker holds the credentials, not the agent. In the strict profile on Linux, the Broker runs as a separate OS user to isolate service credentials from the agent.

Earlier versions were verified against real services in recorded runs: a push and a pull request to real GitHub on 2026-12-14 ([recorded runs](docs/LIMITATIONS.md#orimusu-broker-and-mcp-shell)) and a Slack post read back as `MATCH` on 2026-12-15 ([CHANGELOG.md](CHANGELOG.md)). Beyond these, on 2026-12-19 the same delegation, approval and verification engine was verified end to end against live APIs across all four action archetypes: a GitHub Issues state change, a Discord send, a Stripe Test Mode refund and an AWS S3 versioned delete ([four-archetype live API verification](docs/VERIFICATION.md#live-api-verification-of-the-four-archetypes-2026-12-19)). These runs predate the changes in `0.8.0-rc1`, which have been verified offline only.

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

## Try it in 5 minutes (`0.8.0-rc1` presets & integration surfaces)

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
- **Local HTTP API + zero-dependency JS/TS & Python SDKs**: connect custom agents (LangGraph, OpenAI Agents SDK, scripts) over `127.0.0.1` with per-start 256-bit Bearer auth and the same owner-signed policy and approval boundary ([docs/HTTP-SDK.md](docs/HTTP-SDK.md)).
- **Wave 1 foundational safety controls**: unified fail-closed Kill Switch (`guard kill-switch`), machine-readable 3-axis actuator assurance manifest, runtime Tool Poisoning / Rug Pull defense + output taint-fencing, and an attack matrix run through the normal entries (`npm run test:matrix`; [docs/WAVE1-SAFETY.md](docs/WAVE1-SAFETY.md)).

## Try it in 1 minute

Needs Node.js 22.15 or newer, `git`, `/usr/bin/ssh-keygen` and a C compiler (`cc`). No account, no network, no sudo.

Commands on this page are written as `node bin/guard.mjs ...`, run from a clone or an extracted release tarball (`./bin/guard.mjs ...` works too). `guard` and `guard-mcp` are compatibility aliases of the package commands `orimusu-broker` and `orimusu-broker-mcp` (same files, same behavior).

```bash
node bin/guard.mjs init --dir ~/guard-ws      # owner key, Broker state, signed charter, MCP config with pins, client snippet
node bin/guard.mjs try --dir ~/guard-ws --yes # card -> owner signature -> push to a local practice repository -> read-back -> journal check
node bin/guard.mjs doctor --dir ~/guard-ws    # PASS / WARN / FAIL with one next step each; never prints a key or a token
```

`init` needs a directory that does not exist yet. On a terminal, `try` without `--yes` asks before it signs the practice card; without a terminal it signs nothing unless `--yes` is given. `try` can be repeated. `try` does not go through the running Broker: it runs the execution engine inside its own process and writes a separate journal under `try-run/`. A successful `try` therefore does not check the path served by `guard up`.

Prerequisites, supported systems and first-run problems: [QUICKSTART.md](QUICKSTART.md) and [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## Two main paths

Both paths use the **same** approval terminal: `node bin/guard.mjs approve --dir <ws>` shows cards from the Broker MCP server (`[mcp-broker]`) and from wrapped stdio MCP servers (`[mcp-gate]`) together (`y` approve, `n` reject, `s` show the full statement, `q` quit; high-risk cards need `approve <short-id>`). It needs a terminal.

For example, when an agent asks to push a commit, the approval terminal shows a human-first summary card like this and waits for one key:

```text
=== ORIMUSU Broker Approval Request ===
  Summary      : Push commits to refs/heads/feature/readme
  Action       : git.push_commits  [NORMAL]
  Target       : git-commits:refs/heads/feature/readme
  What happens : push 1 commit to refs/heads/feature/readme in the practice repository
  Risk class   : state_change · compensatable
  Risk & Impact: External git ref update on git-commits:refs/heads/feature/readme; can be undone only by a later compensating change.
  Expires      : 12:15 JST (14m left)
  Details      : press [s] for Source, Pending ID, Statement hash, and full payload
[y] approve  [n] reject  [s] show full statement  [q] quit >
```

The top `Summary` is generated deterministically from the signed payload only and amount, currency, risk and reversibility come only from signed structured fields and the operation manifest. The agent's text is shown separately under `Agent's description (agent-supplied)`, `REVERSIBLE` is shown only when operation metadata confirms it, and high-risk cards ask you to type `approve <short-id>` instead of `y`.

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

`add --list` shows 13 built-in operations: `slack.post`, `discord.post`, `github.release`, `github.pr_create`, `http.request`, `mail.send`, `git.push`, `git.push_commits`, `file.delete`, `payment.refund`, `resource.delete`, `authority.grant` and `deploy.staging_release`. The actuator registry (`src/actuators/index.mjs`) has 15 operation kinds: these 13, except `deploy.staging_release`, which is loaded from an external manifest, plus `file.write`, `file.move` and `mcp.call`, which `guard add` does not offer. One `guard add` command updates the delegation, the Broker and MCP configuration, the tool-table pin and the signed charter, with no manual JSON editing. If a step fails part-way, it restores the previous files.

**Practice and local-only operations.** `http.request`, `mail.send`, `payment.refund`, `resource.delete` and `authority.grant` are practice operations. They talk only to a mock backend on the loopback address `127.0.0.1` and do not reach Stripe, a mail provider or any other real service. `deploy.staging_release` is a practice example written for the bundled mock staging server; it is not an integration with a real deployment service, although its adapter does not itself restrict the configured URL to loopback. `guard add` marks these operations as practice.

### Async operations and read-back verification (`deploy.staging_release`)

`deploy.staging_release` is the built-in practice example of an **async / long-running** operation, run against a mock staging server. After your approval the Broker starts the deployment job and answers `started` with a `job_id` instead of waiting. The agent polls `guard_status` and sees `started` -> `running` -> a terminal result. When the job finishes, the Broker independently reads back the target environment:

- the approved environment runs the approved artifact SHA: `succeeded` (`verification: "MATCH"`, evidence tier `E3`);
- a different artifact or environment is running: `mismatch` (`ARTIFACT_SHA_MISMATCH` / `ENVIRONMENT_MISMATCH`), never reported as success;
- the job failed or timed out: `failed` (`JOB_FAILED` / `JOB_TIMED_OUT`). A Grant v2 reservation is kept on a timeout and on a failure that is not independently confirmed to be free of side effects; it is released only when a pre-start failure is independently verified as `side_effect_free` and `not_executed`.

```bash
node bin/guard.mjs add deploy.staging_release --dir ~/guard-ws --target "deploy:staging"
```

This was exercised end to end on Linux and on macOS `light` with Cursor MCP in an earlier version. See [examples/ops/staging-deploy/](examples/ops/staging-deploy/README.md) and [Common Spec v2, section 6](docs/COMMON-SPEC-V2.md#6-async--long-running-jobs-and-independent-read-back-verification).

### Custom operations

External operations can be added without editing `src/`, under the Common Spec v2 contract, and checked with the independent Conformance Kit. Four reference archetypes are included: [Money](examples/ops/stripe-test-refund/README.md), [State Change](examples/ops/ghstate-issue-update/README.md), [Delete](examples/ops/objstore-delete/README.md) and [Send](examples/ops/webhook-send/README.md). See [docs/ADD-OPERATION-GUIDE.md](docs/ADD-OPERATION-GUIDE.md) and [docs/COMMON-SPEC-V2.md](docs/COMMON-SPEC-V2.md).

## Supported platforms and security boundaries

| OS | Supported profiles | Notes |
|---|---|---|
| **Linux** | `light` and `strict` | `strict` runs the Broker as a separate OS user. Unix socket paths: 107 usable bytes. |
| **macOS** (Apple Silicon / Intel) | `light` only | For local evaluation and development. Unix socket paths: 103 usable bytes. Check `SHA256SUMS` (or `SHA256SUMS.dist` in an npm package) with `shasum -a 256 -c`. `--profile strict` fails closed (`GUARD_STRICT_LINUX_ONLY`). |
| **Windows** | **WSL2 (Linux)** only | Run inside WSL2 on the **Linux filesystem** (for example `~/guard-ws`, not `/mnt/c/...`; DrvFs fails closed with `GUARD_WSL_DRVFS`). Windows MCP clients connect through `wsl.exe`. Native Win32 fails closed with `GUARD_UNSUPPORTED_OS`. |

**`light` vs `strict`.** `guard init` uses the `light` profile by default: the agent, the MCP server and the Broker run as one OS user. Every card still needs your SSH signature, and the Broker checks it before anything runs. But a program that runs as this same OS user with a shell (your agent included) can read the Broker's files and any credential the Broker holds: **`light` does not isolate credentials from such an agent.** Before you add production credentials, use the `strict` profile on Linux, where the Broker runs as its own OS user: `node bin/guard.mjs init --profile strict --broker-user <name>` prints the root steps and never runs them. The approval check is made by the Broker software, not enforced by the operating system.

**Verified and not verified.** The offline test suites run on Linux. The MacBook Pro end-to-end path (Cursor MCP, `guard approve`, `deploy.staging_release` with SHA read-back) was checked on Apple Silicon in an earlier version. The changes in `0.8.0-rc1` were checked offline on Linux. Runs against real GitHub and Slack are listed with their dates in [docs/LIMITATIONS.md](docs/LIMITATIONS.md#orimusu-broker-and-mcp-shell) and the reference notes of earlier releases in [CHANGELOG.md](CHANGELOG.md); the 2026-12-19 live API verification of the four archetypes is recorded in [docs/VERIFICATION.md](docs/VERIFICATION.md#live-api-verification-of-the-four-archetypes-2026-12-19). A production deployment of the approval receiver, physical qualification of a dedicated Broker host, and general production readiness have not been verified. See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) and [SECURITY.md](SECURITY.md).

## Documentation

- [QUICKSTART.md](QUICKSTART.md): install from the release archive and connect a client.
- [docs/README.md](docs/README.md): documentation index by goal.
- [docs/PRESETS.md](docs/PRESETS.md): 5-minute quickstart for the 3 built-in argument-policy presets (`github-pr-guard`, `outbound-allowlist`, `refund-cap`).
- [docs/MCP-ARG-POLICY.md](docs/MCP-ARG-POLICY.md): deterministic argument-level MCP gate policies, Grant v2 bindings, HMAC journals, and information-flow tracking.
- [docs/HTTP-SDK.md](docs/HTTP-SDK.md): loopback HTTP API (`guard http-serve`) and zero-dependency JS/TS & Python SDKs.
- [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md): MCP clients, pinning, the generic MCP gate, light and strict profiles.
- [docs/REMOTE-APPROVAL.md](docs/REMOTE-APPROVAL.md): HTTPS/mTLS remote approval, opt-in for running cards the owner signed remotely, multi-approver `allowed_signers` + KRL attribution, and Slack relay.
- [docs/STRICT-DEPLOY.md](docs/STRICT-DEPLOY.md): reference Docker Compose and systemd deployment kits and fail-closed `guard deploy` preflight checks.
- [docs/V09-OPERATIONS.md](docs/V09-OPERATIONS.md): copy-pasteable local verification guides for v0.9 operational contracts (custom operations, server-side tenant for stops and budgets, policy diffs, snapshots and explain, key rotation, offline evidence bundles, load limit, information-flow tracking, narrowing delegation and grant chains, policy verification, signed backup/restore, circuit breaker).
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

The gate and HTTP journal is split into sealed segments after it passes 256 KiB. Existing journals are continued as they are; once split, an older version cannot continue them. `guard journal gate --json` also reports `chain.sealed_segments` and `chain.head`.

A Broker `anchor` set to `high_risk` or `all` now also anchors the MCP gate and HTTP journal and their signed pins. Those pins need to be signed again with `guard pin mcp` and `guard pin http` before they are used with the anchor.

Other changes in `0.8.0-rc1`:

- The workspace kill switch now applies to every execution entry, including actuate under `guard up` and `guard try`. Only the owner key pinned for the workspace can release it. On an earlier workspace, run `guard kill-switch init --dir DIR` once.
- Information-flow tracking is on by default on actuate, the MCP gate and HTTP. `guard ifc` shows, releases and clears labels.
- The MCP and HTTP pins now cover the safety settings. After upgrading, sign them again with `guard pin mcp` and `guard pin http`.
  - **Decisions of an earlier MCP pin.** When `guard pin mcp` re-signs a pin written by an earlier version (such as `0.7.0-rc1`), it keeps each decision of that pin, including one made with `--decide`, if the earlier pin's signature verifies against the trusted owner key, the tool definition hash is unchanged, and the policy hash recorded in that pin for the server (`policy_sha256`: the class rules, memory settings and argument rules of that server) equals the current policy of the server. The comparison uses canonical JSON, so a different key order alone is not a change. It prints each kept decision, for example `kept payments/stripe_refund = APPROVE`. A tool whose definition hash changed is set to `DENY`, and the output names the tool and the hash change. If the policy hash differs, the decisions of that server are not kept: each such tool is set to `DENY`, the output names the tool and both policy hashes, and the re-sign still completes, so the tool stays blocked until the owner decides it again with `--decide`. When the workspace keeps a policy snapshot whose policy matches the earlier pin's hash, the output lists the policy changes (added, removed and changed keys or values). A workspace made by `0.7.0-rc1` has no such snapshot, because `0.7.0-rc1` never wrote `policy-history`: the earlier pin stores only the policy hash, so the previous policy cannot be reconstructed and no rule-level diff is available. In that case the output says so and prints the current rules of the server for review. If the earlier pin records no policy hash, no decision is kept: every tool of that pin is set to `DENY`, and the output says why and how to decide again. A tool that the earlier pin did not list follows the usual rules. If the earlier pin or its signature does not verify against the trusted owner key, nothing is pinned: the command stops with `MCP_PIN_SIGNATURE_INVALID` and leaves the pin files as they are.
  - **Deciding again.** To change a kept decision, or to decide a tool that became `DENY`, run `guard pin mcp --dir DIR --decide SERVER/TOOL=LEVEL` with `LEVEL` one of `ALLOW`, `LOGGED`, `APPROVE` or `DENY`, for example `guard pin mcp --dir DIR --decide payments/stripe_refund=APPROVE`. A later `guard pin mcp` without `--decide` on a pin written by `0.8.0-rc1` applies the class table of `gate.json` again, as before.
  - **The `install pin` warning after migration.** After an upgrade, `guard doctor --dir DIR` can report `WARN  install pin  this install changed since guard init`. `guard init` records, in `DIR/mcp/guard-mcp.json`, the directory of the Broker install that created the workspace (`guard_wiring.s4_dir` and `guard_wiring.host_module`) and a digest of that install's `src/` tree (`guard_wiring.s4_src_sha256`). `doctor` compares the recorded digest with the `src/` tree of the Broker that runs `doctor`. The warning means that this digest differs, which is expected when the workspace was created by an earlier version or by a Broker in another directory. It is a warning, not a failure, and `doctor` still ends with `OK` if nothing fails. No command updates this record in an existing workspace: `guard init` refuses a directory that is not empty (`GUARD_DIR_NOT_EMPTY`). The warning's next step says: "expected after an upgrade or when the workspace was made by a Broker in another directory; no command updates it in an existing workspace (guard init refuses a non-empty directory). See README \"Compatibility and protocol identifiers\", or create a new workspace with guard init --dir NEW_DIR". The warning goes away if you create a new workspace with `guard init` using `0.8.0-rc1`. In the `light` profile you can otherwise leave it as it is. A `strict` deployment that uses `guard_wiring` loads the Guard from the recorded `s4_dir` and checks the recorded digest, so check that these paths and the digest name the `0.8.0-rc1` install before you rely on it.
  - A workspace without an MCP gate has no MCP pin to sign again; `guard pin mcp` then stops with `MCP_CONFIG_MISSING`.
- `guard-mcp --version` and `mcp-shell-admin --version` now print the package version after the shell version.
- The assurance floor `multi_party` is now named `critical_approval`; the old name is still accepted.
- `guard policy draft` leaves PII checks and cooldown off, as the defaults do.

### Modules removed in 0.8.0-rc1

- `src/security/distributed-store.mjs`, `src/security/distributed-coordinator.mjs`, `compactDistributedStoreWal`, `tools/load-test-stageC.mjs`, `docs/STAGE-C-LOAD-AND-HA.md` and `docs/POSTGRESQL-SCHEMA.sql`.
- `src/integrations/enterprise-adapters.mjs` (OIDC, KMS and SIEM contracts) and `src/integrations/generic-action-adapters.mjs`. Add custom operations with an external manifest ([Add an operation](docs/ADD-OPERATION-GUIDE.md)) or `mcp.call`. External adapter authors must restrict destinations themselves.
- `src/webhook-sink.mjs`: import `createDiscordWebhookSink` from `src/delegated-sink.mjs`.
- `src/denial-store-client.mjs`, the Broker operations `denial_append` and `denial_rows`, and the `createGuard` option `denialStore` (passing it fails with `DENIAL_STORE_REMOVED`). Human denials persist in the execution engine's journal and the MCP gate's deny store.
- `createKillSwitchRuntime`: use `engageKillSwitch`, `releaseKillSwitch`, `checkKillSwitch` and `getKillSwitchStatus`.
- `buildSlackApprovalPayload`: the Slack relay only receives callbacks.
- `src/security/tx-coordinator.mjs` and its mock adapter, `MultiTenantBrokerHost`, `tools/live-e2e-harness.mjs`, `docs/STAGE-A2-TRANSACTION-CONTROL.md` and `docs/STAGE-B1-LIVE-E2E.md`. Operations run through the execution engine (`src/actuate.mjs`), the MCP gate or the HTTP surface. `tools/guard-live-e2e.mjs` in the source repository checks external services.
- The release package no longer includes `tools/bench-stageA.mjs`, `tools/check-platform-compat.mjs`, `tools/generate-supply-chain.mjs`, `tools/guard-live-e2e.mjs` and `tools/live-e2e-brief.mjs`. Like `tools/run-tests.mjs`, they are repository-only and remain in the source repository for development and release work.
- `BackpressureController`, `BackpressureGuard` and `MultiWindowRateLimiter`: The Broker handles at most 64 outstanding `actuate`, `actuate_prepare` and `webhook_send` requests at once, and the HTTP surface at most 64 authenticated requests. Beyond that a request is refused before anything is recorded or spent (`BROKER_OVERLOADED`, HTTP 503 `HTTP_OVERLOADED`). Only requests in progress count: an open connection holds no slot, and HMAC, health, status and owner operations are not limited. Each MCP gate process handles its requests one at a time, and the MCP shell refuses requests beyond 16 in progress. Multi-window rate limiting is part of `approval_ux.cooldown`.
- `AdaptiveCircuitBreaker` was replaced by a circuit breaker that is always on: After 10 failures in a row on one operation kind (`actuate`) or one server (HTTP), new executions there are refused with `CIRCUIT_BREAKER_OPEN` for 60 seconds. Then one trial call is let through: success closes the breaker and another failure opens it again.
- `src/observability/telemetry.mjs`: use `guard-metrics --prometheus` or `--otlp`, and the Broker `notify` hook with `"format": "otlp"` ([metrics](docs/MCP-QUICKSTART.md#10-approval-fatigue-metrics-guard-metrics)). Tracing and OTLP delivery over HTTP were removed.
- `TenantIsolationManager` and the scope-check functions of `src/security/tenant-isolation.mjs`: the module now resolves the server-configured tenant used for kill-switch stops and budgets ([details](docs/V09-OPERATIONS.md#4-server-side-tenant-for-stops-and-budgets-tenant-isolationmjs)). This is not full multi-tenant isolation.
- `src/security/backup-compaction.mjs`: use `guard backup` ([details](docs/V09-OPERATIONS.md#11-signed-workspace-backup-and-restore-guard-backup)).
- `src/security/delegation-attenuation.mjs`: use a `parent` in `delegations.json` or `guard grant issue --parent` ([details](docs/V09-OPERATIONS.md#9-narrowing-chains-of-delegations-and-grants)).
- `dryRunPolicyMigration`, the checkpoint and snapshot functions of `src/security/policy-migration.mjs` and `verifyPolicyInvariants` / `assertPolicyInvariants` of `src/security/policy-verifier.mjs`, which read a policy format of their own: use `guard policy diff|snapshot|drift|rollback|explain|verify` on `gate.json` ([details](docs/V09-OPERATIONS.md#5-policy-snapshots-drift-rollback-and-explain-policy-migrationmjs)).
- The conformance kit now drives the normal entries and reports the default and opt-in configurations apart. Its report schema is `orimusu-broker-conformance-v2`, and the earlier suite names were replaced ([details](docs/CONFORMANCE-KIT.md)).

## Earlier releases

Earlier releases also shipped a separate Guard CLI package (`0.1.0-preview.4`, a local verdict harness with a simulated Broker) and a Discord Webhook pack. Their history is kept in [CHANGELOG.md](CHANGELOG.md); the Discord pack setup is in [docs/DISCORD-QUICKSTART.md](docs/DISCORD-QUICKSTART.md).

## Contact

Security reports: **security@orimusu.com**; see [reporting policy](SECURITY.md). Do not file sensitive vulnerability details in public issues.

## Wave 2: 5-Minute Shadow-to-Enforce, Outbound DLP & Framework Recipes

- **Run the offline <5-minute Wave 2 demo** (zero secrets, zero network): `node examples/wave2-quickstart.mjs`
- **Shadow -> Policy Draft -> CI Replay -> Enforce**: `node bin/guard.mjs policy draft`, `node bin/guard.mjs policy replay`, `node bin/guard.mjs policy enforce` (try with `examples/sample-shadow.jsonl`), with verification, snapshots and rollback through `guard policy verify|diff|snapshot|drift|rollback|explain` — see [Wave 2 Adoption Guide](docs/WAVE2-ADOPTION.md)
- **Outbound DLP & Approval Fatigue Prevention UX**: secrets are blocked by default. PII detection, sanitize mode, burst cooldown, the after-hours lock and approval minimization are opt-in; sanitize and minimization exist only on the MCP gate and HTTP ([defaults and entries](docs/WAVE2-ADOPTION.md#defaults-and-entries)). Approval cards show a 3-second summary (`WHAT / TARGET / IMPACT / REVERSIBILITY`).
- **SDK & Framework Recipes** (Claude Desktop, Cursor MCP, LangGraph, OpenAI Agents SDK): see [Integration Recipes](docs/recipes/README.md)

## Guarantee Boundaries & Known Limitations

What has been verified, and what has not, is listed in [docs/GUARANTEE-BOUNDARIES.md](docs/GUARANTEE-BOUNDARIES.md). In short:

- **Verified (offline, Linux):** the attack matrix and conformance kit run through the Broker socket of `guard up`, the MCP gate, `guard http-serve` and the `guard` CLI ([report](docs/WAVE1-MATRIX-REPORT.md)). The kill switch, secrets DLP and information-flow tracking are on by default. PII detection, cooldown, the after-hours lock, witnesses and the actuate cumulative budget are opt-in ([defaults and entries](docs/WAVE2-ADOPTION.md#defaults-and-entries)).
- **Boundary:** `light` runs everything as one OS user and does not isolate credentials from an agent with a shell as that user; use `strict` (Linux, separate OS user) before real credentials. Seven out-of-scope operations are hard-denied by name (`OUT_OF_SCOPE_OP_HARD_DENY`). On the MCP gate and HTTP this applies only to tools whose `arg_rules` declare that `op_kind` ([details](docs/GUARANTEE-BOUNDARIES.md#out-of-scope-hard-denied-operations)).
- **Not yet verified:** the changes in `0.8.0-rc1` against live external SaaS, real PATs or real webhooks, or on macOS and Windows/WSL2; operation with two real OS users; measured human onboarding time; live multi-party signing for the after-hours lock (it fails closed with `APPROVAL_AFTER_HOURS_LOCKED`); see the L3-L5 scope below.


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

- **Verified (offline measured on Linux through the normal entries)**: the attack matrix blocks **90/90** cases with the default configuration and **37/37** with opt-in protections or added operations, and passes **30/30** legitimate operations and control checks. The conformance kit built on that matrix passed **13/13** suites from an extracted npm package. The earlier **34/36** L3-L5 figure and the **1,491/1,491** test count were measured on the Wave 3 tree before these defenses were connected to the normal entries; they are history and do not describe the current tree.
- **Unverified / out of scope**: `strict` mode real OS/container isolation (not yet live-benchmarked in production containers); probabilistic prompt-injection defense against external LLMs; and the 7 hard-denied out-of-scope operations (`src/actuators/domain-catalog.mjs`).

## Feedback & Issue Reporting

Tell us where setup got stuck, ask about a guarantee boundary, or share a workflow: see [docs/FEEDBACK-LOOP.md](docs/FEEDBACK-LOOP.md) for how reports are triaged into the next release. In the source repository, use the issue forms under `.github/ISSUE_TEMPLATE/`: `onboarding-friction.yml`, `security-boundary.yml` and `use-case-feedback.yml`. Suspected vulnerabilities go through the private process in [SECURITY.md](SECURITY.md), never a public issue.
