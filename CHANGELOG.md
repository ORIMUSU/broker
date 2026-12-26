# Changelog

## 0.7.0-rc1 — 2026-12-27 — v0.9 Hardening & Empirical Verification Release Candidate

- **Hardening & Operations (Waves 1–6):** Multi-process crash recovery and lock safety, operational contracts, zero-base install & `0.6.0-rc2` state upgrade continuity, tenant isolation, policy migration, offline audit evidence bundles, long-term hardening (backup compaction, multi-step IFC flow guard, static policy invariant verifier, adaptive circuit breaker, Ed25519 delegation attenuation), and CLI `--help` / `--version` polish across all five `bin/` helpers.
- **Empirical Verification:** Multi-process soak/fault-injection testing, offline loopback dry-run suite, and live Stripe Test Mode `COMMITTED` end-to-end verification (zero real spend, independent GET read-back, signed witness & offline evidence bundle verification, zero secret leakage).
- **Version:** Bumped package version and current-version headings/defaults from `0.6.0-rc2` to `0.7.0-rc1`. The frozen MCP shell version (`src/mcp/tool-table.mjs`, `69eb0828`) remains `0.4.0-rc1` byte-identical.

## 0.6.0-rc2 — 2026-12-26 — Stage A–C Technical Completion Release Candidate

### Added
- **Stage A (Execution Semantics & Policy Hardening):** Canonical policy schema and fail-closed validator, idempotency and two-phase budget reservation, UNKNOWN reconciliation via independent read-back, and strict fail-closed argument/domain policy enforcement.
- **Stage B (Verification, Governance & Conformance):** Live external API E2E harness (`tools/live-e2e-harness.mjs`), Governance Core Invariant Checker (`src/security/governance-invariants.mjs`, `config/governance-manifest.json`), and self-contained Conformance Kit (`tools/conformance-kit.mjs`, 7/7 `CONFORMANT`).
- **Stage C (Distributed Coordination, Multi-Tenant Isolation, HA, Observability & Supply Chain):** Atomic distributed store/coordinator with monotonic fencing tokens (`STALE_FENCING_TOKEN`), PostgreSQL schema specification (`docs/POSTGRESQL-SCHEMA.sql`), strict multi-tenant namespace isolation, bounded backpressure & SIGKILL HA failover verification, Prometheus + OTLP telemetry (`src/observability/telemetry.mjs`), OIDC/Vault-KMS/SIEM enterprise adapters (`src/integrations/enterprise-adapters.mjs`), deterministic CycloneDX 1.5 SBOM & SLSA v1.0 Provenance generator (`tools/generate-supply-chain.mjs`), and explicit guarantee boundaries (`docs/GUARANTEE-BOUNDARIES.md`).

### Changed
- **Version:** Bumped package version and current-version headings/defaults from `0.6.0-rc1` to `0.6.0-rc2`. The frozen MCP shell version (`src/mcp/tool-table.mjs`, `69eb0828`) remains `0.4.0-rc1` byte-identical.
## 0.6.0-rc1 — 2026-12-24 — v0.6 Offline Audit Polish (Presets, Version, Packaging)

### Added
- **Built-in presets from 0.5.0-rc1 (F1):** `presets/` (`github-pr-guard`, `outbound-allowlist`, `refund-cap`), `docs/PRESETS.md`, the `guard presets list | init` CLI, `--suite presets`, and the README presets section. v0.6 was branched before the presets commit, so a v0.5.0-rc1 user who upgraded lost them.
- **`strict-check.json` sample (F4):** shipped at the repository root, the path that `docs/STRICT-DEPLOY.md` uses (`--config ./strict-check.json`). The guide now documents every field. On a host without the strict layout the sample loads and the check reports a structured fail-closed `FAIL` (exit 1) instead of `ENOENT` (exit 2).
- **Regression tests:** `test/v06-polish-f1-f4.test.mjs` covers F1–F4 and the npm tarball contents and links.

### Changed
- **Version (F2):** `package.json`, `guard --version`, `guard --help`, and the README, QUICKSTART and docs headings now say `0.6.0-rc1`. The MCP shell version (`guard-mcp --version`, `SERVER_VERSION` in `src/mcp/tool-table.mjs`) stays `0.4.0-rc1`, because that file is kept byte-identical so the tool-table pin does not change (see `docs/VERSIONING.md`).
- **README argument policy (F3):** the sentence saying the level applies to a whole tool, not to individual arguments, is replaced by the accurate description of `--arg-rules FILE` and the presets, linking `docs/MCP-ARG-POLICY.md`.
- **npm tarball:** `package.json` `"files"` now includes `presets`, `strict-check.json` and `deploy` (Docker/Compose and systemd kits, which contain no secrets), so every relative Markdown link in the packaged docs resolves.
- **Release pack check:** `packaging/build-rc-pack.sh` checks `guard-mcp --version` and `mcp-shell-admin --version` against the frozen MCP shell version, and still checks `guard --version` against `package.json`. It also requires the presets, `strict-check.json` and `deploy/` files in the tarball.

## Unreleased (v0.6 Phase 6B) — 2026-12-23 — Strict Profile Deployment Package (Docker / systemd / Preflight CLI)

### Added
- **Hardened Docker & Docker Compose deployment kit (`deploy/docker/`):**
  - `Dockerfile` (non-root `orimusu-broker` `10001:10001`, `openssh-client`, selective `COPY` with `.dockerignore` so zero secrets are baked, read-only rootfs compatible, non-secret `HEALTHCHECK`).
  - `docker-compose.strict.yml` separating `broker` (`10001:10001`, Docker `secrets:` `mode: 0400`) from `agent` (`10002:10002`, zero secrets and zero `broker_state` mounts), both with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit`, and restricted `tmpfs`.
  - Placeholder-only `.env.example` and `deploy/docker/README.md`.
- **Hardened systemd deployment kit (`deploy/systemd/`):**
  - `orimusu-broker.service`, `orimusu-broker-remote-approve.service`, `orimusu-broker.sysusers.conf`, and `orimusu-broker.tmpfiles.conf` enforcing `User=orimusu-broker`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `NoNewPrivileges=yes`, empty `CapabilityBoundingSet=`/`AmbientCapabilities=`, `UMask=0077`, `LockPersonality=yes`, `RestrictNamespaces=yes`, `LoadCredential=`, and documented Node.js V8 JIT `MemoryDenyWriteExecute=no` trade-off.
- **Fail-closed strict preflight auditor & dry-run/render CLI (`src/deploy/strict-preflight.mjs`, `src/cli/guard-deploy-cli.mjs`, `guard deploy`):**
  - `guard deploy check-strict --config FILE [--json]` rejects root UID, `brokerUid === agentUid` collision, over-permissive directories (`0755`) or secret files (`0644`), symlink escapes (`lstat` + component walk + `realpath` + `O_NOFOLLOW`), missing/empty/invalid `allowed_signers`, plaintext non-loopback remote approval configs, raw secret env leaks, and prototype pollution.
  - `guard deploy init-systemd [--dry-run] [--render DIR]` and `guard deploy init-docker [--dry-run] [--render DIR]` run completely unprivileged with zero `sudo` and zero host modifications.
- **Documentation & `--suite deploy` regression (`docs/STRICT-DEPLOY.md`, `test/deploy/`):**
  - Offline/local automated tests verifying Docker/Compose invariants, systemd unit hardening directives, and fail-closed preflight & dry-run/render CLI behavior.

## Unreleased (v0.6 Phase 6A) — 2026-12-23 — Production-Grade Remote Approval

### Added
- **Multi-approver `sshsig` verification & revocation (`src/remote/multi-approver.mjs`):**
  - Parses multi-principal `allowed_signers`, computes `SHA256:...` SSH key fingerprints, identifies signer principal via `ssh-keygen -Y find-principals`, checks OpenSSH KRL (`-r`) and revoked-fingerprints lists (`403 REVOKED_KEY`), rejects unregistered keys (`403 UNREGISTERED_KEY`), and independently verifies Exact Statements via `ssh-keygen -Y verify`.
  - Records `approver_principal`, `approver_key_fingerprint`, `statement_sha256`, `challenge_nonce_sha256`, `channel`, and `verified_at` in both the persisted approval record and the chained HMAC journal.
- **Production-hardened Remote Approval Server (`src/remote/remote-approve-server.mjs`, `src/cli/guard-remote-cli.mjs`, `guard remote-approve`):**
  - Enforces native HTTPS (`--tls-cert`/`--tls-key`, optional mTLS `--tls-ca`) or explicit `--trust-proxy-https` with trusted proxy peer + `X-Forwarded-Proto: https` on non-loopback binds; plaintext non-loopback bind fails closed at startup (`REMOTE_TLS_REQUIRED`).
  - Enforces strict `Host` allowlist (`403`), `Origin`/CSRF protection with zero permissive CORS (`403`), `Content-Type` (`415`), body byte cap (`413`), prototype-pollution rejection (`400`), per-IP rate limiting (`429`), restart-persistent single-use `challenge_nonce` replay rejection (`409`), tamper rejection (`409`), and TTL expiry (`410`).
  - Remote Web `deny` transitions fail-closed to restart-persistent `OWNER_DENIED` (`do_not_retry: true`) shared with the MCP gate and HTTP surface.
- **Offline-verifiable Slack relay (`src/remote/slack-relay.mjs`):**
  - Secret-free Slack Block Kit notification payload builder and `X-Slack-Signature` (`v0=HMAC-SHA256` + `timingSafeEqual`) + `±300s` timestamp + replay-cache verifier.
  - Preserves the cryptographic signing boundary: Slack `approve` never approves directly (guides approver to `ssh-keygen -Y sign`), while verified Slack `deny` transitions fail-closed to persistent `OWNER_DENIED`.
- **Documentation & `--suite remote` regression (`docs/REMOTE-APPROVAL.md`, `test/remote/`):**
  - Automated tests covering real local OpenSSL HTTPS & mTLS, real `ssh-keygen -Y sign` multi-approver & KRL revocation, HTTP/proxy hardening, and simulated Slack webhook verification.

## Unreleased (v0.5 Phase 5B) — 2026-12-23 — Local HTTP API Surface & Thin Zero-Dependency SDKs

### Added
- **Loopback-only Local HTTP API Server (`src/http/http-surface.mjs`, `src/cli/guard-http-cli.mjs`, `guard http-serve`):**
  - Strictly binds to `127.0.0.1` only (non-loopback bind attempts fail closed with `HTTP_NON_LOOPBACK_BIND`).
  - Per-start 256-bit random Bearer token verified in constant time (`crypto.timingSafeEqual`), strict `Host` validation, browser cross-origin `Origin` / `Sec-Fetch-Site` rejection (`403`, no CORS headers), strict `Content-Type: application/json` (`415`), request body byte limit (`413`), and deep prototype-pollution rejection (`__proto__`, `constructor`, `prototype`).
  - Reuses the exact Phase 5A / Broker shared trust boundary: persistent `OWNER_DENIED` / `do_not_retry`, deterministic argument-level policy (`evaluateArgPolicy`), owner-signed Grant v2 budget ledger, WYSIWYS approval cards compatible with both CLI (`guard mcp approve` / `guard mcp deny`) and local Web UI (`guard approve --web`), post-execution read-back verification (`MATCH` / `MISMATCH` / `UNVERIFIED`), and tamper-evident chained HMAC-SHA256 journal.
  - Endpoints: `GET /v1/health`, `POST /v1/actions/propose`, `GET /v1/approvals/:cardId`, `POST /v1/approvals/:cardId/execute`, `GET /v1/grants`, `GET /v1/denies`. Agent-facing HTTP API never exposes owner approval or grant issuance mutations.
- **Thin Zero-Dependency SDK Clients (`sdk/js/index.mjs`, `sdk/js/index.d.ts`, `sdk/python/orimusu_broker.py`):**
  - TypeScript/ESM client (Node built-in `node:http` only) and Python 3 stdlib client (`urllib.request` only), with typed errors and `runGuardedAction` / `run_guarded_action` helpers.
- **Documentation & Verification (`docs/HTTP-SDK.md`, `test/http/http-surface-security.test.mjs`, `test/http/http-sdk-e2e.test.mjs`):**
  - Full adversarial HTTP security tests plus end-to-end tests across both JS/ESM and Python 3 SDKs (Grant v2 + read-back `MATCH`, CLI & Web UI approval, restart-persistent `OWNER_DENIED`, HMAC journal verification).

## Unreleased (v0.5 Phase 5A) — 2026-12-23 — MCP Gate Argument-Level Policy Control

### Added
- **Deterministic argument-level policy engine for the generic MCP gate (`src/mcp/arg-policy.mjs`, `docs/MCP-ARG-POLICY.md`):**
  - Supports nested JSON path matching, strict finite numeric comparisons (`lt`, `lte`, `gt`, `gte`, `num_eq`), string/array operators (`eq`, `in`, `not_in`, `prefix`, linear-time non-ReDoS `glob`, `contains`), schema guards (`required_keys`, `forbidden_keys`, `allow_unknown_keys: false`), and deep prototype-pollution rejection (`__proto__`, `constructor`, `prototype`).
  - Unambiguous fail-closed evaluation precedence (structural/pollution -> schema guards -> explicit `DENY` rules -> ordered non-`DENY` rules -> fail-closed `default_action`).
  - 100% backward compatible with legacy `0.4.0-rc1` tool-level configs and identical `policy_sha256` digests when `arg_rules` is omitted.
  - `guard mcp wrap-config --arg-rules FILE` validates and installs argument rules fail-closed.
- **Shared trust boundary integration on the MCP gate:**
  - **Grant v2 (`src/mcp/gate-grant.mjs`)**: verifies owner-signed `IMMUNE-GUARD-GRANT-v2` statements with persistent budget/uses/window accounting and safe fallback to `APPROVE` on exceed.
  - **WYSIWYS approval cards (CLI & Web UI)**: binds matched rule ID, reason, risk level, and grant fallback inside the signed card payload and displays them in `guard mcp show` and `guard approve --web`.
  - **Persistent `OWNER_DENIED` (`do_not_retry`)**: persists canonical `(server, tool, args_sha256)` denials across gate restarts for both CLI (`guard mcp deny`) and Web UI rejections.
  - **Tamper-evident HMAC journal (`src/mcp/gate-hmac-journal.mjs`)**: chained HMAC-SHA256 JSONL recording decisions, rule reasons, canonical argument digests, secret-free summaries, and outcomes.

## 0.4.0-rc1 — 2026-12-19 — Common Spec v2, Real-API L-1 Alignment, Approval Card UX & Post-Rejection Retry Prevention

### Changed & Polished in 0.4.0-rc1

- **README hero qualification and four-archetype live API verification record (documentation only, `README.md`, `docs/VERIFICATION.md`):**
  - Qualified the README opening: the Broker holds the credentials, not the agent, and "In the strict profile on Linux, the Broker runs as a separate OS user to isolate service credentials from the agent." The default `light` profile does not isolate credentials from a program running as the same OS user.
  - Updated the README verification line above the demo GIF: in addition to the real GitHub push and pull request and the real Slack post, the same delegation, approval and verification engine was verified end to end against live APIs on 2026-12-19 across all four action archetypes (GitHub Issues state change, Discord send, Stripe Test Mode refund, AWS S3 versioned delete), linked to the new record.
  - Added "Live API verification of the four archetypes (2026-12-19)" to `docs/VERIFICATION.md`, with the recorded refusals, deliveries, read-backs and post-restart checks per archetype. It states that the GitHub Issues update uses `broker_recheck`, whose `GET`-then-`PATCH` check is not atomic (TOCTOU window), unlike server-atomic `remote_cas`; that the Discord live-send runner failed its own `http_status` assertion after the send and that the recorded HTTP 200 is the later independent `GET`; and that the stale-`ETag` `412` was assigned by the adapter.
  - Corrected the README "Verified and not verified" paragraph, which pointed to `docs/VERIFICATION.md` for the dated real GitHub and Slack runs; those runs are listed in `docs/LIMITATIONS.md`.

- **README polish before publication (documentation only, `README.md`, `docs/MCP-QUICKSTART.md`):**
  - Tightened the README opening to state that the Broker holds the credentials, not the agent, and added one line of recorded real-service verification (real GitHub push and pull request, real Slack post, Stripe Test Mode refund), each linked to its record in the repository.
  - Rewrote the opening workflow as three branches: automatic execution within a signed scoped grant; an approval card that runs only after a human signs it with the owner SSH key in the CLI (`guard approve`) or the local Web UI (`guard approve --web`); and fail-closed refusal out of scope or after a rejection, which persists across restarts (`OWNER_DENIED` / `do_not_retry`).
  - Shortened the README paragraph on the local Web approval UI and moved its flags and security details to a new section, "Local Web approval UI (`guard approve --web`)", in `docs/MCP-QUICKSTART.md`.
  - Replaced remaining old product-name mentions in README prose with ORIMUSU Broker / the Broker, and replaced the internal label "Phase 4" with "Version 0.4.0-rc1" in the compatibility section.

- **Pre-publication polish & README demo assets (Phase 4b, `src/web-approve-server.mjs`, `test/web-approve-ui.test.mjs`, `README.md`, `docs/assets/orimusu-broker-demo.gif`):**
  - Simplified the Web approval UI `<title>`, `<h1>` heading, and dynamic tab title to standalone **`ORIMUSU Broker`** (with `(N) ORIMUSU Broker` when pending cards are present).
  - Captured a fresh light-theme Web approval workflow demo GIF (`docs/assets/orimusu-broker-demo.gif`, `JST` timestamps, 2-level Details disclosure, Approve, high-risk 2-step confirmation, Reject, and Recent Decisions) and embedded it at the top of `README.md`.

- **ORIMUSU Broker brand unification (Phase 4, `package.json`, `src/web-approve-server.mjs`, `src/approval-card-format.mjs`, `tools/guard-approve-mcp.mjs`, `src/cli/guard-cli.mjs`, docs):**
  - The public product name is now **ORIMUSU Broker** (category: Agent Execution Control; role: Action Broker). `package.json` `name` is `orimusu-broker`, and the source archive is `orimusu-broker-0.4.0-rc1.tar.gz` (top-level directory `orimusu-broker-0.4.0-rc1/`).
  - Added the package commands `orimusu-broker` (`bin/guard.mjs`) and `orimusu-broker-mcp` (`bin/guard-mcp.mjs`); `guard` and `guard-mcp` stay as compatibility aliases of the same files.
  - Renamed the external surfaces: Web approval UI `<title>` and heading (`ORIMUSU Broker Approvals`), browser and OS native notification titles (`ORIMUSU Broker` / `HIGH RISK · ORIMUSU Broker`), the `--web` startup line, the terminal approval card header (`=== ORIMUSU Broker Approval Request ===`), the approval watch startup line, `guard --help`, platform / WSL2 guidance messages, the MCP `initialize` instructions prefix, the Conformance Kit banner, the generic demo banner, `NOTICE`, and `README.md`, `QUICKSTART.md`, `ROADMAP.md`, `docs/*` and `examples/**/README.md`.
  - The MCP client snippets written by `guard init` (`cursor-mcp.json`, `mcp-client.json`, `claude-code.txt`) and the client examples in `docs/MCP-QUICKSTART.md` now use the server key `orimusu-broker`.
  - Documented the Cursor activation step: after placing `.cursor/mcp.json` in the project, open Cursor's MCP management screen (`Customize → Manage` or `Settings → Tools & MCP`) and switch `orimusu-broker` to ON (`QUICKSTART.md` section 5, `docs/MCP-QUICKSTART.md` section 3).
  - **Compatibility boundary (unchanged internal protocol identifiers):** `src/mcp/tool-table.mjs` is byte-identical (MCP tool names `guard_*` and gated tool names, their descriptions, `SERVER_NAME` `immune-guard-mcp` and the tool-table pin); the signed statement header `IMMUNE-APPROVAL-v1`; SSH signature namespaces `immune-guard-*-v1`; environment variables `GUARD_*` / `IMMUNE_*`; error codes; the gate metadata key `io.immune-guard/gate`; the memory notice prefix `[IMMUNE Guard memory notice]`; command names `guard` / `guard-mcp`, file names, and workspace / install path conventions. See README "Compatibility and protocol identifiers".

- **Local Web approval UI memory bound (Phase 3f, `src/web-approve-server.mjs`):** the server-side notification dedup set `notifiedKeys`, the decision-tracking set `resolvedKeys`, and the browser-tab dedup set `seenIds` are now bounded (default cap 1000, `pruneNotifiedKeys`): currently pending keys are always kept so active cards are never re-notified, and when a set exceeds the cap only inactive keys are evicted, oldest first.

- **Local Web approval UI practical UX improvements (Phase 3e, `src/web-approve-server.mjs`, `src/approval-card-format.mjs`, `src/cli/guard-approve-cli.mjs`, `src/cli/guard-cli.mjs`):**
  - Added server-side OS native notifications (`osascript` via `on run argv` on macOS and `notify-send --` on Linux, zero shell invocation, control-char/length sanitization, per-`pending_id` deduplication, silent fallback on missing binary/error) with `--no-native-notify` and `GUARD_NO_NATIVE_NOTIFY=1` opt-out switches.
  - Added tab-scoped `sessionStorage` token persistence so browser reloads stay authenticated (clearing on HTTP 401 and overwriting on `hashchange`, zero `localStorage` / cookies / `window.name`), plus `--open` to launch the default browser via `execFile` (`open` / `xdg-open`) with fail-closed validation when used without `--web`.
  - Added EPIPE-safe 1-line terminal lifecycle logs (`Pending` / `Approved` / `Rejected` / `Expired`) in `guard approve --web` with non-secret summaries only, and readable timezone abbreviations (`formatTimezoneAbbr`, e.g. `Asia/Tokyo` -> `JST`, `Asia/Seoul` -> `KST`, `UTC` -> `UTC`, DST-accurate `Intl` fallback) shared across cards and logs.

- **Local Web approval UI & payload English polish (Phase 3c, `src/web-approve-server.mjs`, `src/cli/guard-approve-cli.mjs`, `src/cli/guard-cli.mjs`, `src/guard.mjs`, `src/declass-screen.mjs`):**
  - Refined desktop notifications to use summary-first titles (`IMMUNE Guard` / `HIGH RISK · IMMUNE Guard`), 1-line summary body, and click-to-focus (`window.focus()` + `notification.close()`), added optional fixed loopback `--port <port>` (strictly validated `0` or `1..65535`) so browser notification permissions survive restarts, and switched `AudioContext` to lazy user-gesture unlock (zero instantiation on initial load or while Sound is Off).
  - Upgraded card details to a 2-level collapsible `<details>` layout with non-wrapping human-readable labels (`Artifact SHA`, `Target`, `Expires`, `Source`, `Pending ID`, `Statement hash`) and a nested `Technical / Raw signed statement` section displaying indented `IMMUNE-APPROVAL-v1` / JSON while preserving both `<details>` open states and high-risk input state across 1.5 s polls.
  - Locked the local Web approval UI to a clean white-based fixed light theme (`color-scheme: light`, no dark-mode media override) and single-tab focus (zero `window.open`), and added a bottom 1-line `Recent Decisions` log (newest-first, local owner-side summary + local `HH:MM` only, zero secrets or raw parameters, zero `innerHTML`).
  - Unified remaining Japanese redaction placeholders in `src/guard.mjs` (`number_origins.shown`) and `src/declass-screen.mjs` to English (`<N-digit>`, `<N-char>`, `<N more lines>`).
- **Local Web approval UI polish (Phase 3d, `src/web-approve-server.mjs`):** pasting the new `#token=` URL into an already open tab after a fixed-port restart now reconnects it in place (`hashchange`, hash stripped, no reload; old tokens still get `401`), the high-risk confirmation placeholder is shortened to `Type: approve <id>` in a wider input so it is never clipped, and the bottom `Recent Decisions` log is restored after a restart from an owner-only `0600` workspace file `.guard-web-recent-decisions.json` (atomic write, symlinks refused, only `ts`/`time`/`decision`/`summary`, corrupt or unexpected files ignored safely).
- **Shared approval card formatter & local Web approval UI (Phase 3, `src/approval-card-format.mjs`, `src/web-approve-server.mjs`):**
  - Unified terminal watch (`tools/guard-approve-mcp.mjs`) and local Web UI on one deterministic formatter: top factual summary derived strictly from normalized signed payload fields (never mixing agent-supplied notes), separated `Requester note (agent-supplied)`, local-time + remaining-time expiry (e.g. `12:38 JST (10m left)`), honest reversibility (shown only when confirmed by operation metadata), fact-based 1-line risk/impact, and Source / Pending ID / Statement hash / full SHAs / full payload moved to `[s]` (terminal) and collapsible `<details>` (Web).
  - Added zero-dependency `node bin/guard.mjs approve --web --dir <ws>` bound strictly to `127.0.0.1:0` with a per-launch terminal-only `#token=` secret, strict per-request nonced CSP (`default-src 'none'`, `frame-ancestors 'none'`), OS-following dark/light theme, Web Audio 2-tone chimes, Desktop Notification controls, tab title `(N)` badge, strict `Host`/`Origin`/method/`timingSafeEqual` verification, high-risk 2-step confirmation, and WYSIWYS live statement-hash verification over existing `approve.sock` and `mcp-gate/cards` paths.
  - Added `test/web-approve-ui.test.mjs` covering formatter invariants, `[mcp-broker]` and `[mcp-gate]` E2E approve/reject/high-risk flows, adversarial fail-closed checks (unauthorized token, bad `Host`/`Origin`, `GET` 405, WYSIWYS TOCTOU mutation), and zero token leakage.
- **External-user polish (Phase 2d):** when a downstream pipe closes early (for example `guard journal policy --dir <ws> | head -n 5`), the `guard` CLI now exits quietly with exit code 0 and no `EPIPE` stack trace; other stdout errors are not swallowed. `README.md` shows a real `guard approve` terminal prompt, and `QUICKSTART.md` Step 6 shows a minimal `classes` example (`ALLOW` / `APPROVE` / `DENY`) for `~/guard-ws/mcp-gate/gate.json`.
- **First-time onboarding documentation polish (documentation only):** `README.md` and `QUICKSTART.md` are rewritten as one `0.4.0-rc1` path (what it protects, 1-minute try, Broker MCP for Cursor / Claude Desktop, wrapping stdio MCP servers, `guard add` and async `deploy.staging_release`, supported platforms and the `light` / `strict` boundary); the `docs/README.md` index is organized by reader goal and the `docs/MCP-QUICKSTART.md` opening points to the same commands. No code changes.
- **Approval card "What happens" truncation hint (Phase 2c, `tools/guard-approve-mcp.mjs`):** when the `What happens` value on the unified `guard approve` card (`[mcp-broker]` and `[mcp-gate]`) is longer than the 160-character display limit, the line now ends with `... (press s for full)` instead of stopping mid-text, so the owner can see that text is omitted and that `[s] show full statement` shows the rest. The kept prefix plus the hint never exceed the limit, and a value that fits is shown unchanged without any suffix. Approval, high-risk confirmation and non-TTY fail-closed behavior are unchanged. The `CHANGELOG.md` tail (the remaining `0.1.0-preview.1` entries, the PolyForm note, the `## Publication preparation — 2026-11-04` section and the final newline) is restored to match the earlier history.
- **Async Grant v2 reservation retention & fail-closed settlement (`src/actuate.mjs`, `examples/ops/staging-deploy/`):**
  - On `timed_out` and unconfirmed `failed` async jobs, the Broker retains Grant v2 reservations (`side_effect_free: false`, attempt left unresolved for owner inspection/reconciliation) instead of releasing budget early.
  - Auto-release of a Grant v2 reservation on `FAILED` now requires `job_status !== 'timed_out'` plus independently verified `side_effect_free: true` and `not_executed: true` under the same strict `E3` / `attempt_key` / `lookup_complete` / `settle_ok` gate as `NOT_FOUND` auto-release.
  - `actuate_status` (`src/actuate.mjs`) enforces strict `a.delegation_k !== callerDelK` matching.
- **One-command `guard add deploy.staging_release` & atomic rollback (`src/cli/guard-add-cli.mjs`, `src/cli/guard-cli.mjs`):**
  - `node bin/guard.mjs add deploy.staging_release --dir <ws>` installs the `deploy.staging_release` external actuator manifest and adapter inside `broker/external-actuators/`, updates delegations, `guard-broker.json`, `guard-mcp.json` (`tool_table_pin`), re-signs the charter, and passes `guard doctor` with zero manual JSON editing on Linux and macOS `light` + Cursor MCP.
  - `staging-deploy.mjs` supports `GUARD_STAGING_DEPLOY_URL`, `GUARD_STAGING_DEPLOY_TOKEN_FILE`, and `GUARD_STAGING_DEPLOY_TOKEN` fallbacks when `api_base`/`token_file` are empty in `broker/actuator-config/deploy.staging_release.json`.
  - `guard add` now runs all multi-file workspace updates inside an atomic rollback transaction that restores all pre-existing files byte-for-byte and removes newly created artifacts if any step fails mid-way.
- **Async / long-running jobs and independent read-back verification (Phase 2):** an external operation can declare `"execution_mode": "async"` in `actuators.json` (default `"sync"`; invalid values fail closed with `ACTUATOR_MANIFEST_EXECUTION_MODE_BAD`, and an adapter `meta.execution_mode` that disagrees fails with `EXECUTION_MODE_MISMATCH`). After owner approval, `execute()` starts the job and returns `PENDING` with the `job_id`; the approval answer is `started`. `guard_status` polls the Broker's read-only `actuate_status` (bound to the same agent and delegation) and reports `started` / `running`, then `succeeded` (`verification: "MATCH"`, E3 when attempt-keyed), `mismatch` (`ARTIFACT_SHA_MISMATCH` / `ENVIRONMENT_MISMATCH`, `isError: true`) or `failed` (`JOB_FAILED` / `JOB_TIMED_OUT`, `isError: true`). The read-back queries the target environment's current state after the job finishes, and the journal `verify` line records expected and observed environment and artifact SHA. A repeated `request_id` returns the existing job and starts no second job. An accepted async job stays `PENDING` across a Broker restart. Human rejection still happens before any job starts and blocks identical retries durably. New reference operation `deploy.staging_release` in `examples/ops/staging-deploy/` with an offline mock staging server and fault injection, covered by `test/staging-deploy-async.test.mjs`. Synchronous operations and the four representative archetypes are unchanged.
- **Unified interactive approval watch (`guard approve --dir <ws>`):** now monitors **both** `guard-mcp` (`approve.sock`) and generic MCP gate (`guard mcp serve` / `guard mcp wrap-config`) pending cards in one TTY command with the same `y` / `n` / `s` / `q` UX, high-risk confirmation (`approve <short-id>`), durable post-rejection retry blocking, key `0600` verification, and strict non-TTY `GUARD_TTY_REQUIRED` fail-closed enforcement (no bypass flags). Also works on gate-only workspaces created by `guard mcp wrap-config` without `guard init` (`test/mcp-serve-unified-approve.test.mjs`).
- **1-command built-in operation onboarding (`guard add --list` / `guard add <op> --dir <ws>`):** enables built-in operations (`slack.post`, `discord.post`, `github.release`, `github.pr_create`, `http.request`, `mail.send`, `git.push`, `file.delete`, `payment.refund`, `resource.delete`, `authority.grant`) in one command — updating `delegations.json`, `guard-broker.json`, starter `actuator-config/<op>.json`, `guard-mcp.json` `expose` + `tool_table_pin`, and re-signing the owner charter while keeping `guard doctor` green (`test/guard-add-op.test.mjs`).
- **English unification & README/LIMITATIONS polish:** translated remaining public documentation and example READMEs into English, updated `docs/LIMITATIONS.md` to reflect `guard mcp deny` and unified interactive watch, and streamlined `README.md` for a 30-second first impression aligned with Linux / macOS (`light`) / Windows (WSL2).
- **Interactive approval watch mode (`guard approve --dir <ws>` / `guard-approve-mcp watch`):** keep one terminal open alongside Cursor / Claude Desktop / Claude Code to receive approval cards as they arrive on `approve.sock` and act with `y` (owner SSH-key sign & execute), `n` (durable `OWNER_DENIED` / `do_not_retry` rejection), `s` (full statement), or `q` (clean exit). High-risk / irreversible operations (and recently rejected targets) refuse bare `y` and require typing `approve <short-id>`; non-TTY / piped `stdin` fails closed with `GUARD_TTY_REQUIRED` (no bypass flags), and open key permissions fail closed with `GUARD_KEY_BAD_MODE`. Works on Linux and macOS (`darwin`), fails closed on native Windows (`GUARD_UNSUPPORTED_OS`), and preserves 100% backward compatibility with `guard-approve-mcp list|show|approve|deny` and Broker-card `guard approve --list|<id>|--batch|--deny|-i`.
- **MCP client snippet uses the absolute Node path:** the client config that `guard init` writes (`client/cursor-mcp.json`, `client/mcp-client.json`) now sets `"command"` to the absolute path of the Node binary that ran `guard init` (`process.execPath`) instead of the bare name `"node"`; the Claude Code line in `client/claude-code.txt` names the same absolute path. macOS GUI apps (Cursor.app, Claude Desktop) do not inherit a shell `PATH` with Homebrew / nvm / fnm / volta, so a bare `node` may not be found there.
- **Real GitHub REST `L-1` alignment (`broker_recheck`):** updated `examples/ops/ghstate-issue-update/` and Common Spec v2 guides to accurately use `precondition_mode: "broker_recheck"` (pre-PATCH live `GET` ETag check, documenting the non-atomic `GET`→`PATCH` race window) because real GitHub REST `PATCH /repos/{owner}/{repo}/issues/{n}` rejects `If-Match` with HTTP 400; contrasted clearly with true server-atomic `remote_cas` (e.g. AWS S3 `VersionId` / conditional writes).
- **Approval Card human-decision UX:** polished human-facing approval cards in `tools/guard-approve-mcp.mjs` (`list`) and `src/cli/guard-approve-cli.mjs` (`renderCard`) so a first-time human reviewer sees at a glance what will happen, target and amount/scope, irreversibility/risk warning, expiry, and copy-pasteable approve/reject commands.
- **Two-layer post-rejection retry prevention:**
  - **Layer A (Guard-side fail-closed + persistent across restarts):** explicit human rejection via `guard-approve-mcp deny` records a durable `HUMAN_REJECTED` block in the hash-chained block store (`block-store-core.mjs`) and returns machine-readable `decision: "REJECTED"`, `human_rejected: true`, `do_not_retry: true` plus a clear natural-language stop instruction. Subsequent retries of the same operation (same `pending_id` / `request_id`, or a brand-new call with identical `(tool, target, args)`) are blocked fail-closed (`REJECTED_RETRY_BLOCKED` / `DENIED_CONTENT_RESUBMITTED`) both before and after shell/Broker restarts.
  - **Layer B (Agent guidance):** updated MCP `initialize` instructions, error hints, and MCP onboarding guides so clients/agents stop immediately on `human_rejected: true` / `do_not_retry: true` and report the rejection to the user.
- **macOS native `light`-profile support & accurate `GUARD_CC_FAILED` diagnostics:**
  - Added `#ifdef __APPLE__` branches to `src/broker-peercred.c` (`getpeereid()` + `getsockopt(SOL_LOCAL, LOCAL_PEERPID)`) and `src/set-nondumpable.c` (`setrlimit(RLIMIT_CORE, 0)`, no `sys/prctl.h`), with zero changes to Linux `SO_PEERCRED` / `prctl(PR_SET_DUMPABLE, 0)` / `LD_PRELOAD` behavior.
  - Added `src/platform.mjs` and audited `src/`, `tools/`, `bin/` for Darwin/BSD portability: platform-aware Unix socket path limit (103B usable / 104B `sun_path` on macOS vs. 107B usable / 108B on Linux), macOS `RLIMIT_CORE=0` enforcement without relying on SIP-stripped `DYLD_INSERT_LIBRARIES`, macOS `/bin/ps` + `sysctl kern.bootsessionuuid` fallbacks for `/proc` reads (`guard-cli.mjs`, `guard-broker.mjs`, `src/mcp/instance-lock.mjs`), and `/private/tmp` / `/private/var/tmp` shared-temp guards.
  - `--profile strict` (`guard init`, `guard harden`, `guard doctor --profile strict`) fails closed with `GUARD_STRICT_LINUX_ONLY` on macOS (OS-user isolation remains Linux-only).
  - **Windows fail-closed (`GUARD_UNSUPPORTED_OS`) & WSL2 DrvFs pitfall guard (`GUARD_WSL_DRVFS` / `GUARD_POSIX_MODE_NOT_ENFORCED`):**
    - Entry points (`guard init/up/try/doctor/down`, `guard-mcp`, `guard-approve-mcp`) fail closed immediately with `GUARD_UNSUPPORTED_OS` on native `win32` (and other unsupported OSes) before any `cc` or socket call, guiding Windows users to run inside WSL2 (Linux) on the Linux filesystem (e.g. `~/guard-ws`, never `/mnt/c/...`).
    - `guard init` and `guard doctor` detect WSL2 Windows-mounted DrvFs paths (`/mnt/<drive>/...`) and non-enforced POSIX `0700`/`0600` modes, failing closed with clear guidance to use `~/guard-ws`.
  - `GUARD_CC_FAILED` now separates missing compiler (`ENOENT`: `xcode-select --install` on macOS, `gcc`/`clang` on Linux) from compiler invocation failures (prints exit status + concise `stderr` summary without misleadingly suggesting installing `gcc`/`clang`).
- **Version & archive unification:** unified `package.json`, `SERVER_VERSION`, docs, and `packaging/build-source-archive.sh` output to `0.4.0-rc1` (`ground-immune-guard-broker-mcp-0.4.0-rc1.tar.gz`).

### Included from Common Spec v2 (external operations, Grant v2, Conformance Kit)

### Added
- Common Spec v2 for external operations loaded from an owner-managed `actuators.json` (`v: 2`): owner-pinned `risk_class` / `reversible`, Grant v2 budget accounting (`grant-reserve` / `grant-commit` / `grant-release`, replayed on restart), `precondition_mode`, evidence tiers `E0`–`E3`, and the core-rendered approval preview bound by `preview_sha256`. See [docs/COMMON-SPEC-V2.md](docs/COMMON-SPEC-V2.md).
- Four representative external operations under `examples/ops/` (`stripetest.refund`, `ghstate.issue_update`, `objstore.delete`, `webhook.send`), each with an offline mock server and a `conformance-fixture.mjs`.
- `tools/conformance-kit.mjs` and `test/conformance/suite.mjs` (contract checks plus negative and mutation meta-tests).
- D2=B: an external high-risk operation (`money`, `delete`, `reversible: false`) may run under a grant only with an owner-signed Grant v2 that carries `allow_high_risk: true`, `max_per_op`, `max_total`, `per_window` and a finite TTL. `widens_authority: true` stays forbidden for every grant.
- `actuate_resolve` accepts an optional owner signature `sig` over `IMMUNE-GUARD-RESOLVE-v1`; a bad signature is refused (`RESOLVE_BAD_SIGNATURE`) and a verified one is journaled as `signed: true`.
- Tests `test/common-spec-v2.test.mjs`, `test/cli-fresh-e2e.test.mjs` (fresh `guard init` through Grant v1 / Grant v2 issuance, Broker execution, anchor check and restart replay) and `test/d2b-adversarial-edge.test.mjs` (burst concurrency, window rollover, crash and orphan reservation, KRL revocation, signed `UNKNOWN` resolution, MCP card `preview_sha256` binding).

### Fixed
- `guard init` wrote `owner/grant_signers` for Grant v1 only, so a Grant v2 issued in a fresh workspace was refused. The file now allows `immune-guard-grant-v1` and `immune-guard-grant-v2` and no other namespace.
- `guard-mcp` now refuses an approval card whose `preview_sha256` is not 64 lowercase hex characters.

### Changed
- `guard grant issue` refuses `--max-per-op` above `--max-total` and a `--budget-window` outside `60..86400` seconds with a message naming the expected form; `guard grant issue --json` adds `v`, and for Grant v2 `budget` and `allow_high_risk`; `guard grant list` shows the Grant v2 budget. `guard --help` lists the Grant v2 flags.

## 0.3.0-rc10.3 — Broker pack and MCP shell (release candidate, Linux; pre-release)

Push verification now checks the approved target ref, and the documentation says which runs were done against real services, under which profile credentials are isolated, and what the generic MCP gate does and does not cover. `src/guard.mjs` is unchanged.

### Fixed

- **Push verification checks the approved target ref.** After a `git.push` or `git.push_commits` push, the Broker reads the counterparty back (`verify`). Before, `git.push_commits` counted the new commit as on the ref when it was the tip of any branch the remote lists, or contained in any allowed branch (HTTPS), or contained in any `refs/heads/` branch (local); `git.push` counted it when it was an ancestor of any configured ref (local and HTTPS). A commit that landed only on another branch could therefore read back as MATCH. Now the check uses the target ref that `resolveTarget` determined and the approval bound: `on_ref` is true only when that ref's tip equals the pushed commit (local: `rev-parse` of the ref; HTTPS: `ls-remote` of the ref for `git.push_commits`, the fetched copy of that ref for `git.push`). A commit that is on another branch only, or only an ancestor of the target's tip, reads back as MISMATCH; the commit still counts as found, so this is MISMATCH, not NOT_FOUND.
  - Design: an exact tip match, not ancestry. Verification runs right after the push, and the approval binds one commit to one ref. Accepting an ancestor, or any branch, would let a later or unrelated commit mask a push that went to the wrong place. A concurrent push by someone else between the push and the read-back gives a false MISMATCH; that fails closed (the attempt is listed for the owner), which is acceptable.
  - The common layer passes the resolved target to this read-back (`target_id`). The journal's `begin` line now also records the resolved `target_id`, so a later read-back of the attempt (`actuate_verify`, also after a Broker restart) checks the same approved ref. An attempt whose `begin` line was written by an earlier version has no recorded target, and its later read-back counts as on_ref false (MISMATCH).
  - Change: `src/actuate.mjs`, `src/actuators/git-push.mjs`, `src/actuators/git-push-commits.mjs`.
- Version 0.3.0-rc10.3 (`package.json`, `src/mcp/tool-table.mjs`, so the tool-table pin changes with it) and the version mentions in the documentation.

### Documentation

- README, `docs/LIMITATIONS.md` and `ROADMAP.md` no longer say that runs against real GitHub and Slack are absent from the recorded verification. They now list each run against real services on its own line, with its date, its version and what was done:
  - 2026-12-13, 22:35–22:43 JST (commit 49887ff): a post to real Slack succeeded. The run as a whole was pass=false, because the GitHub push and the pull request failed. No read-back verdict was recorded for the Slack post.
  - 2026-12-14, 00:06 JST (Cycle 2): a push to a real GitHub repository and one pull request, pass=true. This run did not include Slack. The read-back after the push used the verification before the 0.3.0-rc10.3 fix.
  - 2026-12-14, end-to-end run (rc4d-2): an external Git anchor and rollback detection (a real journal of 23 lines, a rolled-back copy of 15 lines, `ANCHOR_ROLLBACK_DETECTED`, anchored up to line 20), whose verdict was a conditional pass.
  - 2026-12-15 (rc6-doc2, commit ea05eed): two pushes, each read back as MATCH; one post to real Slack, HTTP 200, read back as MATCH; the pull request was not sent (HTTP 422). The run as a whole failed. The read-back used the verification before the 0.3.0-rc10.3 fix.
  - 2026-12-15–16 (0.3.0-rc9): a real push and a pull request, with the read-back before the 0.3.0-rc10.3 fix; landing on the specified branch was confirmed separately on GitHub. The procedure of that run as a whole is recorded as FAIL, because its records were insufficient.
  - 0.3.0-rc10.x: a first-install trial of the distributed package in a fresh HOME (`init`, `try`, `doctor`).
- Light and strict profiles: credential isolation holds only in the strict profile (the Broker runs as a separate OS user, the agent cannot touch the keys or the signing keys, and sudo does not cross that boundary). What `guard doctor` checks is listed.
- Generic MCP gate: local stdio servers, a policy per tool, and pinning of six fields of each tool definition. It does not look at permissions or at behaviour changes that do not show in the definition, and it has not been demonstrated on third-party servers.
- Memory write ledger: it keeps the arguments of each write call it records, except in three cases, where only the SHA-256 digest of the arguments (`args_sha256`) is kept: arguments that look like they carry a credential, arguments whose credential scan could not be completed, and arguments longer than 64 Ki characters. How to view it and what is deleted by hand is described.
- External anchor of the execution journal: what the external anchor showed in the recorded verification is checkpointing of the Broker's execution journal, not of the memory write ledger. An external anchor guarantees the journal only up to the last pinned checkpoint (for example, of 23 lines, pinned up to line 20).
- Internal finding numbers were removed from this changelog and from `docs/MEMORY-OPS.md`.

### Upgrade note

- **Upgrade note.** Re-verifying, with 0.3.0-rc10.3, a push attempt whose journal `begin` line was written by an earlier version can show MISMATCH, because that line records no target ref; a MISMATCH on such a later check alone does not mean the push failed at the time. The MCP tool table pins (`tool_table_pin`) change with 0.3.0-rc10.3; compute them again as in [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md) section 4.

### Tests

- `test/rc10.3-push-verify-target.test.mjs`: for `git.push` and `git.push_commits`, local and HTTPS (a loopback HTTPS fake): the commit only on a non-target branch is MISMATCH, on the target tip it is MATCH; an ancestor of the target tip, a missing target and a target the config does not allow give on_ref false; the common layer passes the plan's target to the read-back. These tests fail on 0.3.0-rc10.2.

## 0.3.0-rc10.2 — internal release candidate, not released; superseded by 0.3.0-rc10.3

Rework of the memory-ledger fix after the rc10.1 verification (a failed rename left the ledger `card` row with the complete arguments). Everything else is as in 0.3.0-rc10.1. `src/guard.mjs` is unchanged.

### Fixed

- With a memory server configured (`memory` in `gate.json`), the approval card is written under a temporary name (`.<card id>.json.tmp` in the cards directory) first, then renamed to its final name `<card id>.json`, and only then is the ledger's `card` row appended. In rc10.1 the `card` row was appended between the temporary file and the rename. What happens in each case:
  - The card cannot be written (temporary file): no ledger row, no card, nothing sent; answered with JSON-RPC `-32603` (`MCP_GATE_INTERNAL`), as before.
  - The rename fails: nothing is written to the ledger (no `card` row, no argument text), the temporary card is removed, no card, nothing sent; answered `-32603` (`MCP_GATE_INTERNAL`), the same answer as before. In rc10.1 this case left the `card` row with the complete arguments and a `card_failed` row.
  - The ledger cannot record the `card` row: the card is removed again (its final name), no card, nothing sent; refused with `MCP_MEMORY_LEDGER_FAILED` ("could not record this write, so no card was issued"), the same answer as before. If the card cannot be removed, it stays without a row and is not usable (below).
  - Normal path: unchanged answers (`MCP_APPROVAL_REQUIRED` with the card id); the card exists under its final name. The `card` row keeps the complete arguments and `args_sha256` as before, and now also carries the `card_id`.
  - Servers without a `memory` entry write no ledger rows; for them the card is also written under the temporary name and renamed, with the same answers as before.
  - The rc10 `card_failed` row is no longer written: no case writes to the ledger for a card that does not exist. Rows written by rc10 or rc10.1 stay in old ledgers and are read as before.
- **Card without its ledger row:** since the row comes last, a gate that stops after the rename and before the row leaves a card under its final name with no `card` row. Such a card of a memory write is now refused by every reader: `guard mcp show`, `approve` and `deny` stop with `MCP_CARD_NOT_RECORDED` and do not show or sign it; `guard mcp cards` lists it as `unrecorded` without its arguments; the gate does not reuse it as the pending card and does not consume it when it is signed (it issues a new card instead). A card counts as recorded when the ledger has a `card` row with its `card_id` and server. A ledger that cannot be read, or whose chain does not verify, counts as not recorded. Cards of servers without a `memory` entry, and cards of tools that are not memory writes, have no ledger row and are not checked. A card issued before 0.3.0-rc10.2 has no `card_id` in its `card` row, so it counts as not recorded; the agent asks again and gets a new card.
  - If the gate process stops between the temporary file and the rename, `.<card id>.json.tmp` stays in the cards directory; no reader accepts that name, as in rc10.1.
  Change: `src/mcp/generic-gate.mjs` (the card write path and the card lookup), `src/cli/guard-mcp-cli.mjs` (`show`, `approve`, `deny`, `cards`).
- Version 0.3.0-rc10.2 (`package.json`, `src/mcp/tool-table.mjs`, so the tool-table pin changes with it) and the version mentions in the documentation.

### Tests

- `test/rc10-l20-card-ledger.test.mjs`, now five tests:
  - normal path: as before, and the `card` row names the card (`card_id`);
  - the card cannot be written (cards directory mode 0500): unchanged;
  - the ledger cannot be appended (ledger file mode 0400): unchanged;
  - the rename fails: a test-only preload, given to the gate process with `node --require`, makes `fs.renameSync` fail in the cards directory; the ledger gains no row and holds no argument text of the call, no card or temporary file is left, the call is answered `-32603`, nothing reaches the upstream. This test fails on rc10.1 (d0b096e: the ledger gains `card` and `card_failed`) and passes on rc10.2;
  - a card without its ledger `card` row (its row removed from the ledger by the test): `show`, `approve` and `deny` refuse it with `MCP_CARD_NOT_RECORDED`, `cards` lists it as `unrecorded` without its arguments, the gate issues a new card instead of reusing it, and a signed card whose row is removed is not consumed; with the row back, the signed card is consumed once.
  The mode 0500 and 0400 cases are skipped when the tests run as root.

## 0.3.0-rc10.1 — internal release candidate, not released

Rework of the memory-ledger fix after the rc10 verification. Everything else is as in 0.3.0-rc10. `src/guard.mjs` is unchanged.

### Fixed

- As the verification asked: with a memory server configured (`memory` in `gate.json`), the approval card is now written under a temporary name (`.<card id>.json.tmp` in the cards directory) first, then the ledger's `card` row is appended, then the card is renamed to its final name `<card id>.json`. In rc9 and rc10 the `card` row, with the complete arguments, was appended before the card was written. What happens in each case:
  - The card cannot be written: no ledger row (so no argument text in the ledger), no card, nothing sent; answered with JSON-RPC `-32603` (`MCP_GATE_INTERNAL`), as in rc9 and rc10.
  - The ledger cannot record the `card` row: the temporary card is removed, no card, nothing sent; refused with `MCP_MEMORY_LEDGER_FAILED` ("could not record this write, so no card was issued"), the same answer as before.
  - The rename fails after the row was recorded: the temporary card is removed, a `card_failed` row follows (code `MCP_CARD_WRITE_FAILED`, same `args_sha256`, `args_omitted: "card_not_issued"`), nothing sent; answered `-32603` (`MCP_GATE_INTERNAL`). In this case the `card` row keeps the complete arguments. This is the only remaining use of the rc10 `card_failed` row.
  - Normal path: unchanged answers (`MCP_APPROVAL_REQUIRED` with the card id); the `card` row has the same fields as before (complete arguments, `args_sha256`) and the card exists under its final name.
  - Servers without a `memory` entry write no ledger rows; for them the card is also written under the temporary name and renamed, with the same answers as before.
  - If the gate process stops between the temporary file and the rename, `.<card id>.json.tmp` stays in the cards directory. No reader of the cards directory accepts that name (the gate, `guard mcp cards`, `show`, `approve` and `deny` read `<32 hex>.json` only), so it is never shown, signed or used.
  Change: `src/mcp/generic-gate.mjs` (the card write path only).
- Version 0.3.0-rc10.1 (`package.json`, `src/mcp/tool-table.mjs`, so the tool-table pin changes with it) and the version mentions in the documentation.

### Tests

- `test/rc10-l20-card-ledger.test.mjs`, rewritten as three tests:
  - normal path: the `card` row carries the complete arguments and the call's `args_sha256`, the card exists under its final name, and no temporary file is left;
  - the card cannot be written (cards directory mode 0500): the ledger gains no row and holds no argument text of the call, no card or temporary file is left, the call is answered `-32603`, nothing reaches the upstream;
  - the ledger cannot be appended (ledger file mode 0400): `MCP_MEMORY_LEDGER_FAILED`, no ledger row, no card or temporary file, nothing reaches the upstream.
  The second test fails on rc9 (0ccb73e) and on rc10 (4b7f79a) and passes on rc10.1. The failed rename is not tested (it cannot be caused from outside without a test hook).

## 0.3.0-rc10 — internal release candidate, not released

Fix for a memory-ledger finding of the rc9 verification, a smaller package, and a correction to the rc9 notes. `src/guard.mjs` is unchanged.

### Fixed

- With a memory server configured (`memory` in `gate.json`), the gate writes the ledger's `card` row, with the complete arguments, before it writes the approval card. When the card could not be written, rc9 left that `card` row as the last row for the call, so the ledger said a card was issued although none existed. The order is unchanged (the ledger row still comes first). When writing the card fails, the gate now appends a `card_failed` row: code `MCP_CARD_WRITE_FAILED`, the same `args_sha256`, and `args_omitted: "card_not_issued"` instead of the arguments. The call is still answered with JSON-RPC `-32603` (`MCP_GATE_INTERNAL`), no card exists and nothing is sent. The `card` row keeps the complete arguments, as every write row does. If the `card_failed` row cannot be written either, the call is answered the same way and the ledger keeps only the `card` row. Servers without a `memory` entry write no ledger rows, so nothing changes for them. Change: `src/mcp/generic-gate.mjs` (the card write is wrapped; no other code path changed). (Superseded in 0.3.0-rc10.1: the `card` row with the complete arguments stayed in the ledger for a card that was not written; rc10.1 writes the card first.)

### Changed

- `tools/run-tests.mjs`, the repository's test runner, is no longer in the package (`"!tools/run-tests.mjs"` in `package.json` `files`). The package has no `test/` directory, so it could only report that there were no tests. It stays in the repository and in the source archive. `npm test` of the package still runs the two demos.
- Version 0.3.0-rc10 (`package.json`, `src/mcp/tool-table.mjs`, so the tool-table pin changes with it) and the version mentions in the documentation.

### Not changed

- `tools/discord-mock-receiver.mjs` (a local mock of the Discord webhook endpoint) stays in the package: `examples/loopback-demo.mjs` starts it, and `npm test` of the package runs that demo. It binds 127.0.0.1 only.
- `tools/guard-live-e2e.mjs` and `tools/live-e2e-brief.mjs` stay: `--mode live` works from the package. `--mode fake` needs the source checkout and says so (`FAKE_MODE_NEEDS_CHECKOUT`).

### Tests

- `test/rc10-l20-card-ledger.test.mjs`: a memory server with write tools at `APPROVE`; the cards directory is made unwritable (mode 0500) from outside, with no test hook in the product. The call is answered `-32603` `MCP_GATE_INTERNAL`; nothing reaches the upstream; no card is written; the ledger gains exactly a `card` row and a `card_failed` row (`MCP_CARD_WRITE_FAILED`, same `args_sha256`, no argument text, no `card_id`); the ledger chain stays intact. With the directory writable again, the same call gets its card and one more `card` row, with no failure row. The test fails on the rc9 code (the ledger gains only the `card` row) and passes on rc10.

## 0.3.0-rc9 — internal release candidate, not released

Fix for a deep-nesting finding of the rc8 verification. `src/guard.mjs` is unchanged.

### Fixed

- A memory write nested 5000 levels or more left the gate without an answer (1000 levels was refused correctly). Cause, confirmed by reproduction: the argument digest is computed with the canonical JSON before the scan, the canonical JSON (`src/canon.mjs`) was recursive and overflowed the call stack from about 3000 levels, and the rejected request was dropped by the request loop's `catch`. Both canonical JSON implementations (`src/canon.mjs`, `src/mcp/canon.mjs`) are now loops with an explicit stack; their output is unchanged (compared with the recursive versions on random values). A write past the scan limits is answered `MCP_MEMORY_SCAN_INCOMPLETE` at any depth.
- A failure while the gate handles a request is no longer dropped: the request is answered with a JSON-RPC error (`-32603`, `MCP_GATE_INTERNAL`), fail closed. (Correction, written for 0.3.0-rc10: when this failure is a card that could not be written for a memory write, the ledger already holds that call's `card` row; rc9 added nothing after it. See 0.3.0-rc10.1.)

### Changed

- A memory write whose scan is incomplete is refused (`MCP_MEMORY_SCAN_INCOMPLETE`) even when `secret_scan` is `"off"`. Before, it was let through and flagged in the ledger.

### Tests

- `test/rc9-gate-internal.test.mjs`: a failure while handling a call is answered with JSON-RPC `-32603` (`MCP_GATE_INTERNAL`); the next ping is answered; nothing reaches the upstream; no argument text is left in the ledger or the cards. (Correction, written for 0.3.0-rc10: the test's server has no `memory` entry, so no ledger row was involved. With a `memory` entry, the ledger kept a `card` row with the complete arguments for the card that was not written. That was fixed in 0.3.0-rc10.1.) The failure is caused from outside, without a test hook in the product: the cards directory is made unwritable (mode 0500) so that writing the approval card throws. The product code has no test switch, so nothing of this kind exists in production.
- `test/rc9-deep-nesting.test.mjs`: writes nested 5000 and 100000 levels, as objects and as arrays, with `secret_scan` on and off, are answered without a timeout; the gate answers the next request; nothing reaches the upstream; the ledger keeps no arguments; a deep argument on a read tool is answered; 64 levels still pass the scan and 65 do not; both canonical JSON copies serialise 100000 levels.

## 0.3.0-rc8 — internal release candidate, not released

Fixes for the findings of the rc7 verification (verdict: conditional, provisional). `src/guard.mjs` is unchanged.

### Fixed

- the memory write scan could be passed by nesting. A `ghp_`-shaped token nested 70 levels deep was not seen and was stored in the upstream and in the ledger. The scan now reads at most 64 nesting levels, 100000 values and 4 MiB of text; a write that goes past a limit, or whose scan stops for any reason, is refused (`MCP_MEMORY_SCAN_INCOMPLETE`, nothing sent, arguments not kept in the ledger row, `args_omitted: "scan_incomplete"`). With `secret_scan: "off"` the row is flagged instead. The limits are in docs/MEMORY-OPS.md ("What the scan covers").
- the notice-prefix check for memory writes compares after NFKC normalisation, lower-casing, removal of zero-width and other invisible format characters and white-space collapsing.

### Added

- the response summary of a failed request has four more message classes: `not_all_refs_readable`, `already_exists`, `no_commits_between` (now also for an errors[] entry) and `invalid_head_base`. Each errors[] entry now also carries `message_class` (the class of that entry's own message, `null` when it has none, `other` when it is not on the list); an entry with field head or base and code `invalid` is `invalid_head_base`. The raw text is still never kept.
- the credential patterns include a 40-digit hex string and an AWS access key id (`AKIA`/`ASIA` + 16), in the memory write scan and in the response summary. Texts are also checked after NFKC folding with invisible characters removed. `github.pr_create` passes its own token to the summary, which erases any identifier equal to or containing it (compared in the process; the value is never recorded). A full git commit id is a 40-digit hex string and is refused in a memory write: write the short id. Limits that remain are in docs/MEMORY-OPS.md, section 8.
- Tests: depth 64, 65 and 70, nodes and characters limits and a scan that fails (unit and through the gate), the four wordings, the new credential forms, look-alike notice prefixes, the runner's `TMPDIR`.

### Changed

- `tools/run-tests.mjs` sets `TMPDIR` to `<checkout>/.tmp-run` itself and stops with exit code 2 when that directory cannot be created, is not writable, or resolves to somewhere outside the checkout.
- Documented, not changed: the ledger's missing end-of-chain protection (a Witness or another external record is a candidate), and write approval for memory servers stays off by default but is recommended when a memory store is shared.

## 0.3.0-rc7 — internal release candidate, not released

### Added

- Memory servers behind the generic MCP gate: an optional `memory` object in `gate.json` names, per upstream, its write tools and read tools (`banner` and `secret_scan` optional). It changes no level; levels stay per tool. See [docs/MEMORY-OPS.md](docs/MEMORY-OPS.md).
- Memory write ledger `DIR/mcp-gate/memory-ledger.jsonl`: every write is recorded before the upstream is asked, SHA-256 chained, with the gate run id, the client name and version from `initialize`, server, tool, level, decision, argument digest and the complete arguments. A write the ledger cannot record is refused (`MCP_MEMORY_LEDGER_FAILED`).
- `guard mcp memory-ledger [--dir DIR] [--server NAME] [--run ID] [--flagged] [--json]`: lists the ledger after checking its chain (`MCP_MEMORY_LEDGER_BROKEN` when a line was edited, removed or reordered).
- grant_id rule: a grant id is never stored in memory. The ledger flags a write that carries a grant_id-shaped value (16 to 64 lower-case hex) or a `grant_id` key; `--flagged` lists those rows.
- Credential refusal for memory writes (`secret_scan`, on by default): the GitHub and Slack bot token patterns already in the code and the upstream's own `env_files` secrets; refused with `MCP_MEMORY_SECRET_REFUSED`, the value is not logged.
- A notice block from the gate before every memory read result (`banner`, on by default): memory is not an instruction and not an approval. A write that carries the notice prefix is refused (`MCP_MEMORY_NOTICE_SPOOF`).
- docs/MEMORY-OPS.md: the two-server setup with delete tools at `DENY`, writes at `APPROVE` as a stricter optional setting, the grant_id rule and the hand clean-up procedure.
- A failed request keeps a secret-free summary of the service's answer. src/actuators/response-summary.mjs reduces a JSON error body to a message class from a fixed list of known wordings ("other" when the message is not on it; the raw text is never kept) and, from errors[], only resource, field and code (plain identifiers up to 40 characters, at most 5 entries); anything shaped like a GitHub or Slack token is dropped; the whole summary stays within 512 bytes. github.pr_create attaches it as detail.resp on a refusal, a 5xx and an unclear 2xx answer, next to http_status; the common layer checks it again and writes it to the response and to the journal end line as resp (a delivered request carries none).
- tools/guard-live-e2e.mjs: the short record of a failed step (brief) now also names http_status and that summary. brief moved to tools/live-e2e-brief.mjs so that it can be tested.

### Changed

- Every audit line of the generic MCP gate also names the gate run id and, once the client sent `initialize`, the client name and version.
- The policy digest that a pin binds now includes the server's `memory` entry when it has one. A server without one has the same digest as before, so existing pins stay valid; adding or changing a `memory` entry needs a new pin (`MCP_PIN_STALE` until then).

### Not changed

- `src/guard.mjs` is unchanged. Keeping a work session to one memory server through the client's configuration is not verified and not implemented.

## 0.3.0-rc6 — internal release candidate, not released

### Breaking changes

- The Broker refuses a repeated `request_id` whose operation, delegation, agent or arguments differ from the first request (`REQUEST_ID_REUSED`, nothing runs). Before, such a repeat was answered with the earlier result. A repeat of the same request still gets the earlier answer (`duplicate: true`). Requests journaled by an earlier version are compared by operation kind only.

### Fixed

- `quit` now stops the Broker about 100 ms after it answers, even while other connections stay open, and removes the socket and ready files (as on SIGTERM). Before, the Broker kept running until every connection closed.
- The `SHA256SUMS` file in the source tree did not match 33 files and did not list 7 new ones. It is regenerated, and a test checks that it lists exactly the files of the tree with their current sha256.

### Added

- `packaging/update-sums.sh` (regenerate or `--check` `SHA256SUMS`) and `packaging/build-source-archive.sh <commit> <outdir>`, which builds the source archive and refuses it unless the archive's own `SHA256SUMS` lists exactly its files with matching sha256.

### Changed

- QUICKSTART and LIMITATIONS state that the generic MCP gate decides per tool, not per argument, with the example of a memory server: a work memory add and a non-work memory add cannot be told apart; run two memory servers as two upstreams to treat them differently.
- Documentation only (later addition, same version): the two-memory-server example now says to set the delete tool(s) of `work-memory` to `DENY` or `APPROVE`, not `ALLOW`, and that the agent chooses which store to write to, so a non-work memory add sent to `work-memory` cannot be stopped by Guard. Section 13 of docs/MCP-QUICKSTART.md now carries the same memory example and the two-server workaround.
- Documentation only (later addition, same version): the delete-tool example now names `delete_observations` as well as `delete_entities` and `delete_relations`, and the `work-memory/*` set to `ALLOW` example in QUICKSTART, LIMITATIONS and section 13 of docs/MCP-QUICKSTART.md now says "(except its delete tools, below)".

## 0.3.0-rc5 — internal release candidate, not released

Tool definitions in the generic MCP gate are decided one definition at a time, with a review card that shows what changed; cards can be shown and denied from the command line; MCP shell tools can use the owner's grants; the Broker refuses unknown request fields and journals policy changes; the test suite passes from a long checkout path.

**Breaking changes**
- The generic MCP gate's pin file has a new format. A pin written by an earlier version is not used: calls are refused with `MCP_PIN_OUTDATED`, and the message names the pin file. Run `guard pin mcp` again to re-pin, then decide each tool again (`guard pin mcp --decide SERVER/TOOL=LEVEL`, or `guard mcp approve --card ID --decide LEVEL` on its review card). `DENY` rules in `gate.json` are kept.
- Pinning again no longer carries a level over to a tool whose definition changed: that tool is `UNDECIDED` until you decide it.
- Seven MCP shell tools have a new optional `grant_id` argument, so their tool list changed: recompute `tool_table_pin` (section 4 of docs/MCP-QUICKSTART.md).
- The Broker refuses an `actuate` / `actuate_prepare` request with a field or argument it does not know (`REQUEST_FIELD_UNKNOWN`, `ARGS_UNKNOWN_FIELD`); `git.push` also refuses one in its own checks (`GIT_ARGS_BAD`). A client that sent extra fields must stop sending them.

**Fixed**
- `git.push` ignored arguments it does not know: a request with `force_with_lease: true` (or a misspelt key) under a pre-approving delegation ran a normal fast-forward push without a card. It is now refused and nothing runs; the same holds for every built-in operation kind and for unknown top-level request fields.
- In the generic MCP gate, a tool whose definition changed kept the level the owner had set for the old definition after a new pin. Each definition now needs its own decision.
- The test suite failed from a checkout path longer than about 100 bytes, because test Unix sockets went over the 107-byte limit. Test sockets now go to a short directory (the checkout's `.tmp-run`, then `TMPDIR`, or `GUARD_TEST_SOCK_DIR`), with a clear error when none is short enough.

**Added**
- Review cards in the generic MCP gate: a call to a new or changed tool sends nothing and returns a card showing each changed field before and after. Changed definitions are not offered in `tools/list` until decided.
- `guard mcp show --card ID` (the whole card) and `guard mcp deny --card ID [--reason TEXT] [--yes]` (refuse it; the same call stays refused until the card expires). `guard pin mcp --decide SERVER/TOOL=LEVEL` and `--accept-new`; `guard mcp approve --decide LEVEL` on a review card.
- A change journal for the generic MCP gate (`DIR/mcp-gate/policy-journal.jsonl`): pins, decisions, card approvals and denials, with definitions before and after, the time, the OS user and the command. Lines are chained by SHA-256.
- The Broker journals policy changes: each change of the delegations file (before and after SHA-256, delegations added and removed, file owner) before it decides a request on it, the Broker settings at start (one SHA-256 per setting), and the OS user and command for grants issued and revoked. A failed journal write refuses the request (`POLICY_JOURNAL_FAILED`). `guard journal policy [--dir DIR] [--json]` shows them after the journal chain check.
- MCP shell tools `git_push`, `git_push_commits`, `mail_send`, `discord_post`, `http_request`, `github_release` and `slack_post` take an optional `grant_id`. With a grant the owner issued, the call runs without a card inside the grant's limits; a grant call that cannot run is refused and never becomes a card. `payment_refund`, `resource_delete`, `authority_grant` and `file_delete` always take a card.
- `guard grant issue --json` prints the new grant as one JSON line (`grant_id`, kind, target, uses, expiry) for scripts.

**Changed**
- Card displays and approve / deny / grant result lines start with the time in ISO 8601 with milliseconds and this machine's UTC offset (for example `2026-12-15T10:00:00.123+09:00`).
- `guard --help` lists the new commands and options.

## 0.3.0-rc4 — internal release candidate, not released

Fixes to the strict doctor, to how `guard` creates directories, to the built-in MCP shell's tool pin, to `guard try` without a terminal, and to the commands `guard` prints. The Guard CLI package `0.1.0-preview.4` is unchanged.

**Fixed**
- `guard doctor --profile strict` passed any Broker user that exists and is not root or the user running the check, such as `nobody` or `daemon`, even when the Broker's files belonged to someone else. It now compares the declared Broker user's uid with the real owner of the Broker directory, the socket directory, the active Broker config and the secret files (evidence key, anchor repository token, witness key). The owner is read without following symlinks. A mismatch fails and names the path, the expected user and the owner's uid.
- The secret files used to be required to belong to the user running the check, which a separate Broker user can never satisfy. In a strict workspace they must now belong to the Broker user. The Broker directory is private (`0700`), so run the check as the Broker user or as root; as another user the files cannot be inspected and show as missing.
- In the layout the strict profile recommends, the check failed when run as the Broker user (the only user that can read the Broker's config) and failed a workspace with search bits for group or others, which the Broker user and the agent need to reach `broker/`, the signer files and the socket. Running as the Broker user now passes when `guard.json` declares a separate agent user and the workspace belongs to the owner; the recommended mode is `0710` with the Broker user and the agent user in the workspace group (`o+x` is not needed when they share it), and the check accepts `0710` and `0711`, while read or write bits for group or others still fail. New rows check the folders above the workspace (`parent folders`) and the folders holding the signer files (`signer folder`). A Broker config this user cannot read now says to run the check as the Broker user or root. `guard init --profile strict` prints the matching steps (`chmod 0710` on the workspace and `owner/`, the agent's group on `run/`, `--socket-mode 0660`, and the check as the Broker user).
- A Unix socket path over 107 bytes was refused without saying why for the approval receiver's `socket_path`, `guard-anchor-witness serve --socket` and the Broker config's `anchor.witness_socket.path`. Each now says the path is too long, with its length and the 107-byte limit. The codes: the approval receiver's path is now also checked when the config is loaded, and there the refusal is `STARTUP_CONFIG_BAD_VALUE` (before, such a path reached the receiver and failed with `M8_RECEIVER_SOCKET_UNSAFE`); at listen the receiver still refuses it with `M8_RECEIVER_SOCKET_UNSAFE`; witness serve with `WITNESS_SOCKET_BAD`; the Broker's `anchor.witness_socket.path` with `ANCHOR_CONFIG_BAD`.
- The Broker user name is looked up only when it is a plain account name (letters, digits, `_`, `.`, `-`; no leading `-`).
- It now also checks the owner-side files: `guard.json` and the owner signer files must belong to the workspace owner or root, never to the Broker user, and must not be writable by group or others; the workspace directory must not belong to the Broker user.
- A folder swapped for a symbolic link between the `/proc` and `/sys` check and the mkdir was followed: the directories were created outside the checked path, and a link to `/proc/self` made the command hang. Directories are now made one level at a time, each through the open directory above it and never through a symlink. A swapped folder fails with `PATH_CHANGED` and what had already been made is removed; limits on the number of levels and on time (`PATH_TOO_DEEP`, `PATH_TIMEOUT`) mean it can no longer wait forever. Each path component is checked (not empty, not `.` or `..`, no `/` or NUL).
- `guard init --profile strict` now refuses, before it creates anything, a location below a folder that does not belong to this user, the Broker user or root, or that group or others can write to (`GUARD_DIR_UNTRUSTED`). `guard doctor` warns that with a single OS user the ownership of the parent folders cannot be guaranteed.
- Where `/proc/self/fd` cannot be used, the same steps run on paths: a swap is found afterwards, what was created is removed where it can still be reached, and the cleanup is written to a journal when the caller gives one. A directory can briefly exist in the wrong place in that case (see `docs/LIMITATIONS.md`).
- `guard init --profile strict --agent-user NAME` records the OS user the agent runs as (`agent_user` in `guard.json`). `guard init` refuses to run as that user (`GUARD_RUNNING_AS_AGENT`), and `guard doctor --profile strict` fails when it runs as that user or when it is the Broker user; without `agent_user` it warns.
- The built-in MCP shell's `tool_table_pin` covered only each tool's name and input schema, so a changed description or annotation started without complaint. It now covers name, title, description, input and output schema and annotations, like the generic gate's pins.
- `guard try` without a terminal signed the practice card with the owner key and pushed without asking. It now signs nothing unless `--yes` is given.
- The commands `guard mcp wrap-config` prints (unwrap-config, pin) now carry the `--dir` it used; before, the printed restore command failed with `GUARD_MCP_BACKUP_MISSING` for any workspace other than the default one. The README's generic gate lines now use the quickstart's `--dir ~/guard-ws`.
- `guard init --profile strict` followed a symbolic link that already existed in the workspace path, and checked only the folders above the link's target. A path through a symbolic link is now refused before anything is created (`GUARD_DIR_UNTRUSTED`), also when the link appears or disappears while the path is being checked, and the folders above the path as written must belong to this user, the Broker user or root. The light profile still follows a link that exists when the command starts (see `docs/LIMITATIONS.md` for the measured figure).
- A directory made and then moved or replaced before it could be opened was not recorded, and the error said nothing was created. It is now removed when it can still be identified, and otherwise named in the error as left over and written to the cleanup journal.
- `guard doctor` showed a symbolic link in place of a key file or directory as mode `777`; it now says it is a symbolic link. When `guard init` stops because a folder was replaced, the message names any folders it could not remove.
- `guard-metrics` reports an empty journal as `empty journal(s) (0 rows)` instead of a file that is not Guard evidence.
- `guard-mcp --explain` knows `GRANT_FORBIDDEN_OP`, `GRANT_UNKNOWN`, `BATCH_CARD_NOT_PENDING`, `REFUSED`, `APPROVE_NS_MISMATCH`, `GUARD_DIR_NOT_WRITABLE`, `GUARD_INTERNAL_ERROR` and `GUARD_MCP_BACKUP_MISSING`.
- The MCP tool list and instructions are plain English (the Japanese copy of the approval sentence is removed).
- `examples/first-operation.mjs` run from this pack says it needs the Guard CLI package instead of failing with `ERR_MODULE_NOT_FOUND`.
- `guard doctor` reports podman as an INFO row: it is only looked up, never run.

**Changed**
- A `tool_table_pin` made by an earlier version is refused with `TOOL_TABLE_PIN_OUTDATED`; compute it again as in `docs/MCP-QUICKSTART.md` section 4 (`guard doctor` says so too). Because the tool descriptions changed, a pin made by 0.3.0-rc4 before this fix gives `TOOL_TABLE_PIN_MISMATCH` and needs the same step.

## 0.3.0-rc3 — internal release candidate, not released

Fixes from a first-user check of 0.3.0-rc2. The Guard CLI package `0.1.0-preview.4` is unchanged.

**Fixed**
- The `/proc` and `/sys` check resolved the path as text, so a symlink followed by `..` (for example `LINK/../x` with `LINK` pointing into `/proc`) passed the check while mkdir went into `/proc`. The check now resolves the path the way the kernel does (existing parts through their real path, `..` applied to the resolved directory) and mkdir creates exactly the path that was checked.
- `tools/guard-charter.mjs init --dir` and `examples/loopback-demo.mjs --workdir` now use the same check (`CHARTER_DIR_PSEUDO_FS`; the demo exits 2 with a next step). Every recursive mkdir of a directory named on a command line (`--dir`, `--workdir`, `--evidence-dir`) goes through it; the remaining ones create subdirectories inside a directory the tool made or checked itself.
- `examples/loopback-demo.mjs` exits 130 on SIGTERM, SIGINT or SIGHUP after removing its working directory; a second signal, or a clean-up longer than 8 s, ends it at once.
- `guard-metrics` on a workspace made by `guard init` stopped at `broker/delegations.json` ("not a Guard evidence row", exit 2). A directory scan now takes a `*.json` / `*.jsonl` file only when it reads as Guard rows (a JSON array of rows, or JSON Lines whose first line is a row) and never known configuration files; the files it left out are named on stderr. A file named directly is still read as before.
- `guard doctor --profile strict` passed a strict workspace whose Broker user is `root`. It now fails when the Broker user is root (uid 0), does not exist, or is the user running the check.
- `guard mcp approve` without a terminal signed without asking. It now signs only with `--yes` there; on a terminal it asks `[y/N]` as before. There is no `guard mcp deny`: an unsigned card never runs and expires on its own (900 s by default).
- `guard-approve-mcp approve --statement ... --sig-file ...`: a refused signature now names the SSH namespace the workspace verifies and the `ssh-keygen -Y sign -n` form to use.

## 0.3.0-rc2 — internal release candidate, not released

Fixes from a first-user rehearsal of 0.3.0-rc1. The Guard CLI package `0.1.0-preview.4` is unchanged.

**Fixed**
- A `--dir` or `--evidence-dir` under `/proc` or `/sys` made `guard init` and `tools/guard-live-e2e.mjs` hang (a recursive mkdir that never returns there). A shared check now runs before the recursive mkdir of the directories `guard` and `tools/guard-live-e2e.mjs` are given: it walks up to the nearest existing directory in a bounded number of steps and refuses `/proc` and `/sys`, also behind a symlink (`GUARD_DIR_PSEUDO_FS`, `EVIDENCE_DIR_PSEUDO_FS`). Regression tests run these commands with a hard timeout. (0.3.0-rc3 closes the remaining cases below.)
- `guard-approve-mcp approve --key ... --confirm ...` in a light workspace was refused without a reason: the light profile verifies the namespace `immune-guard-test-v1`, the CLI signed in `immune-guard-approve-v1`. The namespace now comes from the workspace (`--dir`, or the workspace holding `--socket`); a different `--ns` is refused before signing (`APPROVE_NS_MISMATCH`), and a refusal after signing in the default namespace names the likely cause.
- `guard approve --list` / `-i` was always empty for a `guard init` workspace without saying why: it lists the Broker's own cards only, and now prints where MCP-client cards (`guard-approve-mcp`) and generic-gate cards (`guard mcp cards`) wait. The README has a table of the three entry points.
- `guard grant issue` said the agent names the grant in its request; it now says that clients of the Broker socket do, and that the MCP shell's tools do not take a `grant_id` in this release.
- `guard doctor --profile strict` passed a hardened light workspace. It now fails it (`separate OS user`); a strict workspace passes only when its Broker user exists and is not the user running the check.
- `guard-metrics DIR` on a Broker directory stopped at the pretty-printed `actuator-config/*.json` with advice about a torn line. In a directory it now skips `actuator-config/` and JSON object files; the advice for a file that is not a log names the journal.
- `guard mcp approve` signed on a terminal even when the owner answered "n". It now asks `[y/N]` on a terminal and signs only after "y" (`--yes` skips the question).
- `SHA256SUMS` listed the four historical Guard CLI tarballs, which are not in the repository, so a plain `sha256sum -c SHA256SUMS` exited 1. It now lists exactly the repository's files; the tarball digests stay in `release-manifest.json` and the README.
- `guard init` into a directory the user cannot write ended with `GUARD_INTERNAL_ERROR EACCES`. It now stops first with `GUARD_DIR_NOT_WRITABLE`, the directory and a next step; any other permission error is reported as `GUARD_PERMISSION_DENIED` with the path.
- A malformed revocation list (`krl`) for grants now stops the Broker at start (`GRANT_KRL_BAD`) instead of failing every later check.
- The notification hook also removes URL userinfo written with an upper-case scheme, percent-encoded `/` or `@`, backslashes, a web scheme with one slash or none, or several `@`.
- `guard <command> --help` prints the command list (exit 0) for every command, without needing a workspace.

**Documentation**
- README: which part of the repository you have and where each card is approved; grants and MCP clients; strict doctor and light workspaces. MCP quickstart: the light-workspace approval without `--ns`, `guard-metrics` on a workspace, the catch-all `"*": "DENY"` answering `MCP_TOOL_UNKNOWN`, audit lines of `ALLOW`, `GUARD_MCP_BACKUP_MISSING`. Limitations: socket path length (107 bytes), `/proc` and `/sys`, `guard try` without a terminal, grants and MCP clients, the three approval entry points.

## 0.3.0-rc1 — internal release candidate, not released

The Guard CLI package `0.1.0-preview.4` is unchanged. This release candidate adds real GitHub and Slack endpoints that the Broker owner enables, a generic MCP gate, approval tools (budgeted grants, per-kind logged paths, batch and interactive approval, a notification hook), Tier 2 journal anchors and a strict profile. Verified on one Linux machine with local repositories and local HTTPS fakes; runs against live accounts are not part of the recorded verification. Limits: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

Correction, written for 0.3.0-rc10.3: runs against real GitHub and Slack services were done later. They are listed by date and version under 0.3.0-rc10.3 (Documentation).

**Getting started**
- New `guard` command (`bin/guard.mjs`): `guard init` creates a ready-to-run workspace with nothing to edit by hand (owner key, signer files, Broker state, an owner-signed charter, the MCP shell config with computed pins, a Claude Code / Cursor / generic client snippet, a local practice repository); `guard try` runs one protected push end to end (card, owner signature, push, read-back, journal check); `guard doctor` is an offline self-check; `guard up` / `guard down` start and stop the workspace's Broker by recorded pid; `guard anchor verify` checks a journal.
- Eleven gated tools (the ten of `0.2.0-rc1` plus `git_push_commits`); the tool table, the server version (`0.3.0-rc1`) and so the pin changed, so existing configs need their pin recomputed (`guard init` does this for a new workspace).
- The default `light` profile (`profile: "light"`, host option `signer_mode: "local"`) lets one OS user run the Broker, the MCP shell and the owner's signer files; the config written by `guard init` now starts `guard-mcp` as printed (checked by an automated test that starts the snippet and reads `tools/list`). The strict profile keeps root-owned signer files.
- `guard try` can be run repeatedly: the journal is kept, a practice repository that already has the same content is handled, and a failure always names its reason. `guard init` removes what it created if a step fails (for example no C compiler), so the same command can be run again after the fix.
- The light profile (one OS user) states its boundary in `guard init`, `guard doctor`, `guard up` and the README: the owner signature is enforced, but credentials are not isolated from an agent that runs as the same OS user with a shell. The strict profile (`--profile strict --broker-user NAME`) prints the root steps for a separate Broker user and never runs them.

**Operations**
- `git_push_commits` (`git.push_commits`): push existing commits (several commits and files, dotfiles included) as a git bundle, fast-forward only, with the new tip bound by the owner's signature; new branches only through `ref_patterns`; `protected_paths` keep workflow files off the logged path. `git_push` is unchanged.
- `slack_post` now targets the Slack Bot API (`chat.postMessage`), classifies `ok:false` answers and HTTP 429 (`SLACK_NOT_IN_CHANNEL`, `SLACK_CHANNEL_NOT_FOUND`, `SLACK_AUTH_FAILED`, `SLACK_RATE_LIMITED` with `retry_after_s`, `SLACK_API_ERROR`). `github_release` sends the GitHub API version and user agent headers and reports `GITHUB_AUTH_FAILED`. Both accept the real service origin only with `real_endpoint: true`, accept loopback HTTPS with a private CA only for `127.0.0.1` (`test_only` + `test_ca_file`), verify certificates, never follow redirects, and keep the token in the Broker. Tests use a local HTTPS server only.
- Production MCP host `src/mcp/prod-host.mjs` with an owner-signed charter (`tools/guard-charter.mjs`).
- `github_pr_create` (`github.pr_create`, target `github-pr:<owner/name>`): open one pull request through the GitHub REST API (`POST /repos/{repo}/pulls`, read back by number). The owner's signed card binds the repository, head, base, title and the body's hash; `bases` and `head_patterns` limit where it can point. The real origin `https://api.github.com` is accepted only with `real_endpoint: true`; redirects are never followed and the token never appears in a card, the journal or an answer. Example: `examples/actuator-config/github.pr_create.json.example`.
- `git_push_commits` over HTTPS is checked against a local HTTPS git server: the token file (0600) reaches git only through a file descriptor (never the URL, arguments, environment or git config), multi-commit and multi-file pushes to a new feature branch and fast-forwards are read back, and force, `+` refs, unlisted refs and tags are refused before any request.
- `git_push_commits` against a real endpoint: the time limits now fit a real network (30 s per git call and 90 s per resolve or push by default, instead of 5 s / 20 s). `step_timeout_ms` (1000–60000) and `total_timeout_ms` (5000–120000) in `git.push_commits.json` can change them; a value outside the range, or a total below the step, is refused (`GIT_TIMEOUT_BAD`). The Broker's wait for the operation and the Guard's channel to the Broker (now up to 300 s) are longer than the actuator's own limit, so a slow push ends as `GIT_TIMEOUT` instead of being cut off first.
- A slow or failed network read is no longer reported as a changed target: when the second look at the target right before sending fails (timeout, network or operation error, exception), the answer carries that failure's own code (`GIT_TIMEOUT`, `TARGET_RESOLVE_FAILED`, ...) with `UNRESOLVED` and nothing is sent; `TARGET_CHANGED` is kept for a second look that succeeds and finds something other than what the owner signed. The same holds for the last tip check inside the push.
- `tools/guard-live-e2e.mjs`: an end-to-end check of the GitHub (push and pull request), Slack and Discord operations. A passed check now keeps non-secret audit facts in its summary (`branch`, `head_sha`, `pr_number`, `record_ref`); the token scan is unchanged. `--mode fake` (default) runs everything against local HTTPS fakes with a throwaway owner key and needs no network; `--mode live` drives a running Broker over its socket and signs with the owner's SSH key, can verify that a token file is unreadable for the current user (`--secret-check-path`), never prints a token, and exits 0 only when every check passed.
- Journal anchors: an anchor-sink layer with the existing local tail anchor (byte-identical) and an optional independent witness that can be required, fail-closed, for high-risk operations; `tools/guard-anchor.mjs verify`.
- The Broker now reads the top-level `anchor` config key (`require`, optional `witness`), so the two-tier anchor takes effect when the Broker starts; a bad policy or an unusable required witness stops the start. `guard anchor verify` applies the Broker's own permission rules: the journal, its anchor and the keys must have no group or other bits (`0600`), otherwise it reports `JOURNAL_BAD_PERMS` / `JOURNAL_ANCHOR_BAD_PERMS`.
- Known limit, now documented: a witness log kept under the same OS user as the journal can have its tail cut together with the journal, and the witness alone cannot detect that; use another OS user or host for the witness.
- Tier 2 anchors for real: `tools/guard-anchor-witness.mjs` is a witness daemon meant to run as its own OS user. It keeps its own HMAC-chained log under its own key, a MAC'd state file and an init sentinel, answers over a local Unix socket (mode 0660, optional peer-uid allowlist through SO_PEERCRED, optional non-dumpable preload), returns a receipt `{seq, last_mac, witness_mac}` for every confirmed anchor, refuses a lower seq or another body at a seq it holds, and refuses to start when its state is missing, rolled back or inconsistent with its log (the log and the state deleted together included). The Broker side (`anchor.witness_socket`: socket path and pinned key id) holds no witness key; an unreachable witness, a timeout or a receipt that does not match runs nothing.
- `anchor.git`: an anchor repository. Each confirmed anchor is one hash-linked line appended as a new commit, pushed without force (a local bare repository, or HTTPS through the same token-on-a-file-descriptor transport as the git operations) and read back; a remote branch that moved back, was replaced or deleted, a lower seq or another body at the same seq is refused, and so is an unreachable remote.
- `guard harden` writes the strict Broker config (a required Tier 2 anchor, no logged-path uids; `--apply` puts it in place and keeps the previous file). `guard doctor --profile strict` checks the strict invariants: the anchor requirement, every Tier 2 sink reachable and consistent, the owner signer and secret files, no group- or world-writable directory, socket or hook, every `logged_*` list empty and no test-only override.
- `guard anchor verify` (`--witness-dir` / `--witness-receipt`, `--git-dir` / `--git-receipt`) and `tools/verify-actuate-record.mjs` (`tier2`) check the Tier 2 records offline: every record covered by the journal, every confirmation the journal names present at the sink, and a receipt's witness MAC or commit.

**Approval tools**
- `guard grant issue | list | revoke`: a budgeted, time-limited delegation (namespace `immune-guard-grant-v1`), signed with the owner key and checked by the Broker against the owner's own signer file; each use is journaled before the operation starts, so a restart never restores budget. Authority-widening and high-risk kinds, `mcp.call` and hard-protected refs are never grantable; no MCP tool can issue a grant.
- Logged (no-card, journaled) paths per operation kind, empty by default: `logged_refs` (`git.push`, `git.push_commits`) and `logged_channels` (`slack.post`); `LOGGED` tools in the generic gate.
- `guard approve --batch` (one signature, up to 10 cards of one kind, no high risk, used once), `guard approve -i` (interactive), `--list` and `--deny`.
- Metadata-only notification hook (Broker key `notify`) and new `guard-metrics` figures: grant consumption rate, batch approval ratio and owner approval time.

**Hardening**
- Git calls to a remote no longer block the Broker: they run as asynchronous child processes, and other requests are answered while a slow remote is pending. The git time limits and the Guard's channel to the Broker are bounded consistently (fail-closed).
- `github_pr_create`: an HTTP 2xx answer without a PR number is `UNKNOWN` (the pull request may exist), not `NOT_SENT`.
- The grant verifier reads the owner signer file and the revocation list once at start and keeps them in memory; a symlinked or group/other-writable file is refused, so replacing them later cannot admit a forged grant.
- `guard harden` never writes through a symlink (the `.tmp` file is created with `O_CREAT|O_EXCL|O_NOFOLLOW`, the destination and backup are checked with `lstat`).
- `guard doctor --profile strict` checks the active `guard-broker.json` (an unapplied strict file does not count) and exits at once, without waiting on a timer.
- Grant signature files go to a private workspace directory, never `os.tmpdir()`.
- `tools/guard-live-e2e.mjs --evidence-dir` refuses a group- or world-writable directory, bundles the code version, a non-secret config snapshot and OS-isolation facts, and works from an extracted tarball without `.git`.
- The notification hook removes URL userinfo (`https://user:secret@host`) from every target before anything else.

**Generic MCP gate**
- Any stdio MCP server can run behind the Guard: `guard mcp serve --server NAME` relays an upstream's tools and classifies every call as `ALLOW`, `LOGGED`, `APPROVE` (a card the owner signs, used once) or `DENY`; a tool the policy does not name, or one that is not pinned, is `DENY` (fail-closed). Audit lines record tool, argument digest and result digest, never a secret.
- `guard pin mcp` records an owner-signed SHA-256 of every upstream tool definition and of the upstream start command and policy. A changed description or schema, or a new tool, disables that tool at once (`MCP_TOOL_DRIFT_DETECTED`); a bad or outdated pin is refused (`MCP_PIN_SIGNATURE_INVALID`, `MCP_PIN_STALE`).
- `guard mcp wrap-config` / `unwrap-config` point an existing client config's stdio servers at the gate and back, with a byte-for-byte backup that `unwrap-config` verifies before restoring; `guard mcp cards` and `guard mcp approve --card ID` handle the cards.
- New Broker operation `mcp.call` (`src/actuators/mcp-call.mjs`, example config `examples/actuator-config/mcp.call.json.example`): one tool call on a configured upstream, always with the owner's signed card, bound to the arguments, the pinned tool definition and the upstream start digest.
- Upstream secrets go through `env_files` (0600 files, handed only to the upstream process, redacted from answers) with an environment allowlist. Light-profile limit, documented: a program of the same OS user can read those files, the backup that `wrap-config` keeps, and a running process's `/proc/<pid>/environ`.
- `guard doctor` reports Linux isolation facilities read-only: `bwrap` and `unshare` are run once with a no-op command in new unprivileged namespaces, `podman` is only looked up; no `sudo` or package manager is run. Section 13 of `docs/MCP-QUICKSTART.md` describes the workflow.
- `guard mcp approve` shows the complete arguments of a card (no cut-off), with bidi controls, zero-width and other invisible characters as visible `\uXXXX` escapes; a call whose arguments are too long to show in full gets no card (`MCP_ARGS_TOO_LARGE_FOR_REVIEW`), and a card whose text does not match its call's digest is not signed (`MCP_CARD_ARGS_MISMATCH`).
- The gate checks its own files before trusting them: `mcp-gate` must be a `0700` directory of the user, and `gate.json`, `owner_signers` and the pin files regular files of the user that group and others cannot write; a symlink, another owner or a writable mode fails closed (`MCP_CONFIG_SYMLINK`, `MCP_CONFIG_NOT_OWNER`, `MCP_CONFIG_BAD_MODE`). `wrap-config` never writes through a symlink in `secrets/` (`GUARD_MCP_SECRETS_SYMLINK`).
- Each upstream runs in its own process group, ended as a whole (`SIGTERM`, then `SIGKILL`) when the upstream exits early, the client disconnects or the gate gets a signal, so no grandchild process stays behind.
- `guard mcp unwrap-config` stops without changing anything when the client config was edited after wrapping (`GUARD_MCP_CONFIG_EDITED`); `--force` restores the backup anyway.
- `guard-mcp --explain` also covers the `GUARD_*`, `GIT_*`, `IFC_*` and `MCP_*` code families, and `guard-mcp` adds a `GUARD_HINT:` line (start the Broker first with `guard up`) after `STARTUP_GUARD_FAILED` / `PROD_HOST_SOCKET_BAD`.
- Light-profile limit, stated plainly in the README and section 13: an agent with a shell as the same OS user can edit the gate's files or sign with the passphrase-less local owner key and so get around the gate; real isolation needs a separate OS user (strict profile).
- The gate reads and checks `owner_signers` once at start and keeps it in memory; pin and card signatures are verified against that copy (written to a fresh private file for `ssh-keygen`), so swapping the file or a symlink in after start cannot make another key count as the owner's.
- `guard mcp approve` and `guard mcp cards` also make Unicode tag characters, variation selectors, line and paragraph separators and blank filler characters (for example `U+3164`, `U+2800`, `U+034F`) visible as `\uXXXX` / `\u{XXXXX}` escapes.
- The start-up warnings of `guard up`, the MCP shell and `guard mcp serve` state the light profile's same-OS-user limit in the same words. Documented POSIX limit of the process-group clean-up: a descendant that calls `setsid()`, or a gate killed with `SIGKILL`, can leave a process running.

## 0.2.0-rc1 — Broker pack and MCP shell (release candidate, Linux)

The Guard CLI package `0.1.0-preview.4` is unchanged. This release candidate covers the rest of this repository: the Linux Broker pack and a new MCP shell, in one tree. It has been verified on one Linux machine and has not yet been run against real external services.

**MCP shell (new)**
- `bin/guard-mcp.mjs` is a stdio MCP server (protocol `2025-11-25`) with a fixed tool table whose SHA-256 is pinned in its config. `bin/mcp-shell-admin.mjs` holds the manual admin commands. Guide: `docs/MCP-QUICKSTART.md`, with client configs and a complete example config (`examples/guard-mcp.config.json.example`).
- Ten gated tools: `git_push`, `mail_send`, `discord_post` (always through the Broker's Discord path), `http_request`, `file_delete` (moves the file to `.trash/`), `github_release`, `payment_refund` (the refund amount and currency are part of what the owner signs), and new `slack_post`, `resource_delete` (a database, bucket or branch; scope and count estimate signed) and `authority_grant` (an API key or IAM / OAuth scopes; principal, sorted scopes and TTL signed, TTL capped; an issued key is never returned or logged). Each call returns a card; nothing runs until the owner signs that exact card, and a changed statement is refused.
- Reads (`read_file`, `read_web`, `read_mail`, `read_task`) are still decided automatically, and each one now writes an evidence row (target, labels, result). A read whose row cannot be written is denied (`READ_AUDIT_FAILED`).
- Tool arguments are checked strictly against each schema; integer fields are range-checked (`ARGS_TOO_SMALL`, `ARGS_TOO_BIG`).

**Production approval receiver (new)**
- Optional `approval_receiver` in the `guard-mcp` config opens a Unix socket (directory `0700`, socket `0600`) where the owner, not the agent, submits an approval for one pending card; `tools/guard-approve-mcp.mjs` (`guard-approve-mcp`: `list`, `show`, `approve`, `deny`) is the owner's tool. The MCP client has no approval path. Every approval is checked for the card's operation kind, target and exact statement, single use of both the card and the signature, and the signed expiry, before the Guard verifies the owner's SSH signature and the Broker runs the operation at most once. Forged or wrong-key signatures, tampered statements, cross-operation, cross-target and cross-request signatures, expired cards and replays are refused with 0 runs. An optional hash-chained journal records cards and outcomes without bodies, targets or signatures, and `guard-metrics` reads it for owner response times. Guide: section 11 of `docs/MCP-QUICKSTART.md`.
- The receiver journal gets an `approve_intent` line before an approved operation runs; if it cannot be written the approval is refused (`M8_RECEIVER_JOURNAL_FAILED`) and nothing runs. A card burned for a mismatch, replay, tampering or expiry stays unapprovable even when its withdrawal fails. A socket path with a symlinked ancestor directory is refused.
- `git.push` policy: an empty entry in `logged_refs` / `protected_refs` is `GIT_REF_POLICY_BAD`, and `refs/heads/HEAD` (any case) can never be logged. `guard-metrics` shows only known operation kinds; anything else is counted as `unknown`.

**Fewer cards, measured (new)**
- Branch-scoped `git.push`: an opt-in `logged_refs` list (exact refs or `prefix/*`, below `refs/heads/` only) lets routine pushes run without an owner card when the caller is a Guard host, the delegation is pre-approving and the push is a fast-forward.
- The same logged path is open to `git_push` from the MCP shell when the Broker owner lists the shell's uid in the new top-level Broker key `logged_push_uids` (default `[]`: every MCP push keeps the card). All conditions still apply: a pre-approving delegation, a ref in `logged_refs` that is not protected, a plain fast-forward, and the `git-push-logged` journal line written first (otherwise `GIT_PUSH_LOG_FAILED`, nothing pushed). When the conditions are not met, the outcome depends on the path: through the MCP shell, a push to a protected ref or to a ref outside `logged_refs` gets the normal owner card (`pending_approval`), and force, `+`, non-fast-forward, a missing `pre` delegation or a failed journal write is refused; a direct Broker call from a listed uid that does not meet them is refused without a card (`GIT_PUSH_NOT_LOGGED`). A uid in `logged_push_uids` can also call the Broker directly, without the Guard's content information-flow check, but the Broker still enforces these conditions; a malformed list stops the Broker (`LOGGED_PUSH_UIDS_BAD`). A logged push returns `executed` from the MCP shell, and `guard-metrics` counts it under AUTO `git-push-logged`. The other nine gated tools and protected refs always keep the owner card. Each such push writes `git-push-logged` lines (ref, commit, path, digest; no content) to the HMAC-chained actuator journal first; if that write fails, nothing is pushed. Default: no logged refs, every push needs the card.
- `refs/heads/main`, `refs/heads/master`, `refs/heads/release/*` and `refs/tags/*` are hard-protected; `protected_refs` adds more. A `logged_refs` entry that could match a protected ref (wildcards and case variants included) stops the Broker at start-up (`PROTECTED_REF_IN_LOGGED_REFS`); a malformed one too (`GIT_REF_POLICY_BAD`). Force pushes are refused (`GIT_FORCE_REFUSED`).
- `tools/guard-metrics.mjs` (`guard-metrics`): read-only metrics from the actuator journal and Guard evidence: owner cards per day and per operation, AUTO / APPROVE / DENY shares (AUTO split into read-audit, git-push-logged, other), owner response time (median, p95, share under 2 s), deny and expiry rates. Counts and rates only, `--json` for machines.
- `resource_delete`: the docs now state that `count_estimate` is a signed estimate for the owner's review, not a limit the deletion endpoint enforces.

**Safety model**
- Every Broker operation declares `reversible` and `widens_authority`. Anything that is not reversible or that widens authority is never decided below owner approval, whatever the recipient ceiling or a delegation says (a refusal still wins).
- A signed card is bound to one operation: it names the operation kind, a target in that operation's namespace, and the hash of the operation's bound values. A card signed for one operation (for example `http_request`) is refused by any other (for example `discord_post`), also when two destinations share a name, and a card with a bound-values hash is refused by an operation that has none.
- The release tarball build fails if a shipped file contains a build-machine path or an internal name.

**Easier to start and to debug**
- `guard-mcp --help`, `--version`, and `--explain <CODE>` (case-insensitive; an unknown code exits 2 and lists the known ones). With no argument it says what is missing. With a terminal on stderr, or `IMMUNE_MCP_HINTS=1`, each refusal code is followed by its cause and next step; the one-line code that MCP clients log is unchanged.
- `tools/mcp-pin.mjs` computes the two config pins and explains ownership problems instead of failing with a stack trace.
- `examples/mcp-loopback-demo.mjs`: one command, no setup, leaves nothing behind. `examples/loopback-demo.mjs` switches to a short private directory by itself when the path is too long for a Unix socket (never `/tmp`).

**Packaging**
- `package.json` (zero dependencies, Node.js 22.15 or newer, marked `private`: distributed as this repository and a tarball, not on npm) with `npm test`, `npm run demo`, `npm run demo:mcp`. In the repository `npm test` runs the full test suite (`npm run test:core`, `npm run test:mcp` and `npm run pack:rc` are repository-only too); the release tarball ships no tests, and there `npm test` runs both demos and leaves nothing behind.
- `packaging/build-rc-pack.sh` builds the tarball and checks it offline: its own `SHA256SUMS` lists exactly the shipped files (`sha256sum -c SHA256SUMS` passes without extra flags), no broken relative links, and both demos pass from the extracted copy.

**Release-candidate polish**
- `guard-mcp --explain M8_RECEIVER_*` now explains the approval receiver (section 11) instead of the block / nonce store; config hints point to section 6 "Config file"; the `TOOL_TABLE_PIN_MISMATCH` hint uses `node tools/mcp-pin.mjs tool-list`; `--explain` with no code lists the known codes.
- `mcp-shell-admin --help` / `--version` (exit 0); with a terminal or `IMMUNE_MCP_HINTS=1` a refusal adds the cause and next step. `guard-approve-mcp` gives the same "receiver did not answer" message for every command.
- `guard-metrics` counts an approval once when both the Broker journal and the approval-receiver journal are given.
- The MCP tool table in `docs/MCP-QUICKSTART.md` lists only MCP tools; Guard-side reads are documented separately. All `package.json` bins use `./` and every shipped script with a shebang is executable.

**Not yet**
- A production host module for the MCP shell, a production deployment of the approval receiver, and runs against real external services.

## Earlier: Discord Webhook Broker pack (Linux, preview; now part of 0.2.0-rc1)

No new tarball and no change to the `0.1.0-preview.4` package, its CLI or its behaviour.

- Added a minimal pack for putting a human-approved Guard in front of one Discord webhook: `tools/guard-broker.mjs` (Broker on a Unix socket; holds the webhook URL and the evidence key), `tools/guard-webhook-owner.mjs` (owner commands), `tools/immune-approve.py` (approval screen and `ssh-keygen -Y sign`), `tools/discord-mock-receiver.mjs`, the Guard modules in `src/`, `config/labels.default.json`, and `examples/` (`loopback-demo.mjs`, `discord-agent-sample.mjs`, `discord-agent-ssh.mjs`, `guard-broker.json.example`).
- Linux OS-user privilege separation: Broker and agent run as different OS users; the Broker gates callers by peer uid (`SO_PEERCRED`) and computes the evidence HMACs itself.
- Approval card signed with an SSH key on a separate screen; the approval-screen UI is in English.
- Broker modes `observe` (approve and record, never post) and `enforce`.
- A rejected draft stays blocked after the Guard restarts (`DENY_NON_OVERRIDABLE`, `DENIED_CONTENT_RESUBMITTED`) when the host reloads the evidence rows.
- One-command demos from a fresh clone, no sudo and no network: `node examples/loopback-demo.mjs` and `node examples/loopback-demo.mjs --ssh`. Setup guide: `docs/DISCORD-QUICKSTART.md`.
- Verified on one Linux machine (Node.js v24.22.1, Python 3.13.5, gcc 14.2): both demos; and, with separate Broker and agent OS users and a local mock receiver instead of Discord, privilege separation (`EACCES` for the agent on the Broker's files), `observe` with 0 HTTP requests, one approved send with a matching `screen_sha256`, and reject then restart then resubmission blocked with 0 HTTP requests.
- Not included: Slack, email, payments or other connectors; a Broker on a separate machine; production approver mode (the approver key is a trial key in test mode); attachments and message splitting; non-Linux systems; a persistent evidence store; the test suite (it is in this repository, not in the release tarball). Not claimed to be production-proven.

Behaviour changes in the Discord pack (the `0.1.0-preview.4` package, its CLI and its behaviour are unchanged):


- Discord pack setup is the delegated path (Broker `actuate` + a registered `discord.post` delegation). `docs/DISCORD-QUICKSTART.md` and the `examples/discord-agent-*.mjs` / `examples/loopback-demo.mjs` flow use that path. `testOnlyUndelegatedExits:true` is documented only as an in-tree test option, not as the quickstart. A send needs the owner's approval and signature. The real-Discord procedure is the same steps and does not send.
- nothing hands out the power to mark a sink as delegated. `claimBrander()` is removed; the Discord webhook sink is built inside `src/delegated-sink.mjs` (`src/webhook-sink.mjs` re-exports it) and brands only the function it builds, with the Broker socket it talks to. The Guard accepts the brand only for its own evidence Broker socket, and `createGuard` refuses to start with `DELEGATION_BRAND_TAMPERED` if the primitives behind the brand were replaced. Behavioural expectations (characterisation) unchanged.
- `testOnlyAcceptUnverifiedTasks:true` and `IMMUNE_GUARD_TEST_ONLY_ACCEPT_UNVERIFIED_TASKS=1` print a `GUARD_WARNING` at start when they take effect (same shape as the `testOnlyUndelegatedExits` warning). In prod the construction option is refused (`TEST_ONLY_OPT_OUT_REFUSED`); the environment variable is ignored (so a process can still hold a prod-sim guard next to a test guard). `docs/LIMITATIONS.md` notes that real file operations go only through Broker `actuate`; `fileActuator` is for existing tests.
- `VERIFIED_TASKS` is no longer exported; only `isVerifiedTask(rec)` is public and `loadTasks` is the only writer. Exported Sets that decide a verdict (`EXTERNAL_TOOLS`, `ROLES`, `LOCATOR_KINDS`) are read-only; `REGISTRY` pairs and the `TOOLS` / `BASE_TOOLS` entries (and their `control` lists) are frozen. Behavioural expectations (characterisation) unchanged.
- the delegated-sink and verified-task marks are private class fields (no WeakMap / WeakSet / Reflect call to replace). The Guard records the built-ins its checks use (`src/intrinsics.mjs`: Reflect apply/get, WeakMap and WeakSet methods, Function.prototype call/apply/bind/toString, Object freeze/isFrozen/getOwnPropertyDescriptor, Map.prototype.get), checks at load that each is native (through a fresh realm's toString), and `createGuard` refuses to start with `DELEGATION_BRAND_TAMPERED` when one is not native or was replaced later. Code that runs before the Guard in the same process is inside the trust boundary (docs/LIMITATIONS.md).
- Characterisation tests: behavioural expectations stay unchanged; the only allowed characterisation diff is the one construction option line (`testOnlyUndelegatedExits:true`).
- `examples/loopback-demo.mjs`: checks before starting (Linux, Node with `process.execve`, Unix-socket path of at most 107 bytes, no leftover work directory) and stops with exit 2 and a reason; prints the Broker's stderr when the Broker fails to start; cleans up and exits 130 on SIGINT/SIGTERM/SIGHUP; clear messages for a missing `cc` or `python3` and for a read-only checkout (`--workdir`).
- `tools/guard-broker.mjs`: a socket path over 107 bytes and a Node without `process.execve` are refused at start-up with `BROKER_SOCKET: path too long` / `BROKER_NODE_TOO_OLD` (exit 2); the two absolute-path messages mention that `..` and `//` are not allowed.
- `tools/guard-broker.mjs`: only one Broker per state directory and per socket. A second start exits 2 with `BROKER_ALREADY_RUNNING` and no longer removes the first Broker's socket and ready file; stale lock and socket files left by a killed Broker are cleaned up; a lock that cannot be read, or a `--socket` path that is not a socket, refuses to start. New file `guard-broker.lock` in the Broker's state directory.
- `src/guard.mjs`: a failed webhook send still returns `DENY` with `reasons: ["SINK_FAILED"]`, and now also a `detail` field for a fixed list of operating states (for example `WEBHOOK_GONE` for HTTP 404). Evidence rows and decisions are unchanged.
- `examples/discord-agent-ssh.mjs`: `OBSERVED` now prints a note and exits 0 (it exited 1).
- `demo.mjs`: outside an installed npm package it exits 2 with instructions instead of `ERR_MODULE_NOT_FOUND`.
- Documentation: `docs/TROUBLESHOOTING.md` (new), `docs/DISCORD-QUICKSTART.md` (prerequisites, time, secrecy, `test_loopback_only`), README section "Using it with OpenClaw" (sourced from OpenClaw's documentation, not verified in a real environment), `QUICKSTART.md` and `docs/DEMO.md` aligned.

## 0.1.0-preview.4 — 2026-11-12 (Technical Preview, GitHub prerelease)

Tarball `ground-immune-guard-0.1.0-preview.4.tgz`, SHA-256 `6bdc758c1059b2e530393e9f9a61706bbb097410ab88afb80adde55668e88168`. Apache-2.0. **Anyone using Guard on Windows should upgrade from preview.3.**

- Windows: fix `guard protect` returning `UNRESOLVED` / `GUARD_UNAVAILABLE` (exit 4) for every operation. After the atomic rename of an evidence record, the file evidence store flushed the evidence directory by opening it and calling `fsync`. Windows cannot flush a directory handle (`EPERM`, or `EISDIR` on open), so every `protect` against a file store failed after the ADMISSION record had already been written; the simulated Broker never ran. On `win32` the directory flush is now skipped when it fails with `EISDIR`/`EPERM`/`EACCES`/`EINVAL`; the rename remains the commit point. Other platforms are unchanged and still fail closed on any directory-flush error. Evidence written by preview.3 on Windows still verifies but holds ADMISSION records without DISPATCH/RESULT; start a fresh `guard init` directory.
- CLI: `GUARD_DEBUG=1` writes the underlying evidence-store or CLI error (`code`, `syscall`, redacted message) to stderr as a `guard debug:` line. Paths are redacted. stdout, verdicts and exit codes are unchanged; without the variable nothing extra is printed.
- Regression test: `packaging/test-windows-evidence.mjs` (in the tarball) simulates the Windows directory-handle errors, checks the README sequence (exit codes 0/4/3/4, `verify` `count: 5`, SHADOW `OBSERVED`) and checks that non-Windows platforms still fail closed.
- Verified with these exact tarball bytes on Linux x86_64 (Node 22.23.4 and 24.22.1), Windows 11 (Node 24.14.0) and macOS 26.6.2 on Apple Silicon (Node 24.15.0): SHA-256 match, `guard --version` 0.1.0-preview.4, README CLI exits 0/4/3/4, `verify` count 5, SHADOW `OBSERVED`, regression test all checks passed, both examples matched. See `validation-preview.4.json`.
- Public API, decisions, other platforms' behaviour and examples are otherwise unchanged from preview.3.
- Known cosmetic leftovers inside the tarball (not runtime): the bundled terminal GIF and architecture badge still show preview.3, and the bundled `CHANGELOG.md` / `RELEASE-NOTES.md` / `README.md` were frozen before publication and describe this version as a local candidate. The repository copies of the GIF and diagram show preview.4.

## 0.1.0-preview.3 — 2026-11-11 (Technical Preview, GitHub prerelease)

Tarball `ground-immune-guard-0.1.0-preview.3.tgz`, SHA-256 `8b8e0ce3a546f623be88e69d857402d4c7cc2e68596b51cffd58e021c975067d`. **Known issue:** on Windows every `guard protect` returns `UNRESOLVED` / `GUARD_UNAVAILABLE`; use 0.1.0-preview.4.

- License: Apache-2.0 (copyright ORIMUSU Inc.) with NOTICE. preview.1 and preview.2 artifacts stay under the PolyForm Free Trial terms they shipped with.
- The tarball includes the TypeScript source of the Guard public surface and the admission kernel; `npm run build` reproduces `dist/`. `dist/` is not byte-identical to preview.2 (comment and license-banner changes); the public API and example/quickstart behaviour are unchanged.
- New example `examples/tamper-after-approval.mjs`: a post-admission substitution yields `UNRESOLVED` / `TARGET_CHANGED` and does not execute (LIMITED_BLOCKING only).
- Breaking, kernel evidence protocol: the compatibility token changed; envelopes created with the preview.2 token return `UNSUPPORTED_PROTOCOL`. Guard `guard-v0.1` journals are unaffected.
- Repository: new public git history (author and committer use a GitHub noreply address), community files, Apache-2.0 docs.

## 0.1.0-preview.2 — 2026-11-10 (Technical Preview, GitHub prerelease)

Repacked from the frozen 0.1.0-preview.1 tarball; see `packaging/build-preview.sh`. Decision, evidence and execution logic are byte-identical to preview.1, except for the CLI changes below.

- CLI: in LIMITED_BLOCKING, `guard protect` exits 0 ADMITTED, 3 DENIED, 4 UNRESOLVED (2 usage/configuration/evidence error); `guard --version`. Previously every evaluated decision exited 0.
- CLI: SHADOW (observe-only) keeps exit 0 for every verdict by default so it can be added to CI without failing jobs; `--fail-on-verdict` opts in to 3/4. Errors exit 2 in all modes.
- Package metadata: `license` is `SEE LICENSE IN LICENSE`; the full PolyForm Free Trial 1.0.0 text shipped as `LICENSE` in that tarball.
- Embedded documentation replaced with the then-current repository docs; stale pre-release drafts (`WEBSITE.md`, `LAUNCH-DRAFT.md`) and "publication blocked / license UNDECIDED" text removed from the package.
- Docs: install sequence (new directory + `npm init -y`), real output in EXPLAIN, `status` semantics, license summary; secondary docs moved under `docs/`.

## 0.1.0-preview.1 — 2026-11-04 (Technical Preview, GitHub prerelease)

- Small Guard surface with exact operation/scope admission and separate ADMITTED, DENIED and UNRESOLVED decisions.
- Default non-blocking Shadow observation; explicit local Limited Blocking and one-use Broker binding.
- GitHub metadata adapter; no built-in GitHub credential or write transport.
- Durable local evidence, slim explanation, replay and restart duplicate protection in tested conditions.
- Local development CLI, JS/TS examples and offline consumer validation.
- Advanced Recovery/Governance/Adaptive stay outside default Guard runtime.

Known limitations and physical qualification remain mandatory. No real credential isolation, malicious-attack protection or production readiness is claimed by this version. This release was licensed under PolyForm Free Trial 1.0.0.

## Publication preparation — 2026-11-04

- Standalone documentation and tarball repository, minimal architecture, and an explicit human approval step before publication.
- Added separately scoped later Broker evidence summary. Frozen package bytes and runtime unchanged.
