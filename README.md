# GROUND IMMUNE Guard — Technical Preview

**Start here.** The light profile (one OS user, the default of `guard init`) lets you try a local demo on this machine. Keeping credentials away from the agent needs the strict profile plus a proper separation of OS users: the Broker runs as its own OS user, separate from the agent.

**Agent operations get a verdict, never a silent allow.**

> **New in `0.3.0-rc10.3`:** after a git push, the Broker's read-back checks the approved target branch only: the commit counts as on the ref only when that branch's tip equals it, so a commit that landed only on another branch reads back as a mismatch. The documentation now names the runs against real GitHub and Slack by version, says that credentials are isolated only in the strict profile, and states the scope of the generic MCP gate and of the records ([CHANGELOG](CHANGELOG.md)).
>
> **New in `0.3.0-rc10.2`:** with a memory server configured, an approval card is written under a temporary name, gets its final name, and only then is the ledger's `card` row written, so neither a card that cannot be written nor a rename that fails leaves a ledger row or argument text, and a ledger that cannot record the row leaves no card; a card of a memory write without its ledger row is not shown, signed or used; the repository's test runner `tools/run-tests.mjs` is no longer in the package ([CHANGELOG](CHANGELOG.md)).
>
> **New in `0.3.0-rc9`:** a memory write nested thousands of levels deep is answered (`MCP_MEMORY_SCAN_INCOMPLETE`) instead of leaving the gate silent: the canonical JSON is built without recursion, and a failure while the gate handles a request is answered with an error instead of being dropped ([CHANGELOG](CHANGELOG.md)).
>
> **New in `0.3.0-rc8`:** the memory write scan is complete or the write is refused (nesting beyond 64 levels, more than 100000 values or 4 MiB are `MCP_MEMORY_SCAN_INCOMPLETE`), 40-digit hex strings and AWS key ids join the credential patterns, the notice-prefix check sees through look-alike and zero-width forms, a failed pull request keeps four more refusal classes, and `tools/run-tests.mjs` sets `TMPDIR` itself ([CHANGELOG](CHANGELOG.md)).
>
> **New in `0.3.0-rc7`:** memory servers behind the generic MCP gate get a chained write ledger (gate run, client, the arguments of each write, with only their SHA-256 digest kept when they look like they carry a credential, when their credential scan could not be completed, or when they are longer than 64 Ki characters; `guard mcp memory-ledger`), grant_id-shaped values flagged, credential-looking writes refused, and a notice on every read result; delete tools stay `DENY` and clean-up is by hand ([docs/MEMORY-OPS.md](docs/MEMORY-OPS.md)).
>
> **New in `0.3.0-rc6`:** a repeated `request_id` with other content is refused instead of answered with the earlier result; `quit` stops the Broker at once; the source archive's `SHA256SUMS` is regenerated and checked against the archive's own content when it is built.
>
> **New in `0.3.0-rc5`:** the generic MCP gate decides each tool definition separately and shows a changed definition before and after on a review card (`guard mcp show`, `guard mcp deny`); MCP shell tools can run inside an owner's grant (`grant_id`); the Broker refuses unknown request fields and journals policy changes (`guard journal policy`). See the [Changelog](CHANGELOG.md).

> **Release candidate `0.3.0-rc10.3`, Linux:** real GitHub and Slack operations that the Broker owner enables, budgeted grants and batch approval, Tier 2 journal anchors and a strict profile. See [What's new in 0.3.0](#whats-new-in-030-broker-pack-and-mcp-shell-linux-release-candidate) and [where approvals happen](#which-part-and-where-each-card-is-approved). The Discord Webhook Broker pack is still included: [Discord Webhook Broker pack](#new-discord-webhook-broker-pack-linux-preview); try it with `node examples/loopback-demo.mjs`.

> **Where to start?** For a first protected run on Linux, run `node bin/guard.mjs init`, then `node bin/guard.mjs try` ([Quick start: the guard command](#quick-start-the-guard-command-linux)). Other ways in: to just see the three verdicts, or on macOS/Windows, [Try it: Guard CLI](#try-it-guard-cli-no-account-no-credential-no-network-after-download); to see the Discord Broker and approval flow on Linux, the 1-command loopback demo below; to give an MCP client (Claude Desktop, Cursor, any stdio client) Guard-gated tools on Linux, `node examples/mcp-loopback-demo.mjs`, then [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md). Stuck? [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) lists each first-run error with its fix.

![Terminal: ADMITTED executes once; the replay, DENIED and UNRESOLVED never execute](docs/assets/guard-limited.gif)

Coding agents and automations increasingly push commits, edit files and call APIs with *your* token. If the agent holds the credential, a bug, a bad plan or a prompt injection can use it too.

Guard checks an agent's proposed operation against an explicit scope and required evidence, and returns a verdict:

| Decision | Meaning | Executes? |
|---|---|---|
| ADMITTED | Inside the configured scope, required evidence present | Yes, once, via the Broker (in explicitly enabled Limited Blocking) |
| DENIED | Outside the configured scope/policy | No |
| UNRESOLVED | Evidence missing, stale or inconsistent — never guessed as "allow" | No |

**Default of the Guard CLI package (`0.1.0-preview.4`) is SHADOW:** Guard only records what it *would* decide; it never blocks and never calls the Guard Broker.

In explicitly enabled Limited Blocking, only an **ADMITTED** operation is handed to a separate **Broker**. The agent must not own the write credential or configure its own authority. The Guard CLI package (`0.1.0-preview.4`) ships a *simulated* Broker and does not demonstrate physical credential isolation; the Linux Broker pack in this repository (below) runs a real Broker process with real git, GitHub, Slack and Discord transports, each enabled by the Broker owner.

![Agent sends an operation intent to Guard; ADMITTED operations go to the Broker (simulated in this preview)](docs/assets/architecture.png)

```text
AI Agent / Automation → operation intent → Guard
                                          ├─ DENIED → STOP
                                          ├─ UNRESOLVED → STOP
                                          └─ ADMITTED → Broker → Protected System
                                                       credential holder
```

The diagram shows explicitly enabled enforcement. In the default **SHADOW** mode Guard observes the customer's existing operation, does not block it and never calls the Guard Broker. DENIED (outside the configured authority) and UNRESOLVED (the basis for a safe decision is missing) never execute through the enforcement path.

## What this is

- A **Technical Preview** of a local scope check for AI-agent operations.
- A three-valued verdict: **ADMITTED**, **DENIED**, or **UNRESOLVED**. If evidence is missing, the answer is UNRESOLVED, never a silent allow.
- The Guard CLI package (`0.1.0-preview.4`) is **SHADOW** by default (observe only). **LIMITED_BLOCKING** is an explicit opt-in of that package that uses a local simulated Broker.
- In LIMITED_BLOCKING, if the operation changes after admission, **preview Broker binding** stops it (`TARGET_CHANGED`; the trusted Broker function is not run). That is a property of this preview's Broker bind, not a claim about unpublished systems.
- Licensed under the **Apache License 2.0**.

## What this is not

- Not a production-qualified security product, and not a demonstration of real-world hostile performance.
- For the `0.1.0-preview.4` Guard package: not a dedicated Broker host, not a credential-provisioning service, and not a real GitHub write executor; no real credentials are used. (The separate Linux Broker pack in this repository has a real Broker process with git, GitHub, Slack and Discord transports; see its sections.)
- The Guard CLI package (`0.1.0-preview.4`) is not a claim of physical or OS-level credential isolation. In-process binding is not process or OS isolation. For the Linux Broker pack, credentials are isolated from the agent only in the strict profile with a separate Broker OS user (see [Limitations](docs/LIMITATIONS.md)).
- **Full IMMUNE is not in this repository.** Recovery, Governance and Adaptive layers of the broader unpublished system are not included, not activated by this preview, and not implied by installing the package.
- This repository is documentation, examples, packaging scripts and release records, plus the separate Discord pack and MCP shell (`src/`, `bin/`, `tools/`, `config/`, `examples/discord-*`, `examples/loopback-demo.mjs`, `examples/mcp-*`; see above). The installable Guard CLI package (`0.1.0-preview.4`, a release tarball attached to GitHub Releases and not stored in this repository) ships a readable ESM build in `dist/` together with the TypeScript sources of the Guard surface and admission kernel used to build it; those TypeScript sources are not in this git repository. The release tarballs of this repository's Broker pack and MCP shell (`0.3.0-rc10.3`) have no `dist/`: they ship the plain `.mjs` sources in `bin/`, `src/` and `tools/`. The Discord pack's `src/` and `tools/` are plain `.mjs` and are in this repository.

> **Technical Preview — read before use.** For local evaluation only; not production-qualified. The Guard CLI package (`0.1.0-preview.4`) ships a *simulated* Broker: no Broker host, no real credentials, no real GitHub write executor. This repository also ships a separate Linux Broker pack and MCP shell (release candidate `0.3.0-rc10.3`) with a real Broker process and real git, GitHub, Slack and Discord transports, verified on **one Linux machine**; that pack is also a preview, not a general production-proven deployment. See [Limitations](docs/LIMITATIONS.md).

**Who it's for:** teams letting AI agents or bots write to GitHub or internal systems who want an authorization boundary they control, and who want to evaluate this preview and give feedback.

## Quick start: the guard command (Linux)

`bin/guard.mjs` (`guard`) takes a first-time user from an extracted tarball or a clone to a first protected run in three commands, with no file to edit by hand, no sudo and no network:

```sh
node bin/guard.mjs init --dir ~/guard-ws      # owner key, signer files, Broker state, a signed charter, MCP config with pins, a client snippet
node bin/guard.mjs try  --dir ~/guard-ws      # card -> owner signature -> push to a local practice repository -> read-back -> journal check
node bin/guard.mjs doctor --dir ~/guard-ws    # PASS / WARN / FAIL with one next step each; never prints a key or a token
```

The commands on this page are written as `node bin/guard.mjs ...`, run from the pack's directory (a clone or an extracted tarball). `guard` on its own is not on your PATH; from that directory `./bin/guard.mjs ...` works too, because the file is executable.

`guard up` / `guard down` start and stop the Broker for the workspace (the pid is kept inside the workspace; `guard down` stops only that pid). **Run `guard up` before you use the client snippet**: the MCP shell talks to the Broker over its socket, and without a running Broker every call is refused. `guard try` can be run any number of times (each run keeps and extends the journal). On a terminal, `guard try` asks before it signs the practice card with the owner key; without a terminal (a script, CI or piped input) it signs nothing and pushes nothing, so there run `node bin/guard.mjs try --dir ~/guard-ws --yes` to sign without asking. `guard anchor verify` checks a Broker journal and its anchors, including that the journal, its anchor and the keys have owner-only permissions (`0600`), as the Broker itself requires. `guard init --client claude|cursor|generic` writes a ready-to-paste MCP client snippet into the workspace; it never edits your client's own files.

**What the light profile protects, and what it does not.** `guard init` uses the light profile by default: the agent, the MCP shell and the Broker run as one OS user. Every card still needs the owner's SSH signature and the Broker checks it before anything runs, but **a program that runs as this same OS user with a shell (your agent included) can read the Broker's files and any credential the Broker holds: the light profile does not isolate credentials from such an agent.** Before you add production credentials (real GitHub or Slack tokens), switch to the strict profile, where the Broker runs as its own OS user. The start-up warnings of `guard up`, of the MCP shell and of `guard mcp serve` state the same limit in the same words: an agent with a shell as this same OS user can read the credential files, edit the Guard's own files and sign with a passphrase-less local owner key, so credentials are not isolated from it; use the strict profile (a separate OS user) before adding production credentials. To switch: `guard init --profile strict --broker-user <name>` prints the root steps (it never runs them) and [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md) describes the two-user setup. Docker Desktop on macOS is not an isolation boundary for this purpose; use Linux with separate OS users.

**Operations for daily work (Broker side):**
- `git_push_commits` pushes existing commits (any number of commits and files, dotfiles included) as a git bundle, fast-forward only; the card lists the commits, files and added lines, and the signature binds the exact new tip. New branches only for refs the owner allows with `ref_patterns`.
- `slack_post` uses the Slack Bot API (`chat.postMessage`, read back with `conversations.history`); `github_release` uses the GitHub REST API. Both accept the real service (`https://slack.com`, `https://api.github.com`) only when the Broker owner sets `real_endpoint: true` in that operation's config; any other host is refused before a request, the certificate is verified, and the token stays in the Broker (never in a card, a log, an error or an MCP answer). See [examples/actuator-config/README.md](examples/actuator-config/README.md).
- The production MCP host (`src/mcp/prod-host.mjs`) starts the Guard from an owner-signed charter, so no custom host code is needed.
- Journal anchors in two tiers: a local tail anchor by default, and an optional independent anchor (a witness) that can be required (fail-closed) for high-risk operations. The Broker reads it from the top-level `anchor` key of its config (`require`: `off`, `high_risk` or `all`; optional `witness` with `dir` and `key_path`) and refuses to start if the policy is bad or a required witness is unusable. **Limit:** a witness log kept under the same OS user as the journal shows the mechanics only; that user can cut the tail of the witness log together with the journal, and the witness alone cannot detect it. Keep the witness under another OS user or on another host for that protection. See [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md).

## Which part, and where each card is approved

| You have | What it is | Modes / profiles |
|---|---|---|
| This repository or its source tarball (Linux) | the Broker pack, the MCP shell, the generic MCP gate and the `guard` command (`node bin/guard.mjs`) | profiles: `light` (one OS user, the `guard init` default) or `strict` (a separate Broker OS user) |
| The Guard CLI package `0.1.0-preview.4` (GitHub Releases) | a local verdict harness with a simulated Broker | `SHADOW` (default, observe only) or `LIMITED_BLOCKING` |
| The Discord Webhook Broker pack (in this repository) | one Discord webhook behind owner approval | `observe` or `enforce` |

A card waits where its request came from, and is approved there:

| The request came from | List the cards | Approve / deny |
|---|---|---|
| an MCP client through `guard-mcp` (the client config `guard init` writes) | `node tools/guard-approve-mcp.mjs list --socket DIR/run/approve.sock` | `... approve --socket DIR/run/approve.sock --pending-id P --key DIR/owner/owner_ed25519 --confirm TARGET` / `... deny ...` |
| a client of the generic MCP gate (`guard mcp serve`) | `node bin/guard.mjs mcp cards --dir DIR` | `node bin/guard.mjs mcp approve --card ID --dir DIR` |
| a program that talks to the Broker socket directly | `node bin/guard.mjs approve --dir DIR --list` | `guard approve <id>`, `--batch`, `-i`, `--deny <id>` |

`guard approve --list` shows only the last kind; when it is empty it prints where the other two kinds wait.

## What's new in `0.3.0` (Broker pack and MCP shell, Linux, release candidate)

**Real endpoints, enabled by the Broker owner**
- `git_push_commits` over HTTPS (the token file reaches git only through a file descriptor, never a URL, argument, environment variable or git config), `github_pr_create` and `github_release` through the GitHub REST API, and `slack_post` through the Slack Bot API. The real service origin is accepted only when the Broker owner sets `real_endpoint: true` for that operation; any other host is refused before a request, and a token never appears in a card, the journal, a log or an MCP answer.
- Git calls to a remote run as asynchronous child processes with time limits sized for a real network (30 s per git call and 90 s per resolve or push by default; `step_timeout_ms` / `total_timeout_ms` can change them within fixed bounds), so a slow remote does not block the Broker's other requests. A failed or slow second look at the target is reported with its own code (`GIT_TIMEOUT`, `TARGET_RESOLVE_FAILED`), never as `TARGET_CHANGED`. A pull request answer with HTTP 2xx but no PR number is `UNKNOWN` (it may exist), never `NOT_SENT`.
- `tools/guard-live-e2e.mjs --mode fake --target all` checks the GitHub, Slack and Discord paths end to end against local HTTPS fakes with a throwaway owner key (no network, no token). `--mode live` drives a Broker you configured. `--evidence-dir DIR` keeps the summary with the code version, a non-secret config snapshot and the OS-isolation facts; DIR must belong to you and must not be group- or world-writable. It also works from an extracted tarball without `.git`.

**Generic MCP gate** — any stdio MCP server behind the Guard (`mcp.call`, `guard mcp serve` / `approve` / `cards` / `wrap-config` / `unwrap-config`, `guard pin mcp`) with four levels per tool: `ALLOW`, `LOGGED`, `APPROVE` and `DENY` (unnamed or unpinned tools are `DENY`). See [the generic MCP gate](#new-generic-mcp-gate-for-the-mcp-servers-you-already-use-linux).

**Approval with less friction, without widening authority**
- `guard grant issue --op KIND --target PATTERN --uses N [--ttl 2h]`: a budgeted, time-limited delegation signed with the owner key (SSH namespace `immune-guard-grant-v1`). The Broker checks it against the owner's own signer file and revocation list, which it reads and keeps in memory when it starts (a symlinked or group/other-writable file is refused), so replacing those files later cannot admit a forged grant. Every use is written to the journal before the operation starts, so a restart never gives budget back. Operations that widen authority, high-risk kinds and hard-protected refs (`main`, `master`, `release/*`, tags) can never be granted, and no MCP tool can issue a grant. A client that sends its requests straight to the Broker socket names a grant with `grant_id`; from 0.3.0-rc5, seven MCP shell tools (`git_push`, `git_push_commits`, `mail_send`, `discord_post`, `http_request`, `github_release`, `slack_post`) take an optional `grant_id` and run inside the grant without a card when the Guard itself needs no card for that call; a grant call that cannot run is refused, never turned into a card. `payment_refund`, `resource_delete`, `authority_grant` and `file_delete` always take a card. Signature files go to a private directory of the workspace, never to the system temporary directory. `guard grant list` / `guard grant revoke`.
- Logged paths (no owner card, still journaled) per operation kind, all empty by default: `logged_refs` for `git.push` / `git.push_commits` (never a protected ref) and `logged_channels` for `slack.post`; in the generic gate, tools that its policy names `LOGGED`. A Broker `mcp.call` always needs the owner's card.
- `guard approve --batch ID,ID,...`: one owner signature for up to 10 cards of the same operation kind (high-risk cards are excluded; the batch is used once). `guard approve -i` goes through the waiting cards one by one ([a]pprove / [d]eny / [s]kip / [q]uit).
- An optional, metadata-only notification hook (Broker key `notify`): one JSON line with fixed fields (event, card or grant id, operation, target, risk, expiry or use count), never a message body, statement, signature or token; URL userinfo, queries and fragments are removed from targets. A hook failure never changes a decision.
- `guard-metrics` adds the grant consumption rate, the batch approval ratio and the owner's approval time to its existing counts.

**Tier 2 journal anchors and the strict profile**
- `WitnessAnchorSink` (`tools/guard-anchor-witness.mjs`): a witness daemon on a local Unix socket, meant to run as its own OS user. It keeps its own HMAC chain, returns a receipt `{seq, last_mac, witness_mac}` for each anchor, refuses a lower seq or a fork, and refuses to start when its state was rolled back or removed. An unreachable required witness means `DENY`.
- `GitAnchorSink` (`anchor.git`): each anchor is one hash-linked line committed and pushed without force to an anchor repository (a local bare repository, or HTTPS through the same hardened token transport as the git operations) and read back; a remote that moved back, forked or was deleted is refused, and so is an unreachable one.
- `guard harden` writes `guard-broker.strict.json` with a required Tier 2 anchor and no logged-path uids; `--apply` puts it in place as `guard-broker.json` and keeps the previous file. Files are never written through a symlink. `guard doctor --profile strict` checks the **active** `guard-broker.json`, so it fails (exit 1) until the strict config has been applied, and it always fails for a light workspace (`separate OS user`): hardening adds a required anchor, but the strict profile also needs a separate Broker OS user (`guard init --profile strict --broker-user NAME`). Restart the Broker (`guard down`, `guard up`) after `--apply`.
- `guard anchor verify` (`--witness-dir` / `--witness-receipt`, `--git-dir` / `--git-receipt`) and `tools/verify-actuate-record.mjs` check Tier 2 receipts offline.

**Limits, honestly**
- The light profile (one OS user, the default of `guard init`) gives no OS isolation: an agent with a shell as that user can read the Broker's files and credentials.
- A witness under a separate OS user and a live remote anchor repository need operator setup with privileges: a dedicated OS user and socket for the witness, and a private anchor repository with branch rules and its own token. The tests in this repository run the witness as a separate process under the same OS user and the anchor repository as a local bare repository or a local HTTPS fake.
- **Runs against real services, by date and version.** The recorded verification is not limited to local repositories and local HTTPS fakes. The runs against real services, each with its date, its version and what was done:
- 2026-12-13, 22:35–22:43 JST (commit 49887ff): a post to real Slack succeeded. The run as a whole was pass=false, because the GitHub push and the pull request failed. No read-back verdict was recorded for the Slack post.
- 2026-12-14, 00:06 JST (Cycle 2): a push to a real GitHub repository and one pull request, pass=true. This run did not include Slack. The read-back after the push used the verification before the 0.3.0-rc10.3 fix.
- 2026-12-14, end-to-end run (rc4d-2): an external Git anchor and rollback detection. The real journal had 23 lines, the rolled-back copy had 15 lines, and the result was `ANCHOR_ROLLBACK_DETECTED` (`at_seq` 20, `local_shorter`); the anchor had pinned the journal up to line 20. The verdict of that run was a conditional pass.
- 2026-12-15 (rc6-doc2, commit ea05eed): two pushes, each read back as MATCH; one post to real Slack, HTTP 200, read back as MATCH; the pull request was not sent (GitHub answered HTTP 422). The run as a whole failed. The read-back used the verification before the 0.3.0-rc10.3 fix.
- 2026-12-15–16 (0.3.0-rc9): a real push (DELIVERED) and, later, a pull request. The read-back used the verification before the 0.3.0-rc10.3 fix; that the push landed on the specified branch was confirmed separately on GitHub. The procedure of that run as a whole is recorded as FAIL, because its records were insufficient.
- 0.3.0-rc10.x: a first-install trial of the distributed package in a fresh HOME (`guard init`, then `guard try`, then `guard doctor`). To run the paths on your own setup, use `tools/guard-live-e2e.mjs --mode live`.
- **Light and strict profiles.** Credentials are isolated from the agent only in the strict profile: the Broker runs as a separate OS user (UID), the agent cannot touch the keys or the signing keys, and sudo does not cross that boundary. In the light profile (one OS user) the owner's signature is still checked, but an agent with a shell as that user can read the Broker's files and credentials. `guard doctor` (offline, never prints a key or a token) checks: the Node.js version (22.15 or newer), Linux, `/usr/bin/ssh-keygen` and `/usr/bin/git`; the workspace and that its permissions are `0700` and it belongs to this user; the evidence key and the Broker config (regular files, mode `0600`, owned by this user) and that the config names approval, agents and `git.push_commits`; the charter signature, that it is bound to this workspace and not expired; the tool-table pin and the install pin; that the Broker helpers are built; whether the Broker runs; and the journal's hash chain and local anchor. It reports the isolation posture honestly: in the light profile the parent folders and the isolation are warnings. `guard doctor --profile strict` additionally checks the strict invariants: a separate OS user for the Broker (and the declared agent user), that the declared Broker user owns the workspace, the Broker directory, the socket directory, the active Broker config and the secret files, the file modes and owners of the signer and secret files, that no directory, socket or hook is writable by group or others, the parent folders, that the active config requires a Tier 2 anchor and that the anchor is reachable, that every logged-path list is empty, and that no test-only override is set. It passes only after `guard harden --apply`.
- **Scope of the generic MCP gate.** It covers local stdio MCP servers, a policy per tool (`ALLOW`, `LOGGED`, `APPROVE`, `DENY`), and the pin of six fields of each tool definition (name, title, description, input schema, output schema and annotations). It does not look at the permissions a server holds, or at changes in a server's behaviour that do not show in its definition. It has not been demonstrated on third-party servers.
- **Memory write ledger.** The memory write ledger (`DIR/mcp-gate/memory-ledger.jsonl`, mode `0600`) keeps the arguments of each write call it records. There are three exceptions, and in each the row keeps the SHA-256 digest of the arguments (`args_sha256`) instead of the arguments: arguments longer than 64 Ki characters (the canonical JSON is longer than 65536 characters; `args_omitted: too_large`), arguments that look like they carry a credential (`args_omitted: credential`), and arguments whose scan for credentials could not be completed (`args_omitted: scan_incomplete`). View it with `guard mcp memory-ledger`, which is read only and checks the whole hash chain first (an edited, removed or reordered line stops it with `MCP_MEMORY_LEDGER_BROKEN`). The product has no command to delete ledger rows, and rows should never be edited or deleted. Deleting a record from the memory store itself, by hand and offline, does not touch the ledger: the ledger rows stay as the record of what was written (see [MEMORY-OPS](docs/MEMORY-OPS.md)).
- **External anchor of the execution journal.** What the external anchor showed in the recorded verification is checkpointing of the Broker's execution journal, not of the memory write ledger. An external anchor guarantees the journal only up to the last pinned checkpoint: in the 2026-12-14 run, of 23 lines, the anchor was pinned up to line 20. A cut at the end of the memory write ledger is not detected by such a checkpoint today (see [MEMORY-OPS](docs/MEMORY-OPS.md)).
- **Upgrade note.** Re-verifying, with 0.3.0-rc10.3, a push attempt whose journal `begin` line was written by an earlier version can show MISMATCH, because that line records no target ref; a MISMATCH on such a later check alone does not mean the push failed at the time. The MCP tool table pins (`tool_table_pin`) change with 0.3.0-rc10.3; compute them again as in [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md) section 4.
- Cloud WORM storage and a public transparency log (for example Rekor) are planned for a later stage.

## New: MCP shell for AI agents (Linux, release candidate)

`bin/guard-mcp.mjs` is a stdio MCP server that gives an agent a fixed, pinned tool table. Guard-side reads (`read_file`, `read_web`, `read_mail`, `read_task`; host-side operations, not MCP tools) are decided automatically (`AUTO`), and each read is written to the tamper-evident evidence chain as a `read-audit` row. Every one of the 11 gated tools acts outside (`git_push`, `git_push_commits`, `mail_send`, `discord_post`, `http_request`, `file_delete`, `github_release`, `payment_refund`, `slack_post`, `resource_delete`, `authority_grant`) returns a card first and runs through the Broker only after the owner approves and signs that exact card (the one exception is an opt-in, journaled `git_push` to a logged branch, see below); a refund's amount and currency, a deletion's scope and a grant's scopes and lifetime are part of what is signed. Each operation declares whether it is `reversible` and whether it `widens_authority`; anything irreversible or authority-widening always needs the owner's signature, and a card signed for one operation is refused by every other.

```bash
node examples/mcp-loopback-demo.mjs     # 1 command, no sudo, no account, no network; leaves nothing behind
```

Client configs (Claude Desktop, Cursor, any stdio client), pinning, the config reference, the two-user setup and an errors table are in [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md). `node bin/guard-mcp.mjs --explain <CODE>` prints the cause and next step for any refusal code: the MCP shell's own codes and the `GUARD_*` (guard command), `GIT_*` / `IFC_*` (Broker git operations and owner approvals) and `MCP_*` (generic MCP gate) families. If the Broker is not running, `guard-mcp` adds a `GUARD_HINT:` line after `STARTUP_GUARD_FAILED` / `PROD_HOST_SOCKET_BAD`: start it first with `guard up --dir <workspace>`. **Fewer cards, measured.** Routine branches can skip the owner card (the one `AUTO` path for a Broker operation) through an explicit `logged_refs` list in the Broker's `git.push` config (for example `refs/heads/feature/*`). A `git_push` through the MCP shell can take this path too, but only if the Broker owner also lists the shell's own uid in the Broker's top-level `logged_push_uids` (default `[]`: no MCP push is ever logged). Either way such a push needs a caller that may skip the card for it (a Guard-host uid, or a uid in `logged_push_uids`), a pre-approving delegation and a fast-forward, and it is always written to the tamper-evident actuator journal as `git-push-logged`. A uid in `logged_push_uids` can also call the Broker directly for such a push, without the Guard's content information-flow check, but the Broker still enforces protected refs, fast-forward only, no force, the pinned destination, a `pre` delegation and the journal write; for a strict separation, run the MCP client and `guard-mcp` as different users (section 9 of the MCP guide). `refs/heads/main`, `master`, `release/*` and `refs/tags/*` are hard-protected and can never be logged; a config that tries stops the Broker at start-up (`PROTECTED_REF_IN_LOGGED_REFS`). `node tools/guard-metrics.mjs <broker-dir>` reads the journal and evidence read-only and reports cards per day and per operation, AUTO / APPROVE / DENY shares, owner response times (median, p95, share under 2 s) and deny / expiry rates, never a body or a secret. Both are described in [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md) (sections 9 and 10). For production, owner approvals arrive through a separate approval receiver socket and the `guard-approve-mcp` owner tool, so the MCP client never holds approval authority (section 11 of that guide).

`package.json` is marked `private` on purpose: this pack is distributed as this repository and a release tarball, not on the npm registry (`npm pack` and running from a clone or an extracted tarball both work). This part is release candidate `0.3.0-rc10.3`, verified on one Linux machine. The production approval receiver (`guard-approve-mcp`, section 11 of [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md)) is implemented and tested end to end on that machine; a production deployment of it has not been run yet.

**Node.js versions.** The Guard CLI tarball needs Node.js 22 or newer. The Broker pack and the MCP shell need **Node.js 22.15 or newer**. The Guard CLI tarball is attached to GitHub Releases and is **not stored in this repository**; this repository holds the Broker pack, the MCP shell, docs, examples and packaging scripts.

## New: generic MCP gate for the MCP servers you already use (Linux)

The fixed tool table above covers the operations this pack ships. For any other stdio MCP server (a filesystem server, a git server, a vendor server), the generic gate sits between your client and that server and decides every tool call:

```sh
node bin/guard.mjs mcp wrap-config --config ~/.config/client/mcp.json --dir ~/guard-ws    # backs the file up, then points each stdio server at the gate
node bin/guard.mjs pin mcp --dir ~/guard-ws                                               # connects to each upstream, owner-signs a SHA-256 of every tool definition
node bin/guard.mjs mcp cards --dir ~/guard-ws     # list cards waiting for the owner;  guard mcp approve --card ID --dir ~/guard-ws  signs one
node bin/guard.mjs mcp unwrap-config --config ~/.config/client/mcp.json --dir ~/guard-ws  # restores the original file byte for byte
```

Use the same `--dir` as `guard init` (here the quickstart's `~/guard-ws`) on every command: the gate lives in that workspace and uses its owner key. Without `--dir` every `guard` command uses `$XDG_STATE_HOME/immune-guard` (or `~/.local/state/immune-guard`).

- **Four levels per tool** (`"<server>/<tool>"` or a `prefix*` in `classes` of the gate's `gate.json`): `ALLOW` (relayed; audit lines for the call and its result), `LOGGED` (audit lines before and after the call), `APPROVE` (returns a card; it runs once only after the owner signs that exact call; `guard mcp approve` shows the complete arguments, with hidden and direction-changing Unicode characters as visible `\uXXXX` escapes, and arguments too long to show in full get no card: `MCP_ARGS_TOO_LARGE_FOR_REVIEW`) and `DENY`. **A tool the table does not name is `DENY` (fail-closed)**, as is any tool that is not pinned. `guard mcp wrap-config` starts with only `"*": "DENY"`, so nothing runs until you classify and pin.
- **Rug-pull and tool-poisoning detection.** `guard pin mcp` records an owner-signed digest of each tool's definition: its name, title, description, input schema, output schema and annotations (six fields). If an upstream later changes a description or a schema, or adds a tool the pin does not know, that tool is disabled for the life of the process (`MCP_TOOL_DRIFT_DETECTED`) until the owner reviews it and pins again. A pin whose signature or inputs no longer match is refused (`MCP_PIN_SIGNATURE_INVALID`, `MCP_PIN_STALE`). The built-in MCP shell's `tool_table_pin` covers the same six fields; a pin made by a version before 0.3.0-rc4, which covered only names and input schemas, is refused at start with `TOOL_TABLE_PIN_OUTDATED`, and any other difference with `TOOL_TABLE_PIN_MISMATCH` (see [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md), section 4).
- **`mcp.call` actuator.** The same decision is available inside the Broker as the `mcp.call` operation (config: [examples/actuator-config/mcp.call.json.example](examples/actuator-config/mcp.call.json.example)): the agent names an upstream id, a tool and arguments, never a command. It always needs the owner's signed card, and the live tool definition is compared with the pin before anything is sent. It is a Broker operation, not one of the 11 tools of the fixed table.
- **Upstream credentials (`env_files`).** `wrap-config` moves the `env` values of a wrapped server out of the client file into mode-0600 files, and the gate hands them only to that upstream process, with a small environment allowlist for everything else; they never appear in a card, the audit log or an answer. **Limits, honestly:** in the light profile (one OS user, an agent with a shell, an owner key without a passphrase) a program of the same user can read those files and a running process's environment (`/proc/<pid>/environ`), and it can also edit `gate.json` or the client config, or sign a pin or an approval card with the local owner key itself, and so get around the gate. The light profile stops an agent that uses the MCP tools as offered; it does not stop one that decides to work around the gate from a shell. `wrap-config` also keeps the original client file byte for byte as a 0600 backup so that `unwrap-config` can restore it (it refuses, `GUARD_MCP_CONFIG_EDITED`, if you edited the client file after wrapping, unless you pass `--force`), and that backup still holds the original values until you restore or delete it. Real isolation needs the gate, its files, the owner key and the secrets under a separate OS user (strict profile); use that before production credentials.
- **Gate files and processes.** The gate refuses to start, or refuses every call, when `mcp-gate` (`0700`), `gate.json`, `owner_signers` or the pin files are symlinks, belong to another user or are group/other-writable (`MCP_CONFIG_SYMLINK`, `MCP_CONFIG_NOT_OWNER`, `MCP_CONFIG_BAD_MODE`); `wrap-config` never writes through a symlink in `secrets/` (`GUARD_MCP_SECRETS_SYMLINK`). Each upstream runs in its own process group, which is ended as a whole when the upstream exits, the client disconnects or the gate is stopped, so no process it started stays behind in that group. Known POSIX limits: a descendant that calls `setsid()` (leaving the group) or a gate killed with `SIGKILL` (no chance to clean up) can leave a process running; use a separate OS user or a sandbox for untrusted upstreams.
- **`guard doctor` isolation checks (read-only, Linux).** It looks for `bwrap`, `unshare` and `podman`; `bwrap` and `unshare` are run once with a no-op command in new unprivileged namespaces to see whether they work, `podman` is only looked up. It runs no `sudo` or package manager and changes nothing; it reports whether this host can start an agent or an upstream without network and with a private view of the system.

Step by step, with the error codes: section 13 of [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md).

## New: Discord Webhook Broker pack (Linux, preview)

A second, separate part of this repository (**not** part of the `0.1.0-preview.4` tarball; that package and its CLI are unchanged): a minimal pack that puts a human-approved Guard in front of **one Discord webhook**. Plain ESM (`.mjs`), no dependencies, no build step.

- **Discord Webhook Broker** (`tools/guard-broker.mjs`): a separate process on a Unix socket. It holds the webhook URL and the evidence key; the agent holds neither.
- **Linux OS-user privilege separation**: the Broker runs as one OS user, the agent as a different, sudo-less one; the Broker checks the connecting peer's uid (`SO_PEERCRED`). One-time sudo setup is in [docs/DISCORD-QUICKSTART.md](docs/DISCORD-QUICKSTART.md).
- **SSH-signed approval with an English approval screen**: every Broker-routed send is first a card (`decision: APPROVE`); the Guard never decides it as `AUTO`. `tools/immune-approve.py` shows the exact statement on a separate screen and signs it with `ssh-keygen -Y sign`; the Guard verifies the signature, and the owner can later check the saved screen record against the evidence (`verify-screen`).
- **`observe` / `enforce`**: in `observe` a card is approved and recorded but nothing is posted; in `enforce` an approved card is posted once.
- **A rejection survives a restart**: a rejected draft stays blocked after the agent restarts (`DENY_NON_OVERRIDABLE` / `DENIED_CONTENT_RESUBMITTED`), provided the host persists and reloads the evidence rows (the examples keep them in memory only).

### Try it: 1-command loopback demo (no sudo, no Discord account, no network)

Needs Linux, `git`, **Node.js 22.15 or newer**, Python 3, a C compiler (`cc`) and `/usr/bin/ssh-keygen`. Verified with Python 3.13.5 and gcc 14.2 on Debian. The Broker needs `process.execve` (Node v22.15 / v23.11 and later): the demo passed on Node 22.15.0, 22.23.5, 24.22.1, 24.23.0 and 26.14.0, and the Broker cannot start on Node 20.20.2 and 22.14.0 (the demo says so). Not supported: macOS and Windows for this pack (Linux-only); the Guard CLI below does run there.

```sh
git clone https://github.com/ORIMUSU/ground-immune-guard.git && cd ground-immune-guard
node examples/loopback-demo.mjs          # observe phase (0 posts), then enforce phase (1 post); fake approver
node examples/loopback-demo.mjs --ssh    # same, with a real ssh-keygen signature made by tools/immune-approve.py
```

The demo starts a throwaway Broker and a mock receiver on `127.0.0.1` with a dummy webhook URL, runs everything as **one** OS user, and removes its working directory (`./.guard-demo`). When the current directory is so deep that the Broker's Unix socket path (`<DIR>/run/broker.sock`) would exceed 107 bytes, the demo switches by itself to a short private directory (`$XDG_RUNTIME_DIR/igd-XXXX`, or `$HOME/.cache/igd-XXXX`; never `/tmp`) and removes it at the end. Use `--workdir DIR` (a path that does not exist yet) only for a read-only checkout or to choose the directory yourself, e.g. `node examples/loopback-demo.mjs --workdir "$HOME/gd"`. If a run is interrupted, delete the leftover `./.guard-demo` before retrying. It shows the Guard/Broker flow, **not** the OS-user separation. Expected last lines: `observe phase PASS; enforce phase PASS` and `ssh enforce phase PASS`. The plain demo uses a fake approver so it can run unattended; the `--ssh` run uses a real signature and prints the English approval screen (exactly as recorded by `tools/immune-approve.py`) to standard output, like this (excerpt; signature omitted):

```text
Statement sha256: cf04fb6f9d4a36abc5448ba81f7f6bf5eb91b56a8772e901933795374fc244f6
Kind: approve   Environment: E-C
Recipient: discord:trial   kind: partner   display name: Discord #trial (my own server)   scripts: ASCII
Labels: {"c": "confidential", "i": "high"}
Purpose: reply
Reasons: ABOVE_RECIPIENT_CEILING
Expires: 2026-12-05T05:24:40.281Z
Body: (body: 32 chars / 1 lines / sha256 90f3664ed30896b6)
Hello from the Guard ssh sample.
Type every recipient ID exactly, in full (space-separated if more than one):
```

`reasons: ["ABOVE_RECIPIENT_CEILING"]` on the demo card is the policy reason shown there: the Broker target is judged as an outside partner with the lowest (`public`) ceiling, and a confidential body is above it. A Broker-routed send is a card in any case (never `AUTO`), so Guard pauses for explicit human approval rather than sending automatically; `AUTO` is for the Guard-side reads and for the explicit `logged_refs` path of `git.push` (see the MCP guide, section 9).

Next: set up the real two-OS-user arrangement and a real Discord webhook with [docs/DISCORD-QUICKSTART.md](docs/DISCORD-QUICKSTART.md). That needs `sudo` (to create the second OS user), a Discord server where you can manage webhooks, and changes to your own agent's send tool; its duration has not been measured for a first-time user.

#### Using it with OpenClaw

> **Not verified in a real environment.** Nobody has run OpenClaw together with this Guard. This repository contains **no OpenClaw adapter**. What follows only restates what OpenClaw's own documentation says (read on 2026-12-05; docs change, so re-check the linked pages) and says plainly where the documentation I read does not answer the question.

**What the OpenClaw docs say (each point with its source):**

- OpenClaw's Discord channel connects as a **bot with a bot token** (`channels.discord.token`, or `DISCORD_BOT_TOKEN`), not through a webhook. [Discord channel](https://docs.openclaw.ai/channels/discord). This Guard pack protects a Discord **webhook URL** held by the Broker. A bot token held by the OpenClaw Gateway is a different credential, and this Guard does not hold, hide or gate it.
- OpenClaw has a built-in `message` tool (tool group `group:messaging`), and agents with message-tool access can send across conversations and channel providers by default. [Tool policy](https://docs.openclaw.ai/gateway/config-tools/tool-policy), [Gateway security](https://docs.openclaw.ai/gateway/security). If that tool stays enabled, the agent can send without Guard.
- The global tool policy has `tools.allow` and `tools.deny`; **deny wins**, names are case-insensitive and `*` wildcards work. [Tool policy](https://docs.openclaw.ai/gateway/config-tools/tool-policy).
- Two documented ways to add your own tool: a **plugin** that calls `api.registerTool({name, description, parameters, execute})` and lists the tool in `openclaw.plugin.json` under `contracts.tools` (the plugin APIs are described as experimental) [Building plugins](https://docs.openclaw.ai/plugins/building-plugins); or a **stdio MCP server** defined under `mcp.servers` (`command` / `args`), whose tools are exposed under the `bundle-mcp` plugin id [Configuration: MCP, skills, plugins](https://docs.openclaw.ai/gateway/config-extensions). In sandboxed sessions `tools.sandbox.tools` is an additional allow gate; it must include `bundle-mcp` or `group:plugins` for MCP tools [Tool policy](https://docs.openclaw.ai/gateway/config-tools/tool-policy).
- OpenClaw's security guidance says that for mixed-trust use you should split trust boundaries, "ideally separate OS users or hosts". [Gateway security](https://docs.openclaw.ai/gateway/security).

**The arrangement these facts point to (an inference, not a tested recipe):**

1. Run the Broker as its own OS user, exactly as in the Discord quickstart. The webhook URL and the HMAC key never go into OpenClaw's config, environment or workspace.
2. Add one custom tool (a plugin tool or a stdio MCP server) that calls `guard.call(session, 'http_send', {to, text})` and returns the decision, as `examples/discord-agent-ssh.mjs` does. You write this tool; it is not shipped here.
3. Put `message` (or `group:messaging`) in `tools.deny` so the built-in sender cannot be used instead.
4. The Gateway and everything it spawns (including a stdio MCP server) must run as an OS user that cannot read the Broker's files.

**Not answered by the documentation I read (treat as unknown):**

- Whether OpenClaw's automatic channel replies (the agent's normal answer in the Discord channel, as opposed to a tool call) can be routed through an external gate. If they cannot, Guard cannot stop them.
- Whether denying `message` is enough to close every other send path (for example the host `exec` tool, other plugins or channel plugins, or webhooks configured in OpenClaw). Check `openclaw policy` and `openclaw security audit` ([security index](https://docs.openclaw.ai/gateway/security)) against your own configuration.
- How the Gateway process's OS user is arranged in your install (the docs I read do not give a Guard-specific recipe).
- Behaviour on OpenClaw versions other than the docs' current ones.

Running OpenClaw for real needs things this repository does not need: a Node release that OpenClaw supports (the docs list Node 26 recommended, or 24.22.1+ / 26.12.1+), an API key for a model provider, a Discord application and bot token for the Discord channel, a Gateway process, and many npm dependencies. [Overview](https://docs.openclaw.ai/). Try your tool against the loopback mock receiver first.


### What is verified, and what is not

- **Run and checked:** the two demo commands above from a clean checkout of this repository; and, on one Linux machine with separate OS users (Broker uid and agent uid) and a local mock receiver in place of Discord: the agent user gets `EACCES` on the Broker's config, webhook URL, HMAC key, journal and logs; `observe` sends 0 HTTP requests; an approved send (real `ssh-keygen -Y sign`, `screen_sha256` matched) posts exactly 1 message; a rejected draft is still `DENY` after a Guard restart with 0 HTTP requests.
- **Scope:** Linux, one machine, separate OS users, Discord Webhook, one channel. The approver key is a trial key in test mode (`createSshVerifier({mode:'test'})`, namespace `immune-guard-test-v1`).
- **Not included / not supported in this Discord pack:** email, payments or other connectors (Slack and GitHub are Broker operations of the MCP shell, see [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md)); a Broker on a separate machine; production approver mode; attachments and message splitting (messages over 2000 characters are refused); non-Linux systems; a persistent evidence store (rows are in memory unless your host saves them). The internal test suite is not published here.
- **Not claimed:** general production readiness. This is a technical preview verified in a narrow setting. The approval-screen record shows what the owner's tool printed; it does not prove what a person looked at. See "Known limits" in [docs/DISCORD-QUICKSTART.md](docs/DISCORD-QUICKSTART.md).
- Comments inside the pack's source files still contain some internal development notes and non-English text; they do not affect behaviour.

## Try it: Guard CLI (no account, no credential, no network after download)

Requires Node.js 22 or later and npm. Verified on Linux (Node 22.23.4 / npm 10.9.9 and Node 24.22.1 / npm 11.21.1), Windows 11 (Node 24.14.0) and macOS (Apple Silicon, macOS 26.6.2, Node 24.15.0 / npm 11.12.1). Run it in a **new, empty directory**.

The current package is **0.1.0-preview.4** (GitHub prerelease `v0.1.0-preview.4`). If you are on Windows and installed preview.3, upgrade: preview.3 returns `UNRESOLVED` / `GUARD_UNAVAILABLE` for every `guard protect` there (see [Changelog](CHANGELOG.md)).

```sh
mkdir guard-try && cd guard-try
npm init -y >/dev/null    # makes this directory the npm project root (see note below)
curl -LO https://github.com/ORIMUSU/ground-immune-guard/releases/download/v0.1.0-preview.4/ground-immune-guard-0.1.0-preview.4.tgz
echo "6bdc758c1059b2e530393e9f9a61706bbb097410ab88afb80adde55668e88168  ground-immune-guard-0.1.0-preview.4.tgz" | sha256sum -c -
# macOS: same line with "shasum -a 256 -c -" instead of "sha256sum -c -"
# Windows PowerShell: (Get-FileHash -Algorithm SHA256 .\ground-immune-guard-0.1.0-preview.4.tgz).Hash
npm install --offline --ignore-scripts ./ground-immune-guard-0.1.0-preview.4.tgz

./node_modules/.bin/guard --version                      # 0.1.0-preview.4
./node_modules/.bin/guard init ./blocking --limited      # local simulated Broker, no credential
./node_modules/.bin/guard protect ./blocking allowed     # ADMITTED  -> executes once           (exit 0)
./node_modules/.bin/guard protect ./blocking allowed     # replay    -> UNRESOLVED / DECISION_REUSED (exit 4)
./node_modules/.bin/guard protect ./blocking denied      # DENIED    -> OUT_OF_SCOPE, not executed  (exit 3)
./node_modules/.bin/guard protect ./blocking unresolved  # UNRESOLVED -> EVIDENCE_MISSING, not executed (exit 4)
./node_modules/.bin/guard verify ./blocking
```

On Windows, use `.\node_modules\.bin\guard.cmd` instead of `./node_modules/.bin/guard`. If a command fails unexpectedly, run it again with the environment variable `GUARD_DEBUG=1`: the underlying error (`code`, `syscall`, redacted message) is written to stderr; stdout, verdicts and exit codes do not change.

`guard init` needs a directory that does not exist yet: running it a second time on the same directory fails with `UNRESOLVED: local configuration or evidence unavailable` (exit 2; the real cause, `EEXIST`, shows with `GUARD_DEBUG=1`) — use a new directory. `guard --help` prints usage and exits 2, and `guard status` / `doctor` report the most recent decision, so they show `UNRESOLVED` after the `unresolved` example; both are expected. `sha256sum -c SHA256SUMS` inside the git clone also lists the release tarballs, which are not in the clone: use `sha256sum -c --ignore-missing SHA256SUMS`.

Then try the default observe-only mode: `./node_modules/.bin/guard init ./shadow` and the same `protect` calls against `./shadow` — the decisions are reported with `outcome: OBSERVED`, nothing executes, and every verdict exits 0 (add `--fail-on-verdict` to get 3/4 in SHADOW, e.g. for a CI check). Output formats, `status` and exit codes are explained in [docs/EXPLAIN.md](docs/EXPLAIN.md).

To see post-admission substitution stopped by preview Broker binding, run `node node_modules/@ground/immune-guard/examples/tamper-after-approval.mjs` in the same project (LIMITED_BLOCKING only; default SHADOW does not exercise this path).

> **Why `npm init -y`?** Without a `package.json` in the current directory, npm installs into the nearest parent directory that has a `package.json` or `node_modules`. `./node_modules/.bin/guard` is then missing (exit 127). To add Guard to an existing project instead, run the `npm install` line from that project's root.

These commands use local, non-production authority and a simulated Broker; no credential or network transport is created. Follow [Quickstart](QUICKSTART.md) for JavaScript/TypeScript, and [GitHub](docs/GITHUB.md) for metadata mapping and the separate deployment qualification required before enforcement.

## Preview boundaries

- **Included:** intent evaluation, scope binding, local evidence, a local CLI, GitHub metadata mapping, and preview Broker binding that rejects a changed operation after admission (LIMITED_BLOCKING).
- **Not included (Guard package):** a dedicated Broker host, credential provisioning, a real GitHub write transport, and the Recovery, Governance and Adaptive layers of Full IMMUNE.
- **No isolation claim:** the package does not establish physical credential isolation, and in-process binding is not process or OS isolation. A trusted host must own policy, providers, evidence and execution. Separate, later non-production cross-UID evidence ([Verification](docs/VERIFICATION.md)) does not qualify the package for production enforcement.

- **Approval is checked by the software, not enforced by the OS:** the approval mechanism rests on checks made on the Bot side (the Guard and the Broker check the owner's signed card); the operating system does not enforce it. On the box used for verification, passwordless root sudo works. Before this is given to users outside the project, we plan to review a setup that restricts sudo.

Read [Security Model](docs/SECURITY-MODEL.md), [Threat Model](docs/THREAT-MODEL.md), [Limitations](docs/LIMITATIONS.md) and [Data Handling](docs/PRIVACY.md). [API](docs/API.md) is a preview surface, not a promise of permanent compatibility.

## Where this is going

Guard is the published entry point. Full IMMUNE, a broader unpublished system, is not in this repository. That system contains separate Recovery, Governance and Adaptive mechanisms. They address authority lifecycle, incident and requirement evidence, independent verification, delegated promotion and recovery controls, and each needs its own trust roots, policies, evidence contracts and validation. See [Beyond the default Guard](docs/ADVANCED.md). Nothing in this preview activates those layers.

In the intended enforcement deployment, a separately deployed Broker on a dedicated credential-holding host is the only component that holds the write credential; it receives only ADMITTED operations, and decisions and results are kept as local hash-chained evidence. The Guard CLI package still ships only a simulated in-process Broker. The Linux Broker pack adds a real out-of-process Broker (git, GitHub, Slack and Discord transports; a separate Broker OS user in the strict profile; verified on one machine); physical qualification of a dedicated-host deployment, and general production readiness, are not yet verified.

A historical local baseline ran 430 Full IMMUNE tests ([Metrics](docs/METRICS.md)); that is evidence of regression coverage, not of real hostile-production performance. None of it has been demonstrated in production.

## Contact

Security reports: **security@orimusu.com**; see [reporting policy](SECURITY.md). Do not file sensitive vulnerability details in public issues.

Questions, feedback and Shadow Pilot requests: open a [GitHub Discussion](https://github.com/ORIMUSU/ground-immune-guard/discussions), or email **immune@orimusu.com**. Start a pilot with one narrowly scoped operation and measure setup friction, decisions and latency before considering enforcement.

## Contributing

Please read [CONTRIBUTING](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) before opening an issue or pull request. A short [roadmap](ROADMAP.md) states direction without promising dates or features.

## License

This Technical Preview is licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) and [NOTICE](NOTICE). This summary is for convenience and is not legal advice.

- You may use, modify, and redistribute the Work under the terms of Apache-2.0, including for commercial purposes.
- A patent license is included, subject to the patent-retaliation clause in the License.
- There is no evaluation-period limit and no "not open source" restriction in this license.
- This git repository does not include the TypeScript sources of the installable package; the Guard CLI release tarball (`0.1.0-preview.4`) contains them alongside the readable ESM build in `dist/`. The tarballs of this repository's Broker pack have no `dist/`. Third-party components remain under their own terms; see `THIRD-PARTY-NOTICES.txt`.

The approved preview distribution route is a public GitHub repository plus a GitHub Release containing the frozen tarball. npm registry publication is not part of this preview. Integrity is published through `SHA256SUMS` and `sbom.json`; the preview is **not cryptographically signed or attested**.

## What this repository contains

This repository contains reviewed documentation, examples, packaging scripts and community files. Installable tarballs are attached to [GitHub Releases](https://github.com/ORIMUSU/ground-immune-guard/releases) and their SHA-256 digests are listed in `release-manifest.json`. `SHA256SUMS` lists every file of this repository, so a plain `sha256sum -c SHA256SUMS` passes in a clone or an extracted source tarball. Apart from the Discord pack and the MCP shell, it contains no source from the private development repository; it contains no private history, no private host evidence and no deployment credentials.

See [Verification](docs/VERIFICATION.md), [Architecture](docs/ARCHITECTURE.md), [Changelog](CHANGELOG.md), `release-manifest.json`, `SHA256SUMS` and `sbom.json`.

[Advanced capabilities](docs/ADVANCED.md) are separate from the default Guard preview and are not in this repository.

Developed by **Shunsaku Yasutake** at ORIMUSU Inc.
