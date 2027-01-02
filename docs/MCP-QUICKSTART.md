# MCP quickstart (`0.8.0-rc1`): ORIMUSU Broker-gated tools for MCP clients (Linux `light`/`strict`, macOS `light`, Windows via WSL2)

`bin/guard-mcp.mjs` is a stdio MCP server (JSON-RPC 2.0, MCP protocol `2025-11-25`) that offers an AI agent a **fixed, pinned table of tools**. Every tool that acts on the outside world goes through the Guard in `src/` and the Broker in `tools/guard-broker.mjs`: the agent gets a card back, and nothing happens until the owner approves and signs that exact card; a gated tool is never decided `AUTO` in the MCP shell, except an opt-in `git_push` to a logged branch that the Broker runs and journals without a card (section 9). The Guard's decisions and approvals are kept in a tamper-evident evidence file beside the shell's other stores (section 2).

Needs: Linux (`light` or `strict`), macOS (`light` evaluation), or Windows via WSL2 (Linux filesystem), **Node.js 22.15 or newer** (the Broker needs `process.execve`), `git`, a C compiler (`cc`) and `/usr/bin/ssh-keygen`. No dependencies, no build step, no network.

New here? Start with the [README](../README.md) and [QUICKSTART.md](../QUICKSTART.md): `node bin/guard.mjs init`, `node bin/guard.mjs try`, `node bin/guard.mjs doctor`, then `node bin/guard.mjs up --dir <ws>`. Cards from an MCP client, whether they come from this Broker MCP server or from stdio MCP servers wrapped with `guard mcp wrap-config`, are approved or rejected in the same terminal (`node bin/guard.mjs approve --dir <ws>`) or via the zero-dependency local Web approval UI (`node bin/guard.mjs approve --web --dir <ws>`, section 12). Both share one deterministic approval card formatter.

## 1. One-command demo (no sudo, no account, no network)

To set up your own workspace instead of a throwaway demo, use the `guard` command (section 12): `node bin/guard.mjs init`, `node bin/guard.mjs try`, `node bin/guard.mjs doctor`.

```bash
node examples/mcp-loopback-demo.mjs        # or: npm run demo:mcp
```

What it does, in well under 10 seconds: builds throwaway keys and a local Broker, starts the MCP shell, and plays an MCP client:

1. `initialize`, then `tools/list` (and checks the list against the pinned SHA-256),
2. calls `file_delete` on a demo file and gets back a **pending** card (one-line summary printed),
3. signs that card as the owner, so the Broker moves the file to `.trash/` once (`executed`),
4. `guard_status` confirms `executed`,
5. sends a card with a tampered statement and shows that it is refused and the second file is untouched,
6. shuts everything down. It leaves no files and no processes behind and prints `PASS`.

The demo works in `<repo>/.tmp-run/mcp-demo-XXXX`. If that path is too long for a Unix socket, it falls back to `$XDG_RUNTIME_DIR` (never a shared temp directory) or `~/.cache`. It removes its working directory at the end, and also `.tmp-run/` when the demo created it and it is empty.

**Demo-only parts.** The demo uses `examples/mcp-demo-shell.mjs`, which runs the same launcher code as `bin/guard-mcp.mjs` but (a) accepts files owned by your own user instead of root and (b) takes the owner's approval over a private pipe from the demo script. It refuses to start unless `IMMUNE_MCP_DEMO=1`. Do not use it for real work.

## 2. Tool table

**MCP tools.** `tools/list` can offer only these: the 11 gated tools (`KNOWN_GATED_TOOLS` in `src/mcp/tool-table.mjs`) plus the read-only `guard_status`. `expose` in the config (section 6) picks from them.

| Tool | What the agent asks for | Path | Bound in the signed card |
|---|---|---|---|
| `git_push` | push a ref | owner card, then Broker (opt-in exception: a logged branch may run without a card, section 9) | ref, content hash |
| `git_push_commits` | push existing commits (a git bundle: any number of commits and files, dotfiles included), fast-forward only | owner card, then Broker `git.push_commits` (the same opt-in logged branches as `git_push`) | ref, the exact new tip `new_sha`, the commits, files and added lines |
| `mail_send` | practice only: send one email to a local SMTP sink on `127.0.0.1` | owner card, then Broker | the target and content the Broker reports for the card |
| `discord_post` | post one message to a configured Discord destination | owner card, then Broker `discord.post` (never a generic HTTP send) | destination, message preview hash |
| `http_request` | practice only: one HTTP request to a loopback mock endpoint | owner card, then Broker | endpoint, request body hash |
| `file_delete` | delete one file | owner card, then Broker moves it to `.trash/` | path |
| `github_release` | publish a release | owner card, then Broker | repo, tag, notes hash |
| `payment_refund` | practice only: refund through a loopback Stripe-compatible mock | owner card, then Broker | payment id, **amount and currency** |
| `slack_post` | post one message to a configured Slack channel | owner card, then Broker `slack.post` | channel, message hash |
| `resource_delete` | practice only, through a loopback mock API: delete one configured database, bucket or branch (`db:` / `bucket:` / `branch:`) | owner card, then Broker `resource.delete` | resource, **scope and count estimate** |
| `authority_grant` | practice only, through a loopback mock API: issue an API key or add IAM / OAuth scopes (`apikey:` / `oauth:` / `iam:`) for one principal | owner card, then Broker `authority.grant` | target, principal, **sorted scopes and TTL** |
| `guard_status` | ask what happened to a pending card | read-only | (no card) |

That is 11 gated tools plus `guard_status`. Expose only the ones you need (`expose` in the config, section 6); each one also needs its Broker side configured (`examples/actuator-config/` has allowlist examples for the three newest, and a `git.push` example with the branch policy of section 9).

**Practice and local-only operations.** `http.request`, `mail.send`, `payment.refund`, `resource.delete` and `authority.grant` are practice operations. They talk only to a mock backend on the loopback address `127.0.0.1` and do not reach Stripe, a mail provider or any other real service. `deploy.staging_release` is a practice example written for the bundled mock staging server; it is not an integration with a real deployment service, although its adapter does not itself restrict the configured URL to loopback. `guard add` marks these operations as practice.

**New branches with `git_push_commits`.** A call pushes to an existing ref unless it passes `create: true`. A new branch needs both `create: true` in the call and a ref that matches one of the Broker's `ref_patterns` (`examples/actuator-config/git.push_commits.json.example`; never a protected ref). Without `create` a missing ref is refused (`GIT_REF_MISSING`); `create: true` for a ref that already exists is refused too (`GIT_REF_EXISTS`).

**Guard evidence.** With the shipped production host, the MCP shell keeps the evidence of its Guard in `guard-evidence.jsonl`, in the directory of `block_store_path` (`<workspace>/mcp/state/guard-evidence.jsonl` for a `guard init` workspace). It holds the Guard's decisions, the record of the approval screen shown, approvals, delivery attempts and session changes, as ids, codes, labels and keyed fingerprints. Every row is written to disk before the Guard goes on, in a hash chain that continues across restarts. Earlier runs are only kept: each start of the shell begins with an empty evidence log of its own, so the kept rows do not change decisions. The blocks and denials of the block store still carry over.

- A file that was edited or cut off inside a line stops the start with `STARTUP_EVIDENCE_CHAIN_BAD`. A file that is not a private `0600` file of the shell's user, or whose name one of the other configured paths uses, is refused with `STARTUP_EVIDENCE_BAD`. If the file changes or cannot be written while the shell runs, the shell stops with `M8_STORE_INTEGRITY`.
- The chain alone does not show rows cut off at the end of the file between runs, or that the whole file was removed. As with the other shell stores, someone who runs as the shell's OS user can rewrite it.
- The file holds up to 64 MiB. Once it is full, new calls are refused with `STORE_FULL` and the next start with `STARTUP_EVIDENCE_TOO_LARGE`. To start a new file, stop the shell and move `guard-evidence.jsonl` out of that directory.
- `guard backup` includes and checks this file. A custom host module keeps evidence only if it writes to `ctx.evidencePath` itself.

**No reads through the MCP shell.** `read_file`, `read_web`, `read_mail` and `read_task` exist in `src/guard.mjs` but are not MCP tools: they never appear in `tools/list` and cannot be named in `expose` (`STARTUP_UNKNOWN_TOOL`). The shipped host gives the Guard no files or other sources to read, so the shell writes no `read-audit` rows. Only a custom host that calls these reads itself gets one `read-audit` row per read, or `READ_AUDIT_FAILED` when that row cannot be written.

**Why every gated tool needs a card.** Each Broker operation declares two properties: `reversible` (can the owner fully undo it before anyone else sees or uses it?) and `widens_authority` (does it give someone more access?). An operation that is not reversible, or that widens authority, is never decided below "owner approval", whatever the recipient's ceiling or a delegation says; a refusal still wins over an approval. Only `file.move` and `file.delete` (which moves the file to `.trash/`) are reversible; `authority.grant` is the one that widens authority. Even a reversible operation comes back as a card: the Broker target is judged as an outside partner with the lowest ceiling, so a ceiling can only add a reason such as `ABOVE_RECIPIENT_CEILING` to a card that is required anyway, or refuse. `AUTO` is limited to the Guard-side reads, to the opt-in `logged_refs` path of section 9, and to calls that name an owner's grant.

**Grants (`grant_id`).** The owner can sign one grant for N runs of one operation kind on matching targets until an expiry (`guard grant issue --op KIND --target PATTERN --uses N [--ttl 2h] [--json]`; `--json` prints the new `grant_id` for a script). Seven tools take an optional `grant_id` argument: `git_push`, `git_push_commits`, `mail_send`, `discord_post`, `http_request`, `github_release`, `slack_post`. A call with a valid grant runs without a card, only when the Guard itself needs no card for that call; the Broker checks the grant (agent, kind, target, uses left, expiry, revocation) and journals each use before it runs. A grant call that cannot run is refused and never turns into a card (ask again without `grant_id` for a card). `payment_refund`, `resource_delete`, `authority_grant` and `file_delete` have no `grant_id` and always take a card. Adding `grant_id` changed these tools' definitions: recompute `tool_table_pin` (section 4).

**A card is for one operation only.** The signed card names the operation kind (`op_kind`), a target in that operation's namespace (`discord:`, `http:`, `slack:`, `db:` ...) and, where the operation has one, the hash of its bound values. The Broker refuses a card signed for one operation when it is presented for another, including when two destinations share a name.

**Secrets.** Webhook URLs, API tokens and any key that `authority_grant` produces stay in the Broker: they are never part of an MCP answer, a card or the Broker journal. `authority_grant` returns the grant id only; deliver an issued key to its user out of band.

**`count_estimate` is a signed estimate, not a limit.** `resource_delete` shows the owner the agent's `count_estimate` next to the scope, and both are part of what the owner signs; the Broker refuses an estimate above the resource's configured `max_count`. The deletion endpoint receives the estimate but does not have to enforce it: how many items actually go is decided by the backend and the `scope`. Review the scope, not only the number.

Arguments are checked strictly against each tool's JSON schema (unknown fields, wrong types, out-of-range integers are refused with an `ARGS_*` code). A card whose signed statement differs in any bound field from what the agent asked for is refused.

## 3. Connect an MCP client

The server speaks MCP over stdio. Every client needs the same three things: the Node binary (22.15 or newer), `bin/guard-mcp.mjs`, and the absolute path of your config file (section 6). Replace `/opt/immune-guard` and `/etc/immune-guard/guard-mcp.json` with your own paths; both must be absolute.

**Claude Desktop** (`claude_desktop_config.json`; on Linux usually `~/.config/Claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "orimusu-broker": {
      "command": "/usr/bin/node",
      "args": ["/opt/immune-guard/bin/guard-mcp.mjs", "/etc/immune-guard/guard-mcp.json"]
    }
  }
}
```

**Cursor** (`.cursor/mcp.json` in a project, or `~/.cursor/mcp.json` for all projects):

```json
{
  "mcpServers": {
    "orimusu-broker": {
      "type": "stdio",
      "command": "/usr/bin/node",
      "args": ["/opt/immune-guard/bin/guard-mcp.mjs", "/etc/immune-guard/guard-mcp.json"]
    }
  }
}
```

**Any other stdio MCP client**: configure this as the server command line:

```text
/usr/bin/node /opt/immune-guard/bin/guard-mcp.mjs /etc/immune-guard/guard-mcp.json
```

**Cursor: enable the server.** After placing `.cursor/mcp.json` in the project, open Cursor's MCP management screen (`Customize → Manage` or `Settings → Tools & MCP`) and switch **orimusu-broker** to **ON** (enabled). A newly added MCP server stays off until you enable it there.

Before you point a client at it, check the command by hand: `node /opt/immune-guard/bin/guard-mcp.mjs --version` prints the MCP shell version and the package version, and a refusal prints one code line (use `--explain <CODE>`, section 8).

## 4. Pin the tool list

The config carries `tool_table_pin`, a SHA-256 fingerprint of the exact tool list the shell will offer. It covers six fields of each tool (name, title, description, input schema, output schema and annotations, as canonical JSON), the same fields the generic gate pins, so a change to any of them, a description included, changes the pin. If the shell's table does not match the pin, the shell refuses to start (`TOOL_TABLE_PIN_MISMATCH`). A pin made by a version before 0.3.0-rc4 covered only names and input schemas; it is refused with `TOOL_TABLE_PIN_OUTDATED`. Compute it from the same checkout you will run, with the same names in the same order as the config's `expose` list:

```bash
guard pin tool-list git_push file_delete
```

## 5. Pin the s4 tree

`guard_wiring.s4_src_sha256` pins every file under the Guard's `src/` tree. In production that tree must be owned by root and not writable by group or others (and so must every directory above it); the shell checks this at start (`WIRING_S4_PIN_MISMATCH`, `WIRING_PATH_UNTRUSTED`). Compute the pin against the installed, root-owned copy:

```bash
guard pin s4-tree /opt/immune-guard
```

Without root (for example in your own clone) the same command stops with `WIRING_PATH_UNTRUSTED` and tells you why. To preview the value for a tree you own, pass your uid; the production launcher accepts only the pin of the root-owned install:

```bash
guard pin s4-tree "$PWD" --owner-uid "$(id -u)"
```

## 6. Config file

A complete example is in [`examples/guard-mcp.config.json.example`](../examples/guard-mcp.config.json.example); copy it to the path your MCP client passes (above: `/etc/immune-guard/guard-mcp.json`) and replace every placeholder:

```json
{
  "version": 1,
  "expose": ["git_push", "file_delete"],
  "tool_table_pin": "<output of: guard pin tool-list git_push file_delete>",
  "guard_host_uids": [],
  "guard_uid_enabled": false,
  "block_store_path": "/var/lib/immune-guard-mcp/block-store.jsonl",
  "nonce_store_path": "/var/lib/immune-guard-mcp/nonce-store.jsonl",
  "owner_clear": {
    "namespace": "immune-guard-mcp-clear-v1",
    "principal": "owner-<32 lowercase hex>@deploy.invalid",
    "allowed_signers": "/etc/immune-guard/allowed_signers",
    "profile": "/etc/immune-guard/signer-profile.json",
    "krl": "/etc/immune-guard/revoked.krl"
  },
  "lock_path": "/run/immune-guard-mcp/shell.lock",
  "guard_wiring": {
    "s4_dir": "/opt/immune-guard",
    "s4_src_sha256": "<output of: guard pin s4-tree /opt/immune-guard>",
    "host_module": "/opt/immune-guard/src/mcp/prod-host.mjs",
    "host_options": {"...": "see section 7 and examples/guard-mcp.config.json.example"}
  }
}
```

Unknown keys are refused; `version` must be `1`.

| Key | Meaning |
|---|---|
| `version` | `1` |
| `profile` | optional: `"strict"` (the default: root-owned signer files, s4 install and host module, production Guard only) or `"light"` (one OS user: those files may belong to the shell's own user and the host may run in local signer mode; `guard init` writes such a config, section 12). `light` is not isolation. |
| `expose` | tool names to offer, from the table in section 2 (no duplicates) |
| `tool_table_pin` | section 4 |
| `guard_host_uids` | uids allowed to own the Guard host process (may be empty) |
| `guard_uid_enabled` | optional boolean; `true` needs a non-empty `guard_host_uids` |
| `block_store_path`, `nonce_store_path` | durable stores; their parent directory must exist with mode `0700`. The production host writes `guard-evidence.jsonl` beside `block_store_path` |
| `owner_clear` | `namespace` (exactly `immune-guard-mcp-clear-v1`), `principal` (`owner-<32 hex>@deploy.invalid`, the owner identity in your SSH signer profile), and absolute paths of the root-owned (with `profile: "light"`: owned by the shell's user) `allowed_signers`, `profile` and `krl` files (the same SSH signer files the Broker uses; see [DISCORD-QUICKSTART.md](DISCORD-QUICKSTART.md)) |
| `lock_path` | single-instance lock; its parent directory must exist |
| `approval_receiver` | optional: `socket_path` (required inside it) and `journal_path` (optional); section 11 |
| `guard_wiring` | `s4_dir` (the root-owned install), `s4_src_sha256` (section 5), `host_module` (an ES module that exports `createShellGuard(ctx)`: the shipped production host `src/mcp/prod-host.mjs`, section 7, or your own; [`examples/mcp-demo-host.mjs`](../examples/mcp-demo-host.mjs) shows the shape in test mode only), optional `host_options` (plain JSON, at most 16 KiB) |

`bin/mcp-shell-admin.mjs` has the manual admin commands: `release-stale-lock <config>`, `store-usage <config>`, and `owner-clear <config> <statement> <signature>` (the owner's signature is required).

## 7. From the demo to a two-user setup

What is in this release candidate, and what you still provide:

1. **Broker user.** Create a separate OS user for the Broker and follow [DISCORD-QUICKSTART.md](DISCORD-QUICKSTART.md) for the one-time setup (Broker config, SSH signer files, `allowed_signers` / profile / KRL). The same Broker serves the tools in section 2.
2. **Install root-owned.** Copy the repository to `/opt/immune-guard` owned by root and not writable by group/others (`chmod -R go-w`). Put the config and the signer files under `/etc/immune-guard`, root-owned.
3. **Pins.** Compute `tool_table_pin` (section 4) and `s4_src_sha256` (section 5) against the installed copy and write them into the config.
4. **Host module and charter.** Set `host_module` to the shipped production host of the installed copy, `/opt/immune-guard/src/mcp/prod-host.mjs`. It builds the production Guard from an **owner-signed charter** (a signed work order that binds the profile, the Broker socket, the agent id, the delegations, the tools and an expiry), so no custom host code is needed. Create and sign the charter where the owner's key is, never inside the agent's environment, then check it against the signer files the Broker uses:

   ```sh
   node tools/guard-charter.mjs init --dir /etc/immune-guard/charter --id main --profile strict \
     --broker-socket /run/immune-guard/broker.sock --agent agent:main \
     --delegation git.push_commits=<sha256 of the delegation> --tools git_push_commits,answer --expires-at 2027-03-31T00:00:00Z
   node tools/guard-charter.mjs sign --dir /etc/immune-guard/charter --key /path/to/owner_ed25519
   node tools/guard-charter.mjs verify --dir /etc/immune-guard/charter --id main --allowed-signers /etc/immune-guard/allowed_signers \
     --krl /etc/immune-guard/revoked.krl --deployment-profile /etc/immune-guard/signer-profile \
     --test-signers /etc/immune-guard/test_signers --sig-dir /var/lib/immune-guard-mcp/sig
   ```

   Then write `guard_wiring.host_options` with exactly the values the charter binds: `profile`, `broker_socket`, `agent`, `delegations` (`{"git.push_commits": "<sha256>"}`), `charter_dir`, `charter_id`, `signer` (`allowed_signers`, `krl`, `deployment_profile`, `sig_dir`, optional `test_signers`) and `labels` (for example `/opt/immune-guard/config/labels.default.json`); optional `signer_mode` (`"prod"`, the default, or `"local"`, light profile only). An unsigned or edited charter, a task file that differs from the signed manifest, an expired charter, a binding that differs from `host_options` or an exposed tool the charter does not list refuses the start with one code (`CHARTER_SIGNATURE_INVALID`, `CHARTER_TAMPERED`, `CHARTER_EXPIRED`, `CHARTER_BINDING_MISMATCH`, `CHARTER_TOOL_MISMATCH`). Any later edit needs a new signature.
5. **Agent user.** Run the MCP client (and so `guard-mcp`) as a different user without sudo, then check `guard-mcp --version` and a first start by hand.

Boundaries, honestly: **the MCP shell is not a security boundary**; it is a convenience layer for the agent. The boundary is the Broker's separate OS user plus the owner's signature. Owner approvals in production arrive through the approval receiver and the `guard-approve-mcp` owner tool (section 11); the demo's approval pipe is only for the demo, and `owner-clear` covers the clearing path only. The receiver has been tested end to end on one machine with a loopback counterparty, not yet in a production deployment. The steps above have not been run end to end on a production machine; the demo and the test suites run on one Linux machine. The real GitHub and Slack endpoints are reachable only with `real_endpoint: true`; runs against live accounts are not part of the recorded verification of this release candidate (`tools/guard-live-e2e.mjs --mode live`, which is repository-only, is the check for your own setup).

## 8. Errors and fixes

`guard-mcp` writes exactly one code line to stderr and exits with `2` when it refuses to start (with no argument, or an unknown option, one explanation line follows the code; when the code means there is no Broker to talk to, `STARTUP_GUARD_FAILED` or `PROD_HOST_SOCKET_BAD`, one `GUARD_HINT:` line follows it: start the Broker first with `guard up --dir <workspace>`). `guard-mcp --help` lists the options and `guard-mcp --version` prints the version. To see the cause and the next step for any code (upper or lower case; an unknown code exits `2` and lists the known codes, and `--explain` with no code prints the usage and the known codes):

```bash
node bin/guard-mcp.mjs --explain WIRING_S4_PIN_MISMATCH
```

When stderr is a terminal, or with `IMMUNE_MCP_HINTS=1`, the same hint lines follow the code line. Hints never contain keys, tokens or file contents.

| Code (pattern) | Cause | Next step |
|---|---|---|
| `LAUNCH_USAGE` | no config path given | run `guard-mcp /abs/path/to/config.json` |
| `STARTUP_NODE_TOO_OLD` | Node older than 22.15 | install Node 22.15+ (or 24 / 26) |
| `STARTUP_CONFIG_*` | config missing, unreadable, or invalid; the code names the kind of problem (`_UNREADABLE`, `_UNKNOWN_KEY`, `_MISSING_FIELD`, ...), never the key, path or value | compare the config with section 6 "Config file" and `examples/guard-mcp.config.json.example`; check every path exists and is absolute |
| `STARTUP_*OWNER*`, `*_MODE`, `*_SYMLINK` | a file is not owned/protected as required | make config, signer files and the s4 tree root-owned, not group/world writable |
| `TOOL_TABLE_PIN_MISMATCH` | `tool_table_pin` does not match `expose` | recompute with `guard pin tool-list <expose names, in order>` (section 4) |
| `TOOL_TABLE_PIN_OUTDATED` | `tool_table_pin` was made by a version before 0.3.0-rc4 (names and input schemas only) | recompute it the same way (section 4) |
| `WIRING_S4_PIN_MISMATCH` | the s4 tree changed or the pin is from another version | recompute (section 5) after checking the tree |
| `HOST_WIRING_NOT_IMPLEMENTED` | no `guard_wiring` | add it (section 6) |
| `STARTUP_GUARD_FAILED`, `PROD_HOST_SOCKET_BAD` | the Broker is not running (its socket is missing) or the host did not return a usable Guard | start the Broker first: `guard up --dir <workspace>`; then `guard doctor --dir <workspace>` |
| `ARGS_*` | the agent's arguments do not fit the schema | the agent must resend valid arguments |
| `M8_RECEIVER_*` | the approval receiver refused to start or refused a request | section 11: check the socket directory (`0700`, yours) and the journal path; a refused request cannot be retried, the agent asks again |
| `M8_*`, `STORE_FULL`, `REREQUEST_BLOCKED` | the block / nonce store or the Guard evidence file refused | check `store-usage`; a blocked re-request needs `owner-clear` |
| `STARTUP_EVIDENCE_*` | `guard-evidence.jsonl` beside `block_store_path` is altered, not private or full | check the file, or stop the shell and move it aside (section 2) |
| `READ_AUDIT_FAILED` | a read through a custom host could not be written to evidence, so it was denied. The shipped host makes no reads | check the evidence store is writable and not full |
| `ADMIN_USAGE` | `mcp-shell-admin` got no command, an unknown one or the wrong arguments | run `mcp-shell-admin --help` (or `node bin/mcp-shell-admin.mjs --help`) |
| `GUARD_*` | the `guard` command refused (usage, workspace, owner key, `guard mcp` client-config and card problems) | read the message after the code; `guard --help`, `guard doctor` |
| `GIT_*`, `IFC_*` | the Broker refused a git operation, or an owner approval did not match, was reused or is missing. `IFC_TAINT_*`, `IFC_UNTRUSTED_TAINT_BLOCKED`, `IFC_RELEASE_*`, `IFC_CONFIG_BAD` and `IFC_STORE_*` concern information-flow tracking | push a fast-forward to an allowed ref; ask again so the owner signs a card for exactly that operation; for tracking, see [MCP-ARG-POLICY.md](MCP-ARG-POLICY.md#information-flow-tracking) |
| `MCP_*` | the generic MCP gate refused (unknown, denied or drifted tool, missing or stale pin, gate file problem, card text) | section 13 |

`--explain` also explains the code families of the `guard` command (`GUARD_*`), the Broker's git operations, approval proofs and information-flow tracking (`GIT_*`, `IFC_*`) and the generic MCP gate (`MCP_*`, section 13). The Broker start-up code `PROTECTED_REF_IN_LOGGED_REFS` (section 9) has no `--explain` entry; section 9 is its reference.

## 9. Branch-scoped `git.push` (fewer cards for routine branches)

By default every `git.push` needs the owner's card, exactly as in section 2. To cut approval fatigue on routine branches you can opt in, per Broker, to a **logged** path for named branches. It lives in the Broker's `git.push` config (`actuators["git.push"]` in `guard-broker.json`, or `actuator-config/git.push.json`):

```json
{
  "bare": "/srv/guard-broker/remote.git",
  "work": "/srv/guard-broker/push-work.git",
  "refs": ["refs/heads/main", "refs/heads/feature/docs-sync", "refs/heads/feature/changelog"],
  "logged_refs": ["refs/heads/feature/*"],
  "protected_refs": ["refs/heads/staging"]
}
```

`PROTECTED_REF_IN_LOGGED_REFS` and `GIT_REF_POLICY_BAD` below are **Broker-side** codes: the Broker prints them at start-up (`BROKER_ACTUATORS: git.push <CODE>`) and does not start. They are not `guard-mcp` start-up codes; `guard-mcp --explain GIT_REF_POLICY_BAD` gives the general `GIT_*` hint, and this section is their full reference.

Rules (all fail closed):

- `logged_refs` defaults to `[]`: every ref keeps the owner card. Entries are an exact ref or a prefix ending in `/*`, strictly below `refs/heads/`. No other wildcard.
- **Hard-protected, always:** `refs/heads/main`, `refs/heads/master`, `refs/heads/release/*` and `refs/tags/*`. A `logged_refs` entry that could match one of them (`refs/heads/*`, `refs/*`, `*`, `refs/heads/ma*`, `refs/heads/MAIN`, `refs/tags/v1`, ...) or any `protected_refs` entry stops the Broker at start-up with `BROKER_ACTUATORS: git.push PROTECTED_REF_IN_LOGGED_REFS`. A malformed entry (`..`, `//`, a trailing `/`, `.lock`, `@{`, a backslash, whitespace, control characters, anything outside `refs/heads/`) stops it with `GIT_REF_POLICY_BAD`. Protected refs are compared without regard to ASCII case.
- An empty entry (`""`) in `logged_refs` or `protected_refs` is `GIT_REF_POLICY_BAD`, and `refs/heads/HEAD` (any case) can never be logged.
- You cannot carve part of a `logged_refs` wildcard out with `protected_refs`: `logged_refs: ["refs/heads/feature/*"]` with `protected_refs: ["refs/heads/feature/x"]` is an overlap and is refused at start-up (`PROTECTED_REF_IN_LOGGED_REFS`, fail closed); list the logged branches more narrowly instead.
- `logged_refs` never adds refs: a ref must also be listed in `refs`.
- Force is never possible: the agent names a ref, not a refspec (`+...` or a `force` flag is `GIT_FORCE_REFUSED`), the Broker commits on top of the approved old tip and pushes without force, and a moved tip is `TARGET_CHANGED` (nothing pushed).
- The logged path is taken only when **all** of these hold: (1) no owner-signed statement is presented and the caller is either a Guard-host uid (`guard_uid_enabled`) or a **logged-push caller**, that is, a peer uid listed in the Broker's top-level `logged_push_uids`; (2) the delegation for `git.push` is valid and pre-approving (`"approval": "pre"`); (3) the ref matches `logged_refs` and no protected ref; and (4) the push is a plain fast-forward. In addition the `git-push-logged` journal line must be written first (below).
- **Through the MCP shell.** For `git_push` from `guard-mcp`, the logged-push caller is the shell's own uid. `logged_push_uids` defaults to `[]` (fail closed): with `logged_refs` alone, every MCP `git_push` keeps the owner card. Use the two-user setup of section 7: run the Broker as its own OS user and `guard-mcp` as a different user without sudo, and put only that user's uid in `logged_push_uids` (`"logged_push_uids": [<uid of the guard-mcp user>]`). The shell's uid must not be a Guard-host uid (`STARTUP_SHELL_UID_IS_GUARD_HOST`), so `guard_host_uids` does not apply to it. `logged_push_uids` is narrower than a Guard-host uid: it lets the listed uid skip the card only for this logged `git.push`, never for any other operation. It is a Broker-only key in `guard-broker.json`, which the MCP client cannot read or change; no MCP tool or argument can add a uid, approve a card or widen `logged_refs`. A malformed list (not an array of at most 64 non-negative integers) stops the Broker at start-up with `BROKER_ACTUATORS: LOGGED_PUSH_UIDS_BAD`.
- **Trust boundary of `logged_push_uids`, plainly.** A uid listed in `logged_push_uids` can also call the Broker directly for a `logged_refs` push, without going through the Guard's content information-flow check. This is off by default (`"logged_push_uids": []`). A direct call does not loosen the Broker's own checks: the Broker always enforces the hard-protected refs (`refs/heads/main`, `refs/heads/master`, `refs/heads/release/*`, `refs/tags/*`, `refs/heads/HEAD`) and `protected_refs`, fast-forward only, no force and no `+` refspec, the pinned push destination, a valid prior `pre` delegation, and refusal if the HMAC-chained `git-push-logged` journal line cannot be written (nothing is pushed). If you want a strict separation between the MCP client and `guard-mcp`, run them as different OS users, so that only the uid of `guard-mcp` is in `logged_push_uids`, not the uid of the MCP client.
- When a push does not meet the logged conditions, what happens depends on the path:
  - **Through the MCP shell (`guard-mcp`):** a `git_push` to a protected ref, or to a ref outside `logged_refs`, fails safe to the normal owner card: the agent gets `pending_approval`, `guard_status` shows the card as pending, and nothing is pushed until the owner approves and signs that card. A push that is not allowed at all (force, a `+` refspec, a non-fast-forward, a missing or invalid `pre` delegation, or a failed `git-push-logged` journal write) is refused, and nothing is pushed.
  - **A direct call to the Broker:** a `git.push` from a uid in `logged_push_uids` that does not meet the logged-push conditions is refused by the Broker itself, without a card (`IFC_PROOF_REQUIRED` with `GIT_PUSH_NOT_LOGGED`), and nothing is pushed.
- A logged push that ran is answered as `AUTO` with `reasons: ["GIT_PUSH_LOGGED"]`; the MCP shell returns `status: executed` with a `record_ref`, and `guard_status` shows it as `executed`. If the outcome cannot be confirmed, the answer is `status: unknown`; do not retry it.
- Before the push, the Broker appends a `git-push-logged` line to its HMAC-chained actuator journal (ref, base commit, path, body digest; never the content or a token). If that line cannot be written, the push is refused. After the push a second `git-push-logged` line records the new commit and the outcome. Removing or editing either line breaks the journal chain, and the Broker then refuses to start.

## 10. Approval-fatigue metrics (`guard-metrics`)

`tools/guard-metrics.mjs` (also `guard-metrics` as a package bin) reads the Broker's `actuator-journal.jsonl` and Guard evidence files, **read-only**, and reports how much the owner is being asked and how they answer:

```bash
node tools/guard-metrics.mjs /srv/guard-broker                  # summary table (the Broker workdir holds actuator-journal.jsonl)
node tools/guard-metrics.mjs --json /srv/guard-broker evidence/  # machine-readable JSON; files and directories can be mixed
node tools/guard-metrics.mjs ~/guard-ws                        # a whole workspace made by guard init (its configuration files are skipped)
node tools/guard-metrics.mjs --prometheus /srv/guard-broker > guard.prom   # Prometheus text format
node tools/guard-metrics.mjs --otlp /srv/guard-broker           # OTLP/JSON metrics
node tools/guard-metrics.mjs --help
```

`--prometheus` and `--otlp` hold the same figures as `--json`, without the per-day tables, as gauges named `orimusu_broker_*`. `guard-metrics` only prints them; send or scrape that output with your own tools.

**Notification hook.** `"notify": {"command": "/abs/executable"}` in `guard-broker.json` runs that command for each new owner card and each grant use, with one JSON line of metadata on its standard input. URL credentials and queries are removed from the target and recognized secrets are redacted. With `"format": "otlp"` the same fields arrive as one OTLP/JSON log record. `timeout_ms` (100 to 10000, default 3000) limits each run, and a failing hook does not change the operation.

In a directory, a `*.jsonl` or `*.json` file is read only when it holds Guard rows (a JSON array of rows, or JSON Lines whose first line is a row); configuration (`actuator-config/`, `guard.json`, `delegations.json` and other JSON files that are not rows) is skipped and named on stderr. A workspace with no journal yet gives 0 rows (exit 0). A file you name directly is always read, so name a journal or an evidence file, not a configuration file.

Example output:

```text
guard-metrics 0.8.0-rc1: 15 rows (11 actuator journal, 4 Guard evidence)

Owner cards
  total                                4
  per day (mean)                       2
    2026-12-10                         2  (git.push 1, mail.send 1)
    2026-12-11                         2  (git.push 1, slack.post 1)
  by operation kind
    git.push                           2
    mail.send                          1
    slack.post                         1

Decisions
  AUTO                                 6  54.5%
    read-audit                         3  50.0% of AUTO
    git-push-logged                    2  33.3% of AUTO
    other                              1  16.7% of AUTO
  APPROVE                              4  36.4%
  DENY                                 1  9.1%

Owner response time (card shown -> approved)
  approvals timed                      3
  median                               5.00 s
  p95                                  30.0 s
  under 2 s (rubber-stamp)             1  33.3%

Card outcomes
  approved / rejected / bad signature  3 / 1 / 0
  expired / still pending              0 / 0
  deny rate                            25.0%
  expiry rate                          0.0%
```

- **Owner cards** per day and per operation kind (the Broker's `card` lines).
- **Decisions**: AUTO / APPROVE / DENY shares. AUTO is split into `read-audit` (automatic reads), `git-push-logged` (section 9) and other pre-approved runs. APPROVE counts owner cards and runs on an owner-signed statement.
- **Owner response time** from card to approval: median, p95, and the share approved in under 2 seconds (a high share suggests rubber-stamping).
- **Deny rate** (rejected cards) and **expiry rate** (cards left pending past their deadline; `--now <ISO time>` sets the reference time).

It prints only counts, rates, dates and operation kinds: never a message body, preview, token, target, path or request id. A malformed or unreadable input exits `2` with the file, line and next step (never the line's content).

**Where the journals are.** A running Broker writes `<workspace>/broker/actuator-journal.jsonl`; `guard try` writes its own journal to `<workspace>/try-run/actuator-journal.jsonl` (kept between runs, checked by `guard anchor verify --dir <workspace>`). Pass either file, or the workspace directory, to `guard-metrics`. A Broker journal is created empty when the Broker starts and gets rows only when an operation runs, so a Broker that has not acted yet shows up as `empty journal(s) (0 rows)`, not as a file that is not Guard evidence. A file named on the command line that does not exist is an error (exit 2). The MCP shell's Guard evidence, `<workspace>/mcp/state/guard-evidence.jsonl`, is read when you name that file directly. A directory scan leaves it out, so its decisions are not counted on top of the Broker journal's.

## 11. Approval receiver for production (`guard-approve-mcp`)

In the demo the owner's approval arrives over a private pipe. For a real deployment the shell can open a small **approval receiver**: a Unix socket, separate from MCP, where the owner (never the agent) submits an approval for one pending card. Turn it on with one more config key:

```json
"approval_receiver": {
  "socket_path": "/run/immune-guard-mcp/approve.sock",
  "journal_path": "/var/lib/immune-guard-mcp/approval-journal.jsonl"
}
```

- `socket_path` (absolute, at most 107 bytes): its directory must exist, belong to the shell's user and be mode `0700`; the socket is created `0600`. A stale socket of the same user is replaced; anything else at that path stops the start (`M8_RECEIVER_SOCKET_UNSAFE`). A listen failure is `M8_RECEIVER_LISTEN_FAILED`.
- `journal_path` (optional, absolute, parent directory owned by the shell's user): an append-only, hash-chained JSON Lines file (`0600`) with one line per card shown, approved, denied or refused: type, time, operation kind, a hash of the pending id. It never holds a statement, target, message body, nonce or signature. `guard-metrics` reads it for the owner's response times. Before an approved operation runs, the receiver writes an `approve_intent` line; if that line cannot be written (read-only file, missing or unwritable path), the approval is refused with `M8_RECEIVER_JOURNAL_FAILED` and nothing runs (the card stays pending, so the owner can approve again once the journal is fixed). `guard-metrics` counts `approve_intent` as neither a card nor an outcome, so an approval is counted once.
- A card on which the receiver saw a mismatch, a tampered or reused signature, or an expired statement is burned in the receiver's own state at once, so it can never be approved afterwards even if withdrawing it from the Guard failed. The socket directory and every directory above it must be real directories (no symlink anywhere on the path).

**Interactive approval watch (recommended, 1 command).** Keep one terminal open alongside your MCP client (Cursor, Claude Desktop, Claude Code):

```bash
node bin/guard.mjs approve --dir ~/guard-ws
# or directly with explicit socket/key:
node tools/guard-approve-mcp.mjs watch --socket ~/guard-ws/run/approve.sock --key ~/guard-ws/owner/owner_ed25519
```

Watch mode resolves `DIR/run/approve.sock` and `DIR/owner/owner_ed25519` automatically, waits calmly while `guard-mcp` is idle or restarting, and displays each approval card as it arrives:
- `y` — sign with your owner SSH key and approve (for **high-risk / irreversible** operations or recently rejected targets, bare `y` is refused; type the displayed `approve <short-id>` token to confirm).
- `n` — reject and record a durable `OWNER_DENIED` / `do_not_retry` block so identical retries are refused.
- `s` — print the full signed statement before deciding.
- `q` (or `Ctrl+C`) — exit cleanly.
- **Strict TTY requirement (fail closed):** `stdin` must be an interactive terminal; piped or non-interactive input (for example `echo y | ...`) is refused immediately with `GUARD_TTY_REQUIRED` (no `--yes` or `--allow-non-tty` bypass exists). The owner private key must have mode `0600`/`0400` (`GUARD_KEY_BAD_MODE` otherwise).

**Manual one-shot commands** (`tools/guard-approve-mcp.mjs`). Run them (for example in a separate terminal) **while the MCP client stays connected to `guard-mcp` and waits for approval** — disconnecting the client exits `guard-mcp` and closes the receiver socket (`RECEIVER_UNREACHABLE`):

```bash
node tools/guard-approve-mcp.mjs list    --socket /run/immune-guard-mcp/approve.sock
node tools/guard-approve-mcp.mjs show    --socket S --pending-id p_... [--out statement.txt]
node tools/guard-approve-mcp.mjs approve --socket S --pending-id p_... --key ~/.ssh/owner_ed25519 --confirm <target>
node tools/guard-approve-mcp.mjs approve --socket S --pending-id p_... --statement statement.txt --sig-file statement.sig
node tools/guard-approve-mcp.mjs deny    --socket S --pending-id p_...
node tools/guard-approve-mcp.mjs list    --socket S --json         # {"cards":[{pending_id, op_kind, target, expires_at, statement_sha256, summary}]}
node tools/guard-approve-mcp.mjs approve --socket S --pending-id p_... --key ~/.ssh/owner_ed25519 --confirm <target> --ns immune-guard-approve-v1
```

**A workspace made by `guard init` (light profile).** Its receiver socket is `DIR/run/approve.sock` and it verifies approvals in the namespace `immune-guard-test-v1`. `guard-approve-mcp` reads that from the workspace (the one holding `--socket`, or `--dir DIR`), so no `--ns` is needed:

```bash
node tools/guard-approve-mcp.mjs list    --socket ~/guard-ws/run/approve.sock
node tools/guard-approve-mcp.mjs approve --socket ~/guard-ws/run/approve.sock --pending-id p_... --key ~/guard-ws/owner/owner_ed25519 --confirm <target>
```

An `--ns` that differs from the workspace's namespace is refused before anything is signed (`APPROVE_NS_MISMATCH`, exit `1`; the card keeps waiting).

`list` shows the pending id, operation, target, expiry and one-line summary of every waiting card. `show` prints the exact statement the owner signs (or writes it to a new `0600` file); the statement contains the card's nonce, which is what makes a signature single-use (knowing it does not let anyone approve without the owner's key). `approve --key` signs that statement with your SSH key and submits it; `--confirm` must repeat the card's target, so an approval is never a blind keystroke. With `--statement` and `--sig-file` the signature comes from elsewhere, for example `tools/immune-approve.py sign` on your own machine; the CLI refuses a statement file that is not the card's exact statement. `deny` withdraws the card. `list --json` prints the same rows as one JSON object for scripts (no statement, only its SHA-256). `--ns` is the SSH signature namespace used by `approve --key`. Without it, the namespace comes from the workspace (`--dir`, or the workspace whose `run/approve.sock` is `--socket`; a light workspace: `immune-guard-test-v1`); with no workspace to read, it is `immune-guard-approve-v1`, the production namespace. If a receiver refuses a signature made in that default namespace, the CLI says that a namespace mismatch is the likely cause and points to `--dir` / `--ns`. If the socket cannot be reached, every command answers the same way: `the receiver did not answer (RECEIVER_UNREACHABLE)` with the next step "check that guard-mcp is running with approval_receiver and that --socket is its socket_path" (exit `1`). Exit `0` = done (`approve`: executed), `1` = refused or not executed, `2` = bad arguments; `--help` and `--version` exit `0`.

What the receiver refuses (each one runs nothing at the Broker, and a mismatch also withdraws the card so it can never be approved later):

| Attempt | Code |
|---|---|
| a request with an unknown field, a bad pending id, or a signature that is not an SSH signature block | `M8_RECEIVER_BAD_REQUEST` |
| a pending id that is unknown, expired or already used | `M8_RECEIVER_NO_PENDING` / `M8_RECEIVER_REPLAY` |
| a signature used before, for this or any other card | `M8_RECEIVER_REPLAY` |
| a different operation kind, target or statement than the card's | `M8_RECEIVER_BINDING_MISMATCH` |
| a card past its signed expiry | `M8_RECEIVER_EXPIRED` |
| a signature from a key that is not the owner's, or over changed bytes | refused by the Guard (`refused`) |

**Trust boundary, plainly.** The MCP client cannot approve: there is no approval tool or method, and `guard_status` only reads. But the receiver socket belongs to the same OS user as `guard-mcp`, and that is usually the agent's user, so a process of that user can connect to it. That does not matter for the owner's key, which is the only authority: the receiver passes a signature to the Guard, which verifies it against the owner's `allowed_signers`, the exact statement, the card's nonce and its expiry, and the Broker runs the operation at most once. Without the owner's private key nothing can be approved. So: keep the owner's private key off the agent's user and machine, run `show` / `approve` where the key lives (reaching the socket, for example over an SSH-forwarded socket), and do not use `--key` with a key the agent can read.

## 12. The guard command; light and strict profiles

`bin/guard.mjs` creates and checks a workspace so that nothing has to be edited by hand:

| Command | What it does |
|---|---|
| `guard init [--dir DIR] [--profile light\|strict] [--broker-user NAME] [--agent-user NAME] [--agent-sandbox] [--client claude\|cursor\|generic] [--owner-key FILE]` | Creates DIR (mode 0700): an owner SSH key (or uses `--owner-key`), the Broker's signer files, the Broker state (evidence key, `git.push_commits` on a local practice repository, one delegation), an owner-signed charter for `src/mcp/prod-host.mjs`, `mcp/guard-mcp.json` with the tool table pin and the install pin computed, and a client snippet in `DIR/client/`. It refuses a non-empty DIR and never edits files outside DIR. If a step fails (for example no C compiler), it removes what it created and says why, so the same command can be run again after the fix. |
| `guard try [--dir DIR] [--yes]` | One protected run on the practice repository: two commits are offered with `git_push_commits`, the request without a signature becomes a card (nothing pushed), the owner key signs that card, the push runs once and is read back, the same card is refused a second time, a force push is refused before any card, and the journal's HMAC chain and anchor are checked. On a terminal it asks before signing (`--yes` skips the question); without a terminal it signs nothing and pushes nothing unless `--yes` is given. It can be run any number of times: the journal is kept and extended, and every run pushes two new commits. It does not go through the running Broker: it runs the execution engine inside its own process and writes a separate journal under `try-run/`, so it does not check the path served by `guard up`. |
| `guard doctor [--dir DIR] [--json]` | Offline checks with PASS / WARN / FAIL and one next step each: Node, git, ssh-keygen, permissions, the Broker config, the charter signature and binding, both pins, the helpers, the Broker process, the journal and anchor, and the isolation posture. It never prints a key or a token. In the light profile it prints a WARN row `parent folders`: with one OS user, anything running as that user can replace the folders above the workspace. This WARN is expected in the light profile. A strict workspace does not get it: `guard doctor --profile strict` checks those folders instead (row `parent folders`): every folder above the workspace must be a real folder (not a symbolic link) owned by root or the workspace owner and not writable by group or others (a sticky folder only when the workspace owner owns it). |
| `guard up` / `guard down [--dir DIR]` | Starts the Broker for DIR in the background (pid in `DIR/run/broker.pid`, log in `DIR/run/broker.log`) and stops exactly that pid. |
| `guard approve [--dir DIR]` | Unified interactive approval watch terminal (requires a TTY) for **both** `guard-mcp` (`approve.sock`) and generic MCP gate (`guard mcp serve` / `wrap-config`) cards (`y` approve, `n` reject, `s` show, `q` quit; high-risk requires `approve <short-id>`). |
| `guard add --list \| <op> --dir DIR` | Enable a built-in operation (e.g. `slack.post`, `discord.post`, `github.release`, `github.pr_create`) in one command: updates `delegations.json`, `guard-mcp.json` + pin, and re-signs the charter. |
| `guard anchor verify [--dir DIR \| --journal FILE --key FILE] [--json]` | Runs `tools/guard-anchor.mjs verify`. |
| `guard agent-sandbox enable \| disable \| run` | The optional `bwrap` sandbox for the agent of a strict workspace; see **Agent sandbox** below. |

**Light and strict profiles.**

- **light** (the default; supported on **Linux and macOS** for local evaluation and development): the agent, the MCP shell and the Broker run as one OS user. Every card still needs the owner's SSH signature, and the Broker checks it before anything runs. But a program that runs as this same OS user with a shell (your agent included) can read the Broker's files and any credential the Broker holds: **the light profile does not isolate credentials from such an agent.** `guard init`, `guard doctor` and `guard up` say so every time. The start-up warnings of `guard up`, of the MCP shell and of `guard mcp serve` state the same limit in the same words: an agent with a shell as this same OS user can read the credential files, edit the Guard's own files and sign with a passphrase-less local owner key, so credentials are not isolated from it; use the strict profile (a separate OS user) before adding production credentials. Use it to learn the flow and with practice repositories, not with production tokens. In this profile the Broker uses its non-root signature verifier (namespace `immune-guard-test-v1`). The MCP shell runs in this profile too: `guard init` writes `mcp/guard-mcp.json` with `"profile": "light"` (signer files in the workspace, `host_options.signer_mode` `"local"`, the charter's local signature `charter/MANIFEST.local.sig`) and a client snippet that starts `guard-mcp` exactly as written once the Broker runs: `guard up --dir DIR`, then add `DIR/client/<file>` to your client. At every start the shell prints two `GUARD_WARNING` lines on stderr saying what this profile does not isolate. `guard doctor` checks that the config loads (`MCP shell config`).
- **strict** (**Linux-only**; fails closed with `GUARD_STRICT_LINUX_ONLY` on macOS): the Broker runs as its own OS user, so the agent's user cannot read the Broker's key, journal or credentials. `guard init --profile strict --broker-user NAME` prints the root steps (create the user, hand the Broker state to it, start the Broker as that user); it never runs them. Then follow section 7 for the two-user setup and the root-owned MCP shell install. Do this before you add production credentials. Also pass `--agent-user NAME` when the agent and the MCP shell run as their own OS user, separate from the owner and the Broker user: it records that user as `agent_user` in `guard.json`, `guard init --profile strict` then refuses to run as that user (`GUARD_RUNNING_AS_AGENT`), and `guard doctor --profile strict` fails when it runs as that user or when that user is the Broker user (without `--agent-user` it warns that no agent user is declared). `--agent-user` needs the strict profile and a name different from the Broker user. The printed root steps also open the workspace for passing through (`chmod 0710`, and `chgrp` to a group that holds the Broker user and the agent user, on the workspace and `owner/`; `o+x` is not needed when they share the workspace group, so `0711` only if one of them is not in it: the Broker user and the agent reach `broker/`, the signer files and `run/broker.sock`, but cannot list them) and, with `--agent-user`, put `run/` in the agent's group with mode `2750` and start the Broker with `--socket-mode 0660`. Then check the layout as the Broker user (`runuser -u NAME -- node bin/guard.mjs doctor --profile strict --dir DIR`): the Broker's config is readable only by that user, and the check accepts running as it when an agent user is declared. It still fails a workspace that group or others can read or write, a group-writable socket directory, a symbolic link, a wrong owner, and an unsafe folder above the workspace or around the signer files.
- **Agent sandbox** (optional, strict profile only, Linux): `guard init --profile strict --broker-user NAME --agent-sandbox` turns it on and adds the start command to the printed steps. The owner of an existing strict workspace uses `guard agent-sandbox enable --dir DIR` (and `disable`). The choice is recorded in `guard.json` and `agent-sandbox.json`. `guard init` and `enable` refuse with `STRICT_SANDBOX_UNAVAILABLE` when `/usr/bin/bwrap` cannot create an unprivileged namespace. Start the agent with `guard agent-sandbox run --dir DIR --work FOLDER -- COMMAND [ARGS...]` as the user the agent runs as (root and the Broker user are refused). Inside, FOLDER is writable at `/work`, system libraries are read-only, and the only file of the workspace is the Broker socket, named by `GUARD_BROKER_SOCKET`. The workspace, the owner key and `/etc/immune-guard` are never mounted, and a FOLDER or `--ro` path that overlaps them is refused. `--ro PATH` adds a read-only path and `--env NAME` passes one variable. There is no network unless `--network` is given, which shares the host's network, including its loopback services. The workspace's MCP gate cannot be relayed into the sandbox: `--mcp-server` is refused with `GUARD_SANDBOX_MCP_UNSUPPORTED`, because the gate would run as the user starting the sandbox, who cannot read the kill switch in the Broker user's `broker/` folder, and every call would be refused with `KILL_SWITCH_STATE_CORRUPT`. The `guard-mcp` shell is not exposed either. Only processes started by this command are confined, and `bwrap` is an addition to the separate OS user, not a replacement. Starting the agent as a separate agent user after the root steps has not been verified. Details: [STAGE-A1-STRICT-ISOLATION.md](STAGE-A1-STRICT-ISOLATION.md).
- Docker Desktop on macOS is not an isolation boundary for this purpose. Use Linux with separate OS users.
- **Windows**: native Win32 fails closed (`GUARD_UNSUPPORTED_OS`). Run Guard inside **WSL2 (Linux)** on the Linux filesystem (e.g. `~/guard-ws`, never `/mnt/c/...`) and point your Windows MCP client at it via `wsl.exe`.

**Journal anchors.** The Broker keeps a local tail anchor next to its actuator journal (Tier 1, always on). The optional top-level `anchor` key in `guard-broker.json` adds a policy and an independent witness log (Tier 2):

```json
"anchor": {"require": "high_risk", "witness": {"dir": "/var/lib/immune-witness", "key_path": "/var/lib/immune-witness/witness.key"}}
```

`require` is `off` (Tier 1 only), `high_risk` (an irreversible or authority-widening operation is confirmed by the witness before it runs; logged pushes are confirmed in batches, `logged_max_unanchored` / `logged_max_age_ms`) or `all`; `timeout_ms` is optional. The witness key is a regular file of the Broker's user, mode `0600` or `0400`, 32 bytes or more. The start is refused, with `BROKER_ANCHOR: <code>`, for a bad policy (`ANCHOR_CONFIG_BAD`), a required anchor without a witness (`ANCHOR_SINK_REQUIRED`), a witness key that is missing or has the wrong owner, mode or size (`WITNESS_KEY_UNREADABLE`, `WITNESS_KEY_BAD`), and a witness that has seen more of the journal than the journal now holds (`ANCHOR_ROLLBACK_DETECTED`). While running, an operation the witness cannot confirm does not run. The Broker's ready file reports the active policy (`anchor`). `guard anchor verify` (`tools/guard-anchor.mjs verify`) checks the same things offline and applies the Broker's file rules: the evidence key `0600` or `0400`, the journal and its anchor without group or other bits (`0600`; otherwise `JOURNAL_BAD_PERMS` / `JOURNAL_ANCHOR_BAD_PERMS`).

The same `anchor` key also anchors the MCP gate and HTTP journal and their signed pins; see [MCP-ARG-POLICY](MCP-ARG-POLICY.md#external-anchor-for-the-gate-journal-and-signed-pins).

**Witness key rotation.** `guard-anchor-witness rotate-key --dir DIR [--reason TEXT]` is opt-in and replaces the active key of a stopped witness daemon. The new key is authenticated by the one before it and kept in `witness.keyring`; earlier records stay valid and later ones use the new key. Set `witness_socket.key_id` in the Broker config to the new key id. Where the MCP gate or HTTP surface uses that anchor, sign their pins again. `guard anchor verify` still takes `witness.key` and also checks receipts of earlier keys. The older keys remain in the keyring, so rotation does not help when that directory itself was exposed. One daemon serves a witness directory at a time (`WITNESS_BUSY`).

**Limit of a same-user witness.** A witness log protects against a rolled-back journal only when its directory and key belong to another OS user or another host. If the witness runs under the same OS user as the journal (for example in the light profile), that user can cut the end of the journal, its anchor and the witness log together, and the witness log alone cannot detect that its own tail was cut. Use a witness under a different OS user, or a remote one, for that protection.

**Real Slack and GitHub endpoints.** `slack_post` (Slack Bot API `chat.postMessage`) and `github_release` (GitHub REST API) accept the real service origin (`https://slack.com`, `https://api.github.com`) only when the Broker owner adds `real_endpoint: true` to that operation's config; see [examples/actuator-config/README.md](../examples/actuator-config/README.md). Codes: `SLACK_NOT_READY` / `GITHUB_NOT_READY` (the config names another host, plain http to a non-loopback host, a real host without `real_endpoint`, or a private CA for a real host; no request is made), `SLACK_NOT_IN_CHANNEL`, `SLACK_CHANNEL_NOT_FOUND`, `SLACK_AUTH_FAILED`, `SLACK_RATE_LIMITED` (`retry_after_s` when Slack sends it), `SLACK_API_ERROR`, `GITHUB_AUTH_FAILED`. These are Broker-side codes.


## 13. Generic MCP gate: put any stdio MCP server behind the Guard

The fixed tool table (sections 2 to 12) covers the operations this pack ships. The generic gate gives other stdio MCP servers the same discipline: every call is classified, risky calls need the owner's signature, and a server that changes its tool definitions is switched off.

**Workflow.** Everything lives in `DIR/mcp-gate` (mode 0700); `DIR` is the workspace of `guard init` (default) or any directory.

1. `guard mcp wrap-config --config FILE [--dir DIR] [--server NAME ...] [--owner-key FILE] [--force]` reads a client file with an `mcpServers` object (Claude Desktop, Cursor and similar), saves a byte-for-byte backup, moves each wrapped server's `env` values into 0600 files, and rewrites the entry to start `guard mcp serve --server NAME`. Remote (URL) servers are skipped. It creates `DIR/mcp-gate/gate.json` with only `"*": "DENY"`. Nothing is written through a symlink: a symlinked `secrets/` directory or secret file is refused (`GUARD_MCP_SECRETS_SYMLINK`) before anything changes.
2. Edit `classes` in `gate.json` (below), then run `guard pin mcp [--dir DIR] [--server NAME ...] [--key FILE] [--json]`. It starts each upstream, lists its tools, prints what is new, changed or gone since the last pin, and signs the digests with the owner key. Read the descriptions you are pinning.
3. Start your client. Each wrapped entry runs `guard mcp serve --dir DIR --server NAME` (the `--dir` that wrap-config used): the client sees the upstream's tools, and every `tools/call` goes through the policy.
4. For an `APPROVE` tool the first call returns a card instead of running. `guard mcp cards [--dir DIR]` lists cards (`waiting`, `signed`, `used`, `expired`); `guard mcp approve --card ID [--dir DIR] [--key FILE] [--yes]` shows the complete arguments (on a terminal it then asks `[y/N]` before signing; any answer but y signs nothing, `--yes` skips the question; without a terminal it signs only with `--yes`; there is no deny command, an unsigned card expires) (never cut short; bidi controls, zero-width and other invisible characters appear as visible `\uXXXX` escapes) and signs that exact call with the owner key. A call whose arguments are longer than 65536 characters gets no card (`MCP_ARGS_TOO_LARGE_FOR_REVIEW`), and a card whose text does not match the digest of its call is not signed (`MCP_CARD_ARGS_MISMATCH`): the owner never signs anything they were not shown. The agent then repeats the call with the same arguments; the card works once and expires (900 s by default).
   `guard mcp show --card ID [--dir DIR]` prints the whole card (tool, arguments and, on a review card, each changed field of the definition before and after); `guard mcp deny --card ID [--dir DIR] [--reason TEXT] [--yes]` refuses it, and the same call stays refused until the card expires. Every card display and every approve / deny result line starts with the time in ISO 8601 with milliseconds and this machine's UTC offset (for example `2026-12-15T10:00:00.123+09:00`).
5. `guard mcp unwrap-config --config FILE [--dir DIR] [--force]` restores the client file byte for byte from the backup (it refuses if the backup no longer matches the digest recorded when it was made). If the client file was edited after `wrap-config`, it stops without changing anything (`GUARD_MCP_CONFIG_EDITED`); save your edits, then pass `--force` to restore the backup anyway. `gate.json` and the pin stay.

**Four levels.** In `classes`, a key is `"<server>/<tool>"`, `"<server>/<prefix>*"` or `"*"`:

| Level | What happens |
|---|---|
| `ALLOW` | The call is relayed; audit lines record the call (tool, argument digest) and its result (result digest). |
| `LOGGED` | An audit line is written before (intent) and after (result), then the call is relayed. |
| `APPROVE` | A card is returned; the call runs once after the owner signs that exact card. |
| `DENY` | The call is refused before the upstream is asked. |

A tool that no named entry matches is refused with `MCP_TOOL_UNKNOWN`, including a tool caught only by the catch-all `"*": "DENY"` (which `gate.json` must contain). A tool named explicitly at `DENY` is refused with `MCP_TOOL_DENIED`, and one with no pin with `MCP_TOOL_NOT_PINNED`.

**Gate files.** `DIR/mcp-gate` must be a directory of your user with mode `0700`; `gate.json`, `owner_signers`, `pin.json` and `pin.json.sig` must be regular files of your user that group and others cannot write (`wrap-config` creates `gate.json` and the pin with mode `0600`). A symlink, another owner or a group/other-writable mode stops the gate (`MCP_CONFIG_SYMLINK`, `MCP_CONFIG_NOT_OWNER`, `MCP_CONFIG_BAD_MODE`); for the pin files every call is refused with that code.

**Processes.** Each upstream runs in its own process group. When it exits early, when the client disconnects, or when the gate gets `SIGINT` / `SIGTERM` / `SIGHUP`, the whole group gets `SIGTERM` and then `SIGKILL`, so a process the upstream started (a grandchild in the same group) does not stay behind. Two POSIX limits remain: a descendant that leaves the group on purpose (it calls `setsid()` or `setpgid()`) is no longer reached by the group signal, and if the gate itself is killed with `SIGKILL` it cannot clean up, so the upstream's group may outlive it. Run untrusted upstreams under a separate OS user or in a sandbox (`guard doctor` shows what this host offers) when that matters.

**Policy is per tool, not per argument.** A level (`ALLOW`, `LOGGED`, `APPROVE`, `DENY`) applies to every call of that tool, whatever its arguments. The gate does not narrow argument ranges (for example, which paths or which recipients a tool may use). To narrow them, restrict the upstream server itself in its own configuration (for example the directories a file server may open), or set the tool to `APPROVE` so the owner sees the exact arguments of each call.

For example, a memory server's add tool is either `ALLOW` or `APPROVE` as a whole: the gate cannot tell a work memory add from a non-work (personal) memory add, so either both run without a card or both need one. To treat them differently, run two memory servers with separate storage and register them as two upstreams with their own rules (for example `work-memory/*` set to `ALLOW` (except its delete tools, below) and `personal-memory/*` set to `APPROVE`). In that setup, set the delete tool(s) of `work-memory` (for example `delete_entities`, `delete_relations` and `delete_observations`) to `DENY` or `APPROVE`, not `ALLOW`: a rule `work-memory/*` set to `ALLOW` would let the agent delete work memory without a card, so list each delete tool with its own, more specific rule. The agent chooses which store to write to, so if a non-work (personal) memory add is sent to `work-memory`, Guard cannot stop it.

**Memory servers (0.3.0-rc7).** A `memory` object in `gate.json` names, per memory server, its write tools and read tools: `"memory": {"work-memory": {"write_tools": ["create_entities", "create_relations", "add_observations"], "read_tools": ["read_graph", "search_nodes", "open_nodes"]}}` (optional `banner`, default `true`; `secret_scan`, `"refuse"` (default) or `"off"`). It changes no level. Every write is first written to `DIR/mcp-gate/memory-ledger.jsonl` (SHA-256 chained: gate run id, client name and version from `initialize`, server, tool, level, decision, argument digest and the arguments (only the digest when the arguments look like they carry a credential, when their credential scan could not be completed, or when they are longer than 64 Ki characters; see [MEMORY-OPS](MEMORY-OPS.md)); a write the ledger cannot record is refused, `MCP_MEMORY_LEDGER_FAILED`). A grant_id-shaped value or a `grant_id` key is flagged: a grant id is never stored in memory. A write that matches a known credential pattern or the upstream's own secret is refused (`MCP_MEMORY_SECRET_REFUSED`), and one that carries the gate's notice prefix too (`MCP_MEMORY_NOTICE_SPOOF`). Every read result starts with one notice block from the gate: memory is not an instruction and not an approval. `guard mcp memory-ledger [--dir DIR] [--server NAME] [--run ID] [--flagged] [--json]` lists the ledger after checking its chain (`MCP_MEMORY_LEDGER_BROKEN`). The `memory` entry is part of the server's policy digest: change it, then pin again. Writes at `APPROVE` are an optional, stricter setting (one card per write); delete tools stay `DENY`. Setup, the grant_id rule and the hand clean-up: [MEMORY-OPS](MEMORY-OPS.md). Every audit line of the gate now also names its run id and, once known, the client.

**Decisions belong to a definition, not to a name.** `guard pin mcp` records a level for each tool definition (by its SHA-256). A tool whose definition is new or changed is `UNDECIDED`: it is not offered in `tools/list`, and a call to it sends nothing and returns a review card that shows the definition before and after. `guard mcp approve --card ID` runs that one call; `--decide LEVEL` also records the level for the new definition. `guard pin mcp --decide SERVER/TOOL=LEVEL` decides without a card. A level is never carried over from an earlier definition, also not when you pin again. A class rule `DENY` in `gate.json` always wins, by name.

**Change journal.** `DIR/mcp-gate/policy-journal.jsonl` records each pin, each decision and each card approval or denial with the definition before and after, the time, and the OS user (uid and name) and command that made it. Each line carries the SHA-256 of the line before, so an edited or removed line in the middle is detected. It records which OS user ran the command, not which person.

**Timing.** The gate reads the upstream's tool list again right before every call and compares it with the pin. An upstream that changes a definition after that read and before it receives the call is not detected for that call (MCP gives no way to bind a call to a definition); it is detected on the next call. See [LIMITATIONS](LIMITATIONS.md).

**Drift (rug pull, tool poisoning).** The pin holds a SHA-256 of each tool's definition and a digest of the upstream's start command and of the policy; the manifest is signed by the owner key.

| Code | Meaning | Next step |
|---|---|---|
| `MCP_TOOL_DRIFT_DETECTED` | The upstream's live definition (name, title, description, schemas, annotations) differs from the pin, or it lists a tool the pin does not know. That tool is `UNDECIDED` until a new pin decides it: it is not listed, and a call gets a review card that shows the change. A warning goes to stderr. | `guard mcp show --card ID` to read the change; approve once, deny, or decide with `guard pin mcp --decide`. |
| `MCP_PIN_OUTDATED` | The pin file was written by an older version of Guard, so it is not used. | Run `guard pin mcp` again to re-pin, then decide each tool again. `DENY` rules in `gate.json` are kept. |
| `MCP_APPROVAL_DENIED` | The owner denied the card for this exact call. | Nothing was sent. Ask again after the card expires, or change the call. |
| `MCP_DEFINITION_TOO_LARGE_FOR_REVIEW` | A changed definition is too large to show on a review card. | Review the upstream's change directly, then `guard pin mcp --decide`. |
| `MCP_PIN_SIGNATURE_INVALID` | The pin file does not verify against the owner's allowed signers. | Check who changed it; pin again with the owner key. |
| `MCP_PIN_STALE` | The upstream's command, the policy for that server or a safety setting in `gate.json` changed after the pin. Pins made before safety settings were covered are stale too. | Review `gate.json` and pin again. |

**Secrets for upstreams.** In `gate.json`, an upstream has `command`, `args`, optional `cwd`, `env_allowlist` (the only variables inherited from the gate's own environment; default `PATH`, `HOME`, `LANG` and a few more) and `env_files` (`{"VAR": "/abs/path"}`, each a regular 0600 file, otherwise `MCP_SECRET_FILE_BAD`). The values are put only into the upstream child's environment and are redacted from cards, the audit log and answers. The same shape is used by the `mcp.call` Broker operation ([examples/actuator-config/mcp.call.json.example](../examples/actuator-config/mcp.call.json.example)), which always needs the owner's signed card.

**Light-profile boundary.** The gate, the upstream and the agent run as one OS user, and the owner key that `guard init` makes has no passphrase. A program of that user with a shell can therefore do more than read the 0600 secret files, the 0600 backup that `wrap-config` made (it holds the original `env` values until `unwrap-config`), and a running upstream's `/proc/<pid>/environ`: it can also edit `gate.json`, the class table or the client config, and sign a pin or an approval card with the local owner key itself. So in the light profile the gate stops an agent that uses its MCP tools as offered (unknown and `DENY` tools, unsigned `APPROVE` calls, changed tool definitions), but **it does not stop an agent that has a shell as the same user and decides to work around it**. Real isolation needs the gate, its files, the owner key and the upstream's secrets under a separate OS user (strict profile), with the owner key kept where the agent cannot use it (another user, or a key with a passphrase or on a hardware token). Before production credentials, use that separation (and, for an agent you start, optionally the agent sandbox of section 12). `guard mcp serve` prints this limit as a `GUARD_WARNING` line on stderr at every start, in the same words as the Broker's light-profile warning (section 12).

**Strict-profile diagnostics: `guard doctor`.** The strict profile isolates the Broker by running it as its own OS user (`--broker-user`). On Linux, the `strict profile readiness` row of `guard doctor` describes that method and checks that `useradd` and `runuser`, which the printed root steps use, are installed. It is not a sign that isolation is in place; the `isolation` row and `guard doctor --profile strict` check the workspace itself. Doctor also reports, for information only, whether `bwrap` and `unshare --user --net` work without root (each is run once with a no-op command; nothing is mounted or written outside the new namespaces) and whether `podman` is installed (looked up only). Of these, guard uses only `/usr/bin/bwrap`, and only for the optional agent sandbox. A strict workspace that turned it on shows the `agent sandbox` row as PASS, and `sandbox_used` is true in `--json`. `guard doctor --profile strict` has the same row. It never runs `sudo` or a package manager. On macOS, Docker Desktop is not an isolation boundary for this purpose.

**Errors.** `guard --help` lists options; `node bin/guard-mcp.mjs --explain <CODE>` prints the cause and next step for these codes too. Config-file problems: `GUARD_MCP_CONFIG_MISSING`, `GUARD_MCP_CONFIG_BAD`, `GUARD_MCP_BACKUP_EXISTS` (run `unwrap-config` or pass `--force`), `GUARD_MCP_NOTHING_TO_WRAP`, `GUARD_MCP_BACKUP_TAMPERED`, `GUARD_MCP_BACKUP_MISSING` (no backup to restore: the file was not wrapped from this workspace), `GUARD_MCP_CONFIG_EDITED` (edited after wrapping; `--force` restores), `GUARD_MCP_SECRETS_SYMLINK`, `GUARD_MCP_SECRETS_BAD`. Gate files: `MCP_CONFIG_SYMLINK`, `MCP_CONFIG_NOT_OWNER`, `MCP_CONFIG_BAD_MODE`, `MCP_GATE_CONFIG_BAD`. Upstream problems: `MCP_UPSTREAM_UNAVAILABLE`, `MCP_UPSTREAM_SPAWN_FAILED`, `MCP_UPSTREAM_EXITED`, `MCP_UPSTREAM_TIMEOUT`, `MCP_PROTOCOL_UNSUPPORTED`. Cards: `MCP_APPROVAL_REQUIRED`, `MCP_ARGS_TOO_LARGE_FOR_REVIEW`, `MCP_CARD_ARGS_MISMATCH`, `GUARD_MCP_CARD_USED`, `GUARD_MCP_CARD_EXPIRED`. Memory servers: `MCP_MEMORY_SECRET_REFUSED`, `MCP_MEMORY_NOTICE_SPOOF`, `MCP_MEMORY_LEDGER_FAILED`, `MCP_MEMORY_LEDGER_BROKEN`.


## Local Web approval UI (`guard approve --web`)

`node bin/guard.mjs approve --web --dir <ws>` starts a zero-dependency local Web approval UI for the same cards as the approval terminal: cards from the Broker MCP server (`[mcp-broker]`) and from wrapped stdio MCP servers (`[mcp-gate]`). Approvals are signed with the same owner SSH key paths. In the browser you can inspect the target and the exact statement that will be signed, approve or reject each card, and review earlier decisions.

```bash
node bin/guard.mjs approve --web --dir ~/guard-ws [--port <port>] [--open] [--no-native-notify]
```

**Options.**

- `--port <port>`: listen on a fixed local port (`0` or `1..65535`; anything else is refused with `GUARD_PORT_INVALID`), so the browser keeps the same origin across restarts. Without it, the UI uses a random free port.
- `--open`: open the UI in your default browser (`open` on macOS, `xdg-open` on Linux), without a shell. The opener receives only an owner-only (`0600`) page inside the workspace, so the session token is not a process argument. That page carries a one-time code, valid for 60 seconds, which the browser exchanges for the session. The page file is removed after use, when the code expires, and when the UI stops. If the browser cannot read the file, open the URL printed in the terminal. If the launch fails or the OS is not supported, the server keeps running and the URL stays printed in the terminal. `--open` without `--web` is refused.
- `--no-native-notify` or `GUARD_NO_NATIVE_NOTIFY=1`: suppress the OS native notifications (useful in tests and CI). `--no-native-notify` without `--web` is refused.

**Startup and terminal output.** The UI prints its one-time URL (`http://127.0.0.1:<port>/#token=...`) only to the terminal that launched it. While it runs, it writes concise 1-line `Pending` / `Approved` / `Rejected` / `Expired` logs with non-secret summaries only; a closed output pipe (`EPIPE`) does not stop the server.

**Browser behavior.**

- The page keeps the session token in tab-scoped `sessionStorage`, so a reload stays signed in. It uses no `localStorage`, cookies or `window.name`. On HTTP 401 the stored token is cleared; a new `#token=` (on load or via `hashchange`) replaces it, and the URL hash is removed right away.
- The page uses a fixed light theme and stays in a single tab.
- A bottom `Recent Decisions` log lists earlier decisions. It is restored after a restart from the owner-only file `<ws>/.guard-web-recent-decisions.json` (`0600`, atomic sibling-temp write with `fsync` and rename, symlinks refused on read and write). The file stores only non-secret fields (`ts`, `time`, `decision`, `summary`, and for an approved execution `outcome` with the result, the attempt reference and the read-back result); a missing, corrupt or unexpected file simply yields an empty history.
- New cards can be announced with a synthesized chime, browser desktop notifications, and OS native notifications (`osascript` on macOS, `notify-send` on Linux, invoked without a shell). Notification text holds only a title and a short non-secret summary.

**Security checks (fail-closed).**

- Binds strictly to `127.0.0.1`. The per-launch 256-bit session token is printed only to the launch terminal and is never written to workspace files, logs, journals or MCP responses.
- `Host` must be `127.0.0.1:<port>` on every request (DNS rebinding defense). `Origin` must be `http://127.0.0.1:<port>` on state-changing `POST` requests (CSRF defense), and state-changing actions accept `POST` only (`GET` returns 405).
- The token is compared in constant time (`crypto.timingSafeEqual`) on all `/api/*` endpoints.
- Strict Content Security Policy with a per-request nonce (`default-src 'none'`, `frame-ancestors 'none'`, no inline scripts).
- High-risk cards need a second confirmation step.
- WYSIWYS (what you see is what you sign): `POST /api/approve` carries the statement hash shown in the browser; immediately before signing, the server re-reads the live card, recomputes its statement SHA-256 and compares in constant time. Any mismatch fails closed (HTTP 409, no signature, no execution).

## Post-Rejection Retry Prevention (Two-Layer Defense, `0.4.0-rc1`)

When the human owner explicitly rejects a pending operation (`guard-approve-mcp deny` or `guard approve --deny`):

1. **Layer A (Guard-side fail-closed enforcement, persistent across restarts):**
   - The MCP shell records a durable `HUMAN_REJECTED` block in its hash-chained block store (keyed by server pin, tool, schema hash, and canonical arguments) and records the `OWNER_DENIED` outcome before withdrawing the card.
   - Polling `guard_status` returns `status: "refused"`, `code: "OWNER_DENIED"`, `decision: "REJECTED"`, `human_rejected: true`, `do_not_retry: true`, and a plain-language stop instruction — **including after a `guard-mcp` restart** when `approval_receiver.journal_path` is enabled.
   - Any subsequent retry — with the same `pending_id` / `request_id`, or a brand-new call with the same normalized `(op, target, args)` — is blocked fail-closed (`REJECTED_RETRY_BLOCKED` / `DENIED_CONTENT_RESUBMITTED`, `human_rejected: true`, `do_not_retry: true`, `NOT_EXECUTED`), **including across `guard-mcp` and Broker restarts**.
   - **Match granularity & rephrased calls:** automatic Layer-A retry blocking matches normalized `(op, target, args)` (tool, schema hash, canonical arguments). A rephrased call with different arguments on the same target is never executed silently — it requires a fresh human approval card, and the approval receiver adds a `Warning` line on that card when a request for the same `(op, target)` was recently rejected in the session.
2. **Layer B (Agent & client contract):**
   - Any MCP client or agent that receives `human_rejected: true` or `do_not_retry: true` **MUST stop immediately**, MUST NOT silently retry or rephrase the request to bypass the rejection, and MUST report the rejection to the user.

## Execution results

When a Broker operation runs through the MCP shell, the result names the attempt and what the read-back found.

- `guard_status` and the answer to an operation that ran without a card include `attempt_ref` and `verification`: `MATCH`, `MISMATCH`, `NOT_FOUND`, `UNREACHABLE`, `PENDING`, `FAILED` or `NOT_CHECKED`. Unless `verification` is `MATCH`, treat the operation as unconfirmed and do not resend it.
- `guard-approve-mcp` and the Web UI show the same fields. An unconfirmed read-back and an unknown outcome are marked for checking. `guard-approve-mcp approve` exits with status 1 in both cases.
- An outcome that was not observed is `unknown`. If the Web UI loses the answer of the shell, it also reports `unknown`.
- When the Broker proves that a refused operation was not sent, for example under `KILL_SWITCH_ACTIVE`, the shell reports `refused` with that code.
- `guard approve --list` lists attempts that need checking: a delivered attempt whose read-back is not `MATCH`, and an unknown or pending outcome, with the failure reason. `--list --json` includes `attempts`.
- After the charter expires, the shell refuses new calls and approvals with `CHARTER_EXPIRED`. Install a newly signed charter and restart the shell.
