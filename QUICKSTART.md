# Quickstart: ORIMUSU Broker `0.8.0-rc1`

**Runtime execution control for AI agents.** Enforce scoped delegation, require human approval when policy demands it, and verify outcomes against the target system.

This page takes you from the release archive to a working workspace connected to an MCP client. Needs Node.js 22.15 or newer, `git`, `/usr/bin/ssh-keygen` and a C compiler (`cc`). No account, no network, no sudo.

Supported systems: Linux (`light` and `strict`), macOS (`light` only) and Windows inside WSL2 on the Linux filesystem. See [Supported platforms](README.md#supported-platforms-and-security-boundaries).

## 1. Extract the release archive and verify it

**From a full source release archive (`.tar.gz`) or git checkout:**

```sh
tar xzf orimusu-broker-0.8.0-rc1.tar.gz
cd broker-0.8.0-rc1
sha256sum -c SHA256SUMS          # macOS: shasum -a 256 -c SHA256SUMS
```

Every listed file must report `OK`. If you received a `.sha256` file for the archive, check it first with `sha256sum -c orimusu-broker-0.8.0-rc1.tar.gz.sha256`.

**From an npm package tarball (`npm pack` / `.tgz`, which extracts to `package/`):**

```sh
tar xzf orimusu-broker-0.8.0-rc1.tgz
cd package
sha256sum -c SHA256SUMS.dist     # macOS: shasum -a 256 -c SHA256SUMS.dist
```

`SHA256SUMS.dist` lists every file the npm package ships, except the two checksum lists themselves. Every listed file must report `OK`; a missing file is an error. The npm tarball leaves out repository-only files (`test/`, `.github/`, `packaging/` and development tools), so do not use the repository's `SHA256SUMS` here. If you installed the package with `npm install`, run the same command inside `node_modules/orimusu-broker/`.

All commands below run from this directory, written as `node bin/guard.mjs ...`.

## 2. Create a workspace and try one protected run

```sh
node bin/guard.mjs init --dir ~/guard-ws --client cursor   # --client claude for Claude Code; omit for Claude Desktop / generic clients
node bin/guard.mjs try --dir ~/guard-ws --yes              # card -> owner signature -> push to a local practice repository -> read-back -> journal check
node bin/guard.mjs doctor --dir ~/guard-ws                 # PASS / WARN / FAIL with one next step each
```

`init` needs a directory that does not exist yet. It writes a client snippet into `~/guard-ws/client/` and never edits your client's files. `try` does not go through the running Broker: it runs the execution engine inside its own process and writes a separate journal under `try-run/`. A successful `try` therefore does not check the path served by `guard up`.

In the default `light` profile every card needs your owner SSH signature, but a program running as the same OS user with a shell (your agent included) can read the Broker's files and any credential it holds. Before adding real credentials, use the `strict` profile on Linux (`node bin/guard.mjs init --profile strict --broker-user <name>`, which prints the root steps and never runs them).

## 3. Add operations (optional)

```sh
node bin/guard.mjs add --list
node bin/guard.mjs add slack.post --dir ~/guard-ws --target "slack:ops-*"
node bin/guard.mjs add deploy.staging_release --dir ~/guard-ws --target "deploy:staging"
```

`add --list` shows the 13 built-in operations. `http.request`, `mail.send`, `payment.refund`, `resource.delete` and `authority.grant` are practice operations that only reach a mock backend on `127.0.0.1`. `deploy.staging_release` is a practice example of an async operation for the bundled mock staging server: after approval it returns `started`, `guard_status` shows `running` and then the result, and an independent read-back reports `MATCH` (`E3`) or a fail-closed `mismatch` / `failed`. See [examples/ops/staging-deploy/](examples/ops/staging-deploy/README.md). For your own operations, see [docs/ADD-OPERATION-GUIDE.md](docs/ADD-OPERATION-GUIDE.md).

## 4. Start the Broker and the approval terminal

```sh
node bin/guard.mjs up --dir ~/guard-ws        # stop later with: node bin/guard.mjs down --dir ~/guard-ws
```

In a second terminal:

```sh
node bin/guard.mjs approve --dir ~/guard-ws         # terminal watch: y approve / n reject / s details / q quit
node bin/guard.mjs approve --web --dir ~/guard-ws   # optional local Web UI (127.0.0.1; add --port <port>, --open to launch browser, --no-native-notify to mute OS alerts)
```

Both modes handle cards from the Broker MCP server (`[mcp-broker]`) and wrapped stdio MCP servers (`[mcp-gate]`) using your owner SSH key. Terminal watch requires a TTY (without one it approves nothing). The local Web UI prints its one-time `http://127.0.0.1:<port>/#token=...` URL only to your launch terminal and enforces strict CSP, `Host`/`Origin`, constant-time token, high-risk 2-step confirmation, and WYSIWYS hash verification.

## 5. Connect Cursor / Claude Desktop

Copy the snippet from `~/guard-ws/client/` (`cursor-mcp.json` for Cursor, `mcp-client.json` for Claude Desktop) into your client's MCP configuration, or run the command in `claude-code.txt` for Claude Code. The snippet uses the absolute path of the Node binary that ran `init`. Client-specific locations: [docs/MCP-QUICKSTART.md, section 3](docs/MCP-QUICKSTART.md#3-connect-an-mcp-client). The snippet registers the server under the name `orimusu-broker`.

**Cursor:** after placing `.cursor/mcp.json` in the project (copy `cursor-mcp.json` there), open Cursor's MCP management screen (`Customize → Manage` or `Settings → Tools & MCP`) and switch **orimusu-broker** to **ON** (enabled). Cursor does not start a newly added MCP server until it is enabled there.

When the agent calls a gated tool, the card appears in the `approve` terminal. Approve or reject it there; the agent can then read the result with `guard_status`.

## 6. Or wrap existing stdio MCP servers

```sh
node bin/guard.mjs mcp wrap-config --config <client-mcp.json> --dir ~/guard-ws
node bin/guard.mjs pin mcp --dir ~/guard-ws
```

`wrap-config` keeps a byte-exact backup and points each stdio server at the gate. The gate starts with every tool denied; decide a level (`ALLOW`, `LOGGED`, `APPROVE`, `DENY`) for each tool and pin it. After `wrap-config`, the levels live in the `classes` object of `~/guard-ws/mcp-gate/gate.json`. Each key is `"<server>/<tool>"`, where `<server>` is the server name in your client config, and each level is `ALLOW`, `LOGGED`, `APPROVE` or `DENY`. Keep `"*"` at `"DENY"`. For a wrapped server named `fs`, for example:

```json
"classes": {
  "fs/read_file": "ALLOW",
  "fs/write_file": "APPROVE",
  "fs/delete_file": "DENY",
  "*": "DENY"
}
```

Then run `node bin/guard.mjs pin mcp --dir ~/guard-ws` so the owner key signs these levels. Without editing the file, `node bin/guard.mjs pin mcp --dir ~/guard-ws --decide fs/read_file=ALLOW` decides one tool while pinning. `APPROVE` tools create a card in the `approve` terminal. Cards from wrapped servers appear in the same `approve` terminal. To undo: `node bin/guard.mjs mcp unwrap-config --config <client-mcp.json> --dir ~/guard-ws`. Details: [docs/MCP-QUICKSTART.md, section 13](docs/MCP-QUICKSTART.md#13-generic-mcp-gate-put-any-stdio-mcp-server-behind-the-guard).

## Owner tools

```sh
node bin/guard.mjs approve --dir ~/guard-ws --list          # the Broker's own cards; approve one by id, --batch ID,ID,... or -i
node bin/guard.mjs grant issue --dir ~/guard-ws --op git.push_commits --target 'git-commits:refs/heads/feature/*' --uses 5 --ttl 2h
node bin/guard.mjs journal policy --dir ~/guard-ws          # policy changes the Broker journaled
node bin/guard.mjs journal gate --dir ~/guard-ws            # verify the MCP gate and HTTP journal
node bin/guard.mjs kill-switch engage --dir ~/guard-ws --scope global --reason "stop"   # emergency stop on every entry
node bin/guard.mjs ifc status --dir ~/guard-ws              # information-flow labels held
```

The kill switch, secrets DLP and information-flow tracking are on by default. Other protections are opt-in ([defaults and entries](docs/WAVE2-ADOPTION.md#defaults-and-entries)). Releasing the kill switch: [docs/WAVE1-SAFETY.md](docs/WAVE1-SAFETY.md). If you upgrade an earlier workspace, see [compatibility](README.md#compatibility-and-protocol-identifiers).

Limits and first-run errors: [docs/LIMITATIONS.md](docs/LIMITATIONS.md), [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md). Earlier releases also shipped a separate Guard CLI package (`0.1.0-preview.4`); see [CHANGELOG.md](CHANGELOG.md).

## Next: Shadow-to-Enforce, Outbound DLP & Framework Recipes

Run `node examples/wave2-quickstart.mjs` for a short offline tour of Shadow -> Policy Draft -> CI Replay -> Enforce, outbound DLP blocking, and 3-second approval summaries.
For full CLI usage and client configs (Claude Desktop, Cursor, LangGraph, OpenAI Agents SDK), see [docs/WAVE2-ADOPTION.md](docs/WAVE2-ADOPTION.md) and [docs/recipes/README.md](docs/recipes/README.md).
