# Quickstart

This repository has two commands that are both called `guard`. They are different programs:

| | Where | What it is |
|---|---|---|
| **`node bin/guard.mjs`** (this repository, Linux) | a clone or an extracted release tarball of the Broker pack | the first-run command for the Broker pack and the MCP shell: a real Broker process, owner-signed cards, a local practice repository |
| **`./node_modules/.bin/guard`** (package `0.1.0-preview.4`, Linux, macOS, Windows) | the installed Guard CLI package | the local test harness with a simulated Broker, described in the second part of this page |

## Part 1: the guard command (Linux, Node.js 22.15 or newer)

Needs `git`, `ssh-keygen` and a C compiler (`cc`). No network, no account, no file to edit by hand.

```sh
node bin/guard.mjs init --dir ~/guard-ws     # owner key, signer files, Broker state, a signed charter, MCP config with pins, a client snippet
node bin/guard.mjs try  --dir ~/guard-ws     # card -> owner signature -> push to a local practice repository -> read-back -> journal check
node bin/guard.mjs doctor --dir ~/guard-ws   # PASS / WARN / FAIL with one next step each; never prints a key or a token
```

Then run `node bin/guard.mjs up --dir ~/guard-ws` (stop it with `guard down`) before you paste the client snippet from `~/guard-ws/client/` into your MCP client; `guard try` can be repeated. `guard init` uses the **light profile**: the owner's signature is required for every card, but a program running as the same OS user with a shell (your agent included) can read the Broker's files and any credential it holds. Before you add real GitHub or Slack credentials use the strict profile (`guard init --profile strict --broker-user NAME`, which prints the root steps and never runs them). Details: [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md).

Owner tools of release candidate `0.3.0-rc10.3` (all run with the workspace owner key, never by the agent):

```sh
node bin/guard.mjs approve --dir ~/guard-ws --list          # waiting cards; approve one by id, --batch ID,ID,... (up to 10, same kind, no high risk), or -i
node bin/guard.mjs grant issue --dir ~/guard-ws --op git.push_commits --target 'git-commits:refs/heads/feature/*' --uses 5 --ttl 2h   # --json prints the grant_id
node bin/guard.mjs journal policy --dir ~/guard-ws          # policy changes the Broker journaled (delegations, settings, grants)
git init --bare /abs/path/anchor.git                       # an anchor repository you own (or a witness daemon: --witness-socket)
node bin/guard.mjs harden --dir ~/guard-ws --git-anchor-bare /abs/path/anchor.git --apply   # strict Broker config with a required Tier 2 anchor
node bin/guard.mjs doctor --profile strict --dir ~/guard-ws # checks the active Broker config; FAIL until harden --apply
```

**Limit: policy is decided per tool, not per argument.** In the generic MCP gate (`guard mcp serve`), a level (`ALLOW`, `LOGGED`, `APPROVE`, `DENY`) applies to every call of a tool, whatever its arguments. For example, a memory server's add tool is either `ALLOW` or `APPROVE` as a whole: the gate cannot tell a work memory add from a non-work (personal) memory add, so either both run without a card or both need one. To treat them differently, run two memory servers with separate storage and register them as two upstreams with their own rules (for example `work-memory/*` set to `ALLOW` (except its delete tools, below) and `personal-memory/*` set to `APPROVE`). In that setup, set the delete tool(s) of `work-memory` (for example `delete_entities`, `delete_relations` and `delete_observations`) to `DENY` or `APPROVE`, not `ALLOW`: a rule `work-memory/*` set to `ALLOW` would let the agent delete work memory without a card, so list each delete tool with its own, more specific rule. The agent chooses which store to write to, so if a non-work (personal) memory add is sent to `work-memory`, Guard cannot stop it. Details: docs/MCP-QUICKSTART.md, section 13, and docs/LIMITATIONS.md. From 0.3.0-rc7 the gate also keeps a write ledger for memory servers, flags grant_id-shaped values, refuses credential-looking writes and marks every read as memory; see [docs/MEMORY-OPS.md](docs/MEMORY-OPS.md).

What each of them does, and its limits: README, "What's new in 0.3.0" and "Which part, and where each card is approved" (cards from an MCP client are approved with `node tools/guard-approve-mcp.mjs`, not `guard approve`). Pass `--dir` with a normal directory you can write (not under `/proc`, `/sys`, `/tmp`), short enough for the Broker socket path (107 bytes).

## Part 2: First operation with the Guard CLI package (JavaScript and TypeScript)

Use a **new, empty directory** with Node.js >=22 and npm. Download `ground-immune-guard-0.1.0-preview.4.tgz` from the GitHub release at `https://github.com/ORIMUSU/ground-immune-guard/releases/tag/v0.1.0-preview.4` and check its SHA-256 (`6bdc758c1059b2e530393e9f9a61706bbb097410ab88afb80adde55668e88168`, also in `SHA256SUMS`). There is no registry download or real credential setup in this guide.

On Windows, use preview.4 or later (preview.3 returns `GUARD_UNAVAILABLE` for every `protect` there) and run `.\node_modules\.bin\guard.cmd` in place of `./node_modules/.bin/guard`. Set `GUARD_DEBUG=1` to print the underlying error of an unexpected failure to stderr.

`npm init -y` is required: without a `package.json` in the current directory, npm installs into the nearest parent directory that has a `package.json` or `node_modules`, and `./node_modules/.bin/guard` is then missing. To use an existing project instead, run `npm install` from that project's root.

```sh
mkdir guard-quickstart && cd guard-quickstart
npm init -y
npm install --offline --ignore-scripts /path/to/ground-immune-guard-0.1.0-preview.4.tgz
./node_modules/.bin/guard init ./shadow
./node_modules/.bin/guard doctor ./shadow
./node_modules/.bin/guard protect ./shadow allowed
./node_modules/.bin/guard protect ./shadow denied
./node_modules/.bin/guard protect ./shadow unresolved
./node_modules/.bin/guard explain ./shadow
./node_modules/.bin/guard verify ./shadow
```

`init` defines one sample scope and defaults to SHADOW. All three decisions have no Broker execution in this mode, and `protect` exits 0 for every verdict (use `--fail-on-verdict` to get 3 for DENIED and 4 for UNRESOLVED). The CLI is intentionally a local test harness, not a generic GitHub credential setup tool. `doctor` reports `realCredentialReady: false`.

To see local simulated execution, use a separate evidence directory:

```sh
./node_modules/.bin/guard init ./blocking --limited
./node_modules/.bin/guard protect ./blocking allowed
./node_modules/.bin/guard protect ./blocking denied
./node_modules/.bin/guard protect ./blocking unresolved
./node_modules/.bin/guard verify ./blocking
```

The first operation succeeds once; the other two do not execute. Repeating the same allowed operation ID does not execute again (UNRESOLVED / DECISION_REUSED). Keep evidence between restarts; deleting evidence is not a retry strategy.

In LIMITED_BLOCKING, `guard protect` exits 0 for ADMITTED, 3 for DENIED and 4 for UNRESOLVED (2 for usage/configuration errors), so the `denied` and `unresolved` steps exit non-zero by design. `guard status` reports the most recent recorded decision and ends as `UNRESOLVED` after this sequence; see [docs/EXPLAIN.md](docs/EXPLAIN.md).

To see a post-admission change stopped by preview Broker binding, copy `examples/tamper-after-approval.mjs` from this repository into the same project and run `node tamper-after-approval.mjs`. This path requires LIMITED_BLOCKING; default SHADOW does not exercise it. The example is a preview Broker-bind demonstration, not a Full IMMUNE guarantee.

## Programmatic example

Copy `examples/first-operation.mjs` (in the repository, or `node_modules/@ground/immune-guard/examples/` after install) to the fresh project and run `node first-operation.mjs`. This defines an explicit scope, connects a local simulated Broker, exercises all three decisions, asserts exactly one execution, and prints a slim explanation. The same source is valid TypeScript: copy it as `first-operation.mts` and compile using your separately installed TypeScript compiler with `--strict --module NodeNext --target ES2022`. Run the emitted `.mjs`. The compiler is a development prerequisite, not a Guard runtime dependency.

`createDevelopment` is a trusted-host **NON_PRODUCTION** fixture. Never let an Agent set `approvedOperations`, replace the authority provider, or choose the executor. A deployed integration must authenticate the caller, derive its actor identity server-side, resolve policy/evidence independently and retain exact reviewed mutation data at the trusted Broker. See [Security Model](docs/SECURITY-MODEL.md) before connecting a real system.

A fresh installation test validates these commands offline for JS and emitted TS. Human completion time has not been measured.

## Discord Webhook pack (Linux)

Separate from the Guard package above. From a clone of this repository:

```sh
node examples/loopback-demo.mjs          # observe + enforce, throwaway Broker and mock receiver on 127.0.0.1
node examples/loopback-demo.mjs --ssh    # same, with a real ssh-keygen signature (tools/immune-approve.py)
```

Needs Linux, `git`, **Node.js 22.15 or newer** (the Broker needs `process.execve`; verified on 22.15.0, 22.23.5, 24.22.1, 24.23.0 and 26.14.0), Python 3, `cc` and `/usr/bin/ssh-keygen`; no sudo, no Discord account, no network. If the current path is too long for the Broker's Unix socket (107 bytes), the demo switches by itself to a short private directory (`$XDG_RUNTIME_DIR` or `$HOME/.cache`, never `/tmp`) and removes it at the end; `--workdir DIR` is only needed for a read-only checkout. If the demo stops, it prints the reason; every message is explained in [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md). Not supported: macOS and Windows for this pack (the Guard CLI above does run there). Expected end: `observe phase PASS; enforce phase PASS` / `ssh enforce phase PASS`. For the real setup (Broker and agent as separate OS users, a real Discord webhook; needs `sudo` once and a Discord server where you can manage webhooks) follow [docs/DISCORD-QUICKSTART.md](docs/DISCORD-QUICKSTART.md). To use it with OpenClaw, see the README section "Using it with OpenClaw" (unverified, with sources). Scope and limits are listed in the [README](README.md#what-is-verified-and-what-is-not).

## MCP shell (Linux)

For agents that speak MCP: `node bin/guard.mjs init` (Part 1 above) or `node examples/mcp-loopback-demo.mjs` (Node.js 22.15 or newer; no sudo, no network). Client configs and setup: [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md).
