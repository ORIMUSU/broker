# Troubleshooting (first-run problems)

Each entry: **symptom** (the real message) → **cause** → **fix** (copy-paste). Entries marked *(not run)* come from reading the code and documentation and have not been run on a real system; every other entry was run on Linux x86_64 (Debian, Node 24.22.1) with a throwaway Broker and a local mock receiver unless it says otherwise.

Nothing in this guide needs you to paste a Discord webhook URL anywhere except the 0600 `webhook-url` file. **Never post the URL, a screenshot of it, or a log that contains it in an issue or chat.** If it leaked, delete the webhook in Discord and create a new one.

## 0. Which path am I on?

| I want to… | Use | Needs |
|---|---|---|
| see verdicts (ADMITTED / DENIED / UNRESOLVED) on any OS | README "Try it: Guard CLI" | Node ≥ 22, npm |
| see the Discord Broker + approval flow on one Linux box, nothing sent anywhere | `node examples/loopback-demo.mjs` (`--ssh` for a real signature) | Linux, **Node ≥ 22.15**, Python 3, `cc`, `/usr/bin/ssh-keygen`, git |
| protect a real Discord webhook | `docs/DISCORD-QUICKSTART.md` | all of the above **plus sudo**, two OS users, a Discord server where you may manage webhooks |

## 1. Loopback demo (`examples/loopback-demo.mjs`)

**1.1 `demo failed: timeout waiting for …/.guard-demo/run/broker.ready`** *(any Broker start-up failure ends like this)*
The Broker died before it was ready. The demo prints the Broker's stderr (`Broker stderr: <code>`); look it up in this guide. Most common causes: 1.2 and 1.3. If the demo showed no stderr, run the Broker's checks by hand: `node --version` and `echo -n "$PWD/.guard-demo/run/broker.sock" | wc -c` (must be ≤ 107).

**1.2 Deep clone path — `Error: listen EINVAL: invalid argument …/run/broker.sock` (Broker stderr)**
A Unix socket path may be at most 107 bytes. Typical in CI, monorepos, `/mnt/c/Users/…` on WSL.
```sh
node examples/loopback-demo.mjs --workdir "$HOME/gd"          # short, not-yet-existing directory
node examples/loopback-demo.mjs --ssh --workdir "$HOME/gd"
```
The demo stops immediately with `demo cannot run: the Broker socket path would be N bytes (limit 107)`; the Broker itself says `BROKER_SOCKET: path too long`. A Broker without this check ends with `listen EINVAL: invalid argument …/run/broker.sock`.

**1.3 Node too old — `BROKER_NODE_TOO_OLD` or `demo cannot run: … process.execve` (seen on Node 20.20.2 and 22.14.0)**
The Broker re-executes itself with `process.execve`, which exists from Node v22.15.0 / v23.11.0. Tested: 22.15.0, 22.23.5, 24.22.1, 24.23.0, 26.14.0 pass; 20.20.2 and 22.14.0 fail. (The Guard CLI itself ran on Node 20 in the same test but declares `engines: node >=22`.)
```sh
node --version                      # need v22.15.0 or newer
# no root needed: official binary into your home
V=v22.23.5; curl -fsSLO https://nodejs.org/dist/$V/node-$V-linux-x64.tar.xz && mkdir -p ~/.local/node && tar -xJf node-$V-linux-x64.tar.xz -C ~/.local/node --strip-components=1
export PATH="$HOME/.local/node/bin:$PATH"; node --version
```
(Use `linux-arm64` on ARM.)

**1.4 `refusing: …/.guard-demo exists` (exit 2)**
A previous run was killed without a chance to clean up (for example `kill -9`; Ctrl-C and SIGTERM clean up) or you passed an existing `--workdir`.
```sh
rm -rf ./.guard-demo
pgrep -af 'guard-demo' || true        # after a `kill -9` of the demo a Broker + mock receiver can be left; stop them with pkill
pkill -f '/\.guard-demo/' || true     # only if the line above listed leftovers from your run
```

**1.5 `no C compiler named "cc" on PATH`** — no C compiler (a version without this check printed `demo failed: cc failed: undefined`).
```sh
sudo apt-get install -y build-essential     # Debian/Ubuntu;  Fedora: sudo dnf install gcc
```
**1.6 `demo --ssh`: `python3 not found on PATH`** (a version without this check printed `The "data" argument must be of type string … Received undefined`) — install Python 3 (`sudo apt-get install -y python3`). `/usr/bin/ssh-keygen` must also exist (`sudo apt-get install -y openssh-client`).

**1.7 `demo failed: EACCES: permission denied, mkdir '…/.guard-demo'`** — the checkout is read-only. `node examples/loopback-demo.mjs --workdir "$HOME/gd"`.

**1.8 `node demo.mjs` → `demo.mjs needs the installed npm package @ground/immune-guard`** (exit 2; without the check: `ERR_MODULE_NOT_FOUND: Cannot find package '@ground/immune-guard'`) — `demo.mjs` needs the npm package installed next to it; it is in neither the git checkout nor the npm tarball. To run it: in the directory that holds `demo.mjs`, `npm init -y` and `npm install --offline --ignore-scripts /path/to/ground-immune-guard-0.1.0-preview.4.tgz`, then `node demo.mjs`. For the Discord pack use `node examples/loopback-demo.mjs`; for the CLI follow README "Try it: Guard CLI".

**1.9 macOS / Windows *(not run)*** — the Discord pack is Linux-only (`SO_PEERCRED`, `/proc/self/limits`, `LD_PRELOAD` `.so`, `date -d`, `useradd`/`groupadd`, `/srv`). Not tested on a Mac. The Guard CLI path is documented as verified on macOS (README).

## 2. Guard CLI (tarball)

**2.1 `./node_modules/.bin/guard: No such file` / exit 127** — you skipped `npm init -y` and npm installed into a parent directory. Run the steps in a new empty directory after `npm init -y`.

**2.2 `UNRESOLVED: local configuration or evidence unavailable; no fallback execution.` (exit 2) on `guard init ./blocking --limited` the second time**
The directory already exists; the real cause is `EEXIST … config.json`, shown with `GUARD_DEBUG=1`. It is a usage error, not missing evidence. `protect` on a directory that was never initialised prints the same text.
```sh
GUARD_DEBUG=1 ./node_modules/.bin/guard init ./blocking --limited     # prints code EEXIST
./node_modules/.bin/guard init ./blocking2 --limited                  # use a new directory (do not delete evidence you want to keep)
```
**2.3 `guard --help` exits 2** — it prints usage; exit 2 is the "usage" code. **2.4 `guard doctor` / `status` show `UNRESOLVED`** — they report the most recent decision; after the README's `unresolved` example that is expected.

**2.5 `sha256sum -c SHA256SUMS`** — `SHA256SUMS` lists every file of this repository and nothing else, so a plain `sha256sum -c SHA256SUMS` passes in a clone or an extracted source tarball (exit 0). If it reports `FAILED`, a file was changed after checkout; if it reports a missing file, the copy is incomplete. Check a downloaded tarball against the SHA-256 published with its release. `release-manifest.json` in the repository records the digests of the `0.7.0-rc1` tarball and of the earlier Guard CLI tarballs. For an extracted or installed npm package, use `sha256sum -c SHA256SUMS.dist` instead: that list holds exactly the files the package ships, apart from the two checksum lists. (`--ignore-missing` is only for checking a subset, and it hides missing files, so do not use it for a full check.)

## 3. Real setup (docs/DISCORD-QUICKSTART.md)

**3.1 `install: invalid user ‘owner’` / `useradd: user 'agent' already exists` *(not run)*** — `owner` and `agent` are placeholders. `owner` = the OS user that will run the Broker (`id -un`); `agent` = a *different*, sudo-less user. Substitute before running step 2, and `export DA=/path/to/the/clone` (readable by both users, not writable by `agent`) — an empty `$DA` gives `cc: … /src/set-nondumpable.c: No such file`.

**3.2 Broker exits at start (rc 2, one line on stderr, never the URL) **

| stderr | cause | fix |
|---|---|---|
| `BROKER_CONFIG: mode must be 0600` | config readable by others | `chmod 600 ~/.guard-broker/guard-broker.json` |
| `BROKER_CONFIG_DIR: group/other bits set` | working dir not 0700 — **or you started the Broker from the wrong directory** (e.g. the repo) | `chmod 700 ~/.guard-broker && cd ~/.guard-broker` then start |
| `IDENTITY_TENANT_CONFLICT` | `tenant` in `mcp-gate/gate.json` and the tenant `identity` in `broker/guard-broker.json` gives the same agent differ | set them to the same tenant, or remove `tenant` from `gate.json` to use the Broker's |
| `BROKER_SAFETY_CONFIG_BAD: <field>` | `dlp`, `approval_ux`, `cumulative_budget`, `ifc` or `gate_safety` in `guard-broker.json` has an unknown field or an invalid value, or one `witness_path` is used twice | use only the fields listed under actuate and `gate_safety` in [WAVE2-ADOPTION.md](WAVE2-ADOPTION.md), and give each setting its own witness file |
| `SAFETY_CONFIG_CONFLICT` | `dlp`, `approval_ux` or `cumulative_budget` in `mcp-gate/gate.json` differs from `gate_safety` in `broker/guard-broker.json` | keep the setting in only one of the two files |
| `BROKER_CONFIG_UNKNOWN_KEY: <name>` | a top-level key in `guard-broker.json` that the Broker does not know (typo, or a key from another version) | fix or remove the key; the name is the only thing printed |
| `BROKER_CONFIG_MISPLACED_KEY: <name> …` | a Broker-level key (`prepare_rate`, `guard_host_uids`, …) inside `actuators[kind]`, where it had no effect | move it to the top level of `guard-broker.json` |
| `BROKER_CONFIG: ENOENT` | no `guard-broker.json` in the cwd | `cd ~/.guard-broker` first (paths are never passed on the command line) |
| `BROKER_DUMPABLE: … pass --preload` | no `--preload …/libset-nondumpable.so` | add `--preload "$HOME/.guard-broker/bin/libset-nondumpable.so"` |
| `BROKER_PRELOAD: need an absolute path` | relative path, or a path containing `..` / `//` | use `"$HOME/…"`, not `../…` |
| `BROKER_SOCKET: need an absolute --socket path` | same for `--socket` | absolute, normalised path |
| `BROKER_SOCKET: path too long (N bytes; the Unix-socket limit is 107)` | `--socket` path longer than 107 bytes (deep clone path) | a shorter path, e.g. `/srv/guard-run/broker.sock` |
| `BROKER_ALREADY_RUNNING: another Broker (pid N) holds ./guard-broker.lock …` | a Broker is already running in this state directory | `pgrep -af guard-broker.mjs`; stop it (SIGTERM) and start again. The new one refuses by design; the old one is untouched |
| `BROKER_ALREADY_RUNNING: a Broker is already listening on <socket>` | another Broker (other state dir) answers on that socket path | use another `--socket`, or stop the other Broker. A socket nobody listens on (after `kill -9`) is removed automatically |
| `BROKER_SOCKET: <path> exists and is not a socket; refusing to remove it` | `--socket` points at a regular file | choose a socket path; nothing is deleted for you |
| `BROKER_LOCK: ./guard-broker.lock is unreadable …` | lock file is damaged (e.g. truncated) and not provably stale | confirm with `pgrep -af guard-broker.mjs` that none runs, then `rm ~/.guard-broker/guard-broker.lock` |
| `BROKER_SOCKET_DIR: ENOENT` | socket directory missing | step 2 `install -d … /srv/guard-run` |
| `BROKER_READY_FILE_DIR: group/other writable` | `/srv/guard-run` is 0775/0777 | `sudo chmod 2750 /srv/guard-run` |
| `BROKER_KEY_PATH_ARGV_REMOVED` | you passed `--config` / `--evidence-key-path` | remove the flag; the Broker reads `./guard-broker.json` |
| `EVIDENCE_KEY_BAD_LENGTH` | key file is not exactly 32 bytes | `head -c 32 /dev/urandom > ~/.guard-broker/evidence-hmac.key; chmod 600 …` |
| `BROKER_WEBHOOK: WEBHOOK_TRIAL_EXPIRES_REQUIRED` | `webhook.trial_expires_at` missing | add an ISO-8601 time within the key's validity |
| `BROKER_WEBHOOK: WEBHOOK_TEST_FLAG_REQUIRED` | `webhook.test_loopback_only` missing (no default) | `false` for real Discord, `true` only for the mock receiver |
| `BROKER_WEBHOOK: WEBHOOK_URL_NOT_DISCORD` | a `127.0.0.1` URL with `test_loopback_only:false` | real Discord URL, or set `true` for a local mock |
| `BROKER_WEBHOOK: WEBHOOK_URL_BAD` | URL file is not exactly one `https://discord.com/api/webhooks/<id>/<token>` line: CRLF, a leading blank line, `discordapp.com` / `canary.discord.com` host, trailing text, or a URL with a different shape | recreate the file: `umask 077; cat > ~/.guard-broker/webhook-url` (paste, Enter, Ctrl-D) |
| `BROKER_WEBHOOK: WEBHOOK_TEST_TARGET_NOT_LOOPBACK` | `test_loopback_only:true` (test mode accepts only `http://127.0.0.1`/loopback URLs) together with a real `https://discord.com/…` URL; typically a demo config was copied | set `webhook.test_loopback_only` to `false` for real Discord and restart the Broker |
| `BROKER_WEBHOOK: WEBHOOK_SECRET_BAD_PERMS` | `webhook-url` mode not 0600/0400 | `chmod 600 ~/.guard-broker/webhook-url` |
| `BROKER_WEBHOOK: WEBHOOK_CONFIG_UNKNOWN_FIELD` / `WEBHOOK_MODE_BAD` / `WEBHOOK_OBSERVE_UNTIL_BAD` | typo inside `webhook` / mode not `observe`\|`enforce` / `observe_until` not ISO-8601 | fix the field (see the field table in step 5) |

**3.3 Broker starts, but `health` says `{"ok":false,"error":"PEER_NOT_ALLOWED"}`**
`allowed_uids` does not contain the uid of the user running the command. Causes: typo in the key name (an unknown *top-level* key such as `allowed_uid` now refuses the Broker's start with `BROKER_CONFIG_UNKNOWN_KEY`; with an older Broker it was silently ignored), values as strings (`["1001"]`), the wrong uid, or you ran `health` as `owner` (health is an *agent-side* call). Fix: `id -u agent` → integer in `allowed_uids` → restart the Broker → run `health` **as `agent`**. As owner, read the ready file instead: `cat /srv/guard-run/broker.ready`.

**3.4 I changed the config / restarted, but behaviour did not change (still `OBSERVED`)** — the Broker reads its config once at start; there is no reload, so restart it (SIGTERM, then start again). A second Broker could once be started next to the first: it silently removed the first one's socket and ready file, the old process kept running unreachable (still holding the key and webhook URL) and stopping it later deleted the new Broker's socket. Now a second Broker in the same state directory or on a live socket exits with `BROKER_ALREADY_RUNNING` (exit 2) and touches nothing; stale lock/socket files left by a killed Broker are cleaned up on the next start. If you start the Broker from your own script, run it in the foreground with `exec node …` (or let systemd run it) and stop it with SIGTERM. Check that exactly one is running and what it was started with:
```sh
pgrep -af 'guard-broker.mjs'                     # exactly one line expected
pkill -TERM -f 'guard-broker.mjs --socket /srv/guard-run/broker.sock'; sleep 1   # clean stop removes the socket, ready file and lock
cat /srv/guard-run/broker.ready                  # after the new start: webhook.mode must show what you expect
```
**Scripts that background the Broker:** `( cd DIR && node … & echo $! )` prints the PID of the subshell, **not** of node; a `trap 'kill $PID'` then leaves the Broker running, still holding the webhook URL. Use `( cd DIR && exec node … ) & PID=$!`. (This is how a Broker stayed alive for minutes after a test script in this review had finished. The demo `examples/loopback-demo.mjs` starts the Broker directly and is not affected.)
**3.5 Nothing is posted after approval, decision `OBSERVED`** — expected while `observe_until` is in the future (or `mode` is `observe`). Remove `observe_until` (or wait) and restart the Broker. (`examples/discord-agent-ssh.mjs` prints `OBSERVED` and a note and exits 0.)

**3.6 Send fails: `DENY` with reason `SINK_FAILED`**
For a typed Broker operation, the `SINK_FAILED` result can carry `detail` with the Broker's reason code (for example `KILL_SWITCH_ACTIVE`). If it also carries `not_sent: true`, the Broker proved that nothing was sent and the MCP shell reports the call as `refused`. Otherwise the shell treats the outcome as unknown.

The decision is `DENY` with `reasons: ["SINK_FAILED"]` (unchanged). For these Webhook failures the result also carries a **`detail`** field naming the operational cause (a fixed allow-list; never a URL, token, body or count). The full record is in the Broker's journal (`~/.guard-broker/webhook-journal.jsonl`, no URL inside).
```sh
python3 -c "import json;[print({k:j.get(k) for k in ('type','outcome','code','http_status','tries')}) for j in map(json.loads,open('$HOME/.guard-broker/webhook-journal.jsonl'))]"
```
| HTTP status from Discord | journal `outcome` / `code` | `detail` the agent sees | meaning and what to do |
|---|---|---|---|
| 404 | `NOT_SENT` / `WEBHOOK_GONE`  | `WEBHOOK_GONE` | webhook deleted, or URL wrong/truncated/placeholder. Nothing was posted, never retried. Create a new webhook, rewrite `webhook-url`, restart the Broker |
| other 4xx (incl. 400, 401, 403) | `NOT_SENT` / `WEBHOOK_REJECTED` *(not run)* | `WEBHOOK_REJECTED` | Discord refused the message (e.g. 400 bad payload). Not retried. See the journal's `http_status` |
| 429 | retried (up to `max_tries`); then `NOT_SENT` / `WEBHOOK_RATE_LIMITED` *(not run)* | `WEBHOOK_RATE_LIMITED` | wait and send again; nothing was processed by Discord |
| connect failure (no HTTP status) | `NOT_SENT` / `WEBHOOK_CONNECT_FAILED` *(not run)* | `WEBHOOK_CONNECT_FAILED` | nothing left the machine (DNS/firewall/proxy); retried up to `max_tries` |
| 5xx, timeout (5 s), disconnect after sending | `UNKNOWN_DELIVERY` / `WEBHOOK_5XX`, `WEBHOOK_TIMEOUT`, `WEBHOOK_DISCONNECT` *(not run)* | decision **`UNKNOWN_DELIVERY`** (not `DENY`; no `detail`) | **may or may not have been posted**; never retried, and the agent-side sink then refuses later sends with `WEBHOOK_CHANNEL_DOWN` until that Guard process is restarted. Look in the channel, then resolve by hand (step 10) |
| — (agent-side latch after an `UNKNOWN_DELIVERY` or a lost Broker connection during a send) | — | `WEBHOOK_CHANNEL_DOWN` *(not run)* | nothing was sent; resolve the unknown delivery, then restart the Guard process |
| — (Broker-side, before any request) | `NOT_SENT` / `WEBHOOK_TRIAL_EXPIRED` | `WEBHOOK_TRIAL_EXPIRED` | past `trial_expires_at`; set a new date and restart |
| — | `NOT_SENT` / `WEBHOOK_CONTENT_TOO_LONG` | `WEBHOOK_CONTENT_TOO_LONG` | text over 2000 characters; shorten (no splitting) |
Only the 404 row was run (against the mock receiver); the rows marked *(not run)* come from reading `src/webhook-broker.mjs` and the allow-list in `src/guard.mjs`. `detail` appears only for the codes in the table; anything else leaves it out.

Fix for the 404 case: create a new webhook in Discord, rewrite `webhook-url` (see 3.2, `WEBHOOK_URL_BAD`), restart the Broker. The Guard never retries a `WEBHOOK_GONE`.

**3.7 Everything started fine, then sends stop after a while *(not run)*** — `trial_expires_at` in the sample file (`2026-12-18…`) and the approver key's `valid-before` (14 days) are fixed dates. The Broker accepts a date in the past or a date-only value at start without a warning; sends are then refused. Put a date you intend (`date -d '+14 days' -Iseconds`) in both places.

**3.8 `agent` cannot read `broker.ready`** — correct: it is 0600 (owner only). The agent only needs the socket.

**3.9 `ssh-keygen -Y sign` asks for a passphrase and there is no terminal *(not run)*** — `immune-approve.py sign` runs `ssh-keygen` for you; run it in a real terminal (the passphrase prompt is on the TTY). The loopback `--ssh` demo uses a throwaway key without passphrase.

**3.10 macOS `date: illegal option -- d` in step 4 *(not run)*** — BSD `date`; and the whole two-user setup is Linux-only (see 1.9).

## 4. Using this with OpenClaw (or another agent framework)

**The repository ships no OpenClaw adapter; the README now has a section "Using it with OpenClaw" with only what OpenClaw's own documentation confirms (each point with its URL) and an explicit "not verified in a real environment" notice.** Short version: the Discord channel of OpenClaw uses a bot token, not a webhook, so Guard (which protects a webhook URL) does not cover it; the built-in `message` tool can send on its own, so it must be denied (`tools.deny`, deny wins) and replaced by one custom tool (plugin `api.registerTool` or a stdio MCP server in `mcp.servers`) that calls `guard.call(session,'http_send',{to,text})`; the Gateway must run as an OS user that cannot read the Broker's files. Unknown: whether OpenClaw's automatic channel replies can be gated, and whether denying `message` closes every other send path. Run your tool against the mock receiver (`test_loopback_only:true`) first.

## 5. What to include when you report a problem

`node --version`, `uname -sm`, the **exact** first error line, whether you used the loopback demo or the real setup, and the output of `GUARD_DEBUG=1 <same command>` for the CLI. Do not include webhook URLs, key files or the `.guard-broker` directory.

## MCP shell (`bin/guard-mcp.mjs`)

- `guard-mcp` exits with `2` and prints one code line: run `node bin/guard-mcp.mjs --explain <CODE>` for the cause and the next step. The full table is in [MCP-QUICKSTART.md, section 8](MCP-QUICKSTART.md#8-errors-and-fixes).
- `WIRING_PATH_UNTRUSTED` from `guard pin s4-tree ...`: the tree is not root-owned. That is expected in your own clone; see [MCP-QUICKSTART.md, section 5](MCP-QUICKSTART.md#5-pin-the-s4-tree).
- To check that the shell works at all on this machine, run `node examples/mcp-loopback-demo.mjs` (no setup, no network).
