# Quickstart: put ORIMUSU Broker in front of a Discord webhook (delegated path)

For one developer, one Discord channel, one Linux machine. Every send goes through the Broker's **actuate** operation with a registered delegation. The agent holds **no webhook URL and no key**. A send needs the **owner's approval and signature**; the Broker verifies that same statement before it posts.

Every command, path, flag, field and return value below was read from the code in this repository (`tools/guard-broker.mjs`, `src/webhook-broker.mjs`, `src/delegated-sink.mjs`, `src/actuators/discord-post.mjs`, `tools/guard-webhook-owner.mjs`, `tools/immune-approve.py`, `src/cli/guard-delegation-cli.mjs`).

**Time and what you need, honestly.** Step 1 (the loopback demo) takes about 2 minutes and posts nothing to Discord. Steps 2–11 are the real setup; nobody has timed them for a first-time user, and they are more than 15 minutes if you start from scratch: they need **sudo** (step 2 creates a second OS user), a Discord server where you have *Manage Webhooks*, a delegation to write, a few files and a config, and a change to your own agent's send tool (step 8). **This document does not send to a real Discord webhook.** The verified send is the loopback demo in step 1. The real-Discord procedure (step 11) stops before any post. If anything fails, see [TROUBLESHOOTING.md](TROUBLESHOOTING.md).

## What this is, and the only supported setup

An agent that can post to Discord holds a send tool. Here the agent calls the Guard; the Guard asks a **Broker** (a separate process) to do two things the agent must not do itself: compute the evidence HMACs and post to the webhook. The Broker admits the post only when:

1. a **delegation** in the Broker's own store allows that agent, that operation (`discord.post`), and that destination,
2. the request carries the **owner's approval and signature** over the Guard card for exactly that target and body.

**Supported and measured: one Linux machine, two OS users, Discord Webhook.** The Broker runs as `owner`; the agent runs as a different, sudo-less user `agent`. This is privilege separation by "a separate OS user the agent cannot read, or a separate machine" — and this procedure covers **only the first half: a separate OS user on a single machine.** A separate machine is not covered here. If your agent can run as `owner` (or become root), nothing below protects you.

Not covered here: Slack (the MCP shell's `slack_post` operation, see [MCP-QUICKSTART.md](MCP-QUICKSTART.md)), email, payments, other chat services, a separate Broker machine, production approver mode (`createSshVerifier({mode:'prod'})`, root-owned config).

## 0. Prerequisites

- Linux (the Broker uses `SO_PEERCRED` and `/proc`); not macOS or Windows. Tried on Debian with Python 3.13.5, gcc 14.2.
- **Node.js 22.15 or newer.** The Broker re-executes itself through `process.execve` (Node v22.15 / v23.11 and later). Tested: 22.15.0, 22.23.5, 24.22.1, 24.23.0, 26.14.0 work; 20.20.2 and 22.14.0 do not start the Broker (`BROKER_NODE_TOO_OLD`).
- `git`, `node`, `python3`, a C compiler (`cc`), `/usr/bin/ssh-keygen` (OpenSSH). No `npm install`; there are no dependencies.
- **Placeholders you must replace in every command:** `owner` = the OS user that will run the Broker (`id -un`); `agent` = a different, sudo-less user (step 2 creates it); `$DA` = the repository root, e.g. `export DA=$HOME/ground-immune-guard`. Paths in the Broker's arguments must be absolute, normalised (no `..`) and, for the socket, at most 107 bytes.
- sudo, **once**, for step 2. Nothing after that needs it, and the agent never needs it.
- A Discord server where you can create a webhook (needed only when you later go past step 11; not needed for step 1).

Get this repository onto the machine so both users can read it (referred to as `$DA`, i.e. the repository root; keep it root- or owner-owned and not writable by `agent`).

## 1. Try the whole flow first (2 min, no sudo, no Discord)

```sh
cd "$DA" && node examples/loopback-demo.mjs
# if "$DA" is read-only for you (e.g. root-owned), give it a writable, not-yet-existing directory instead:
node "$DA/examples/loopback-demo.mjs" --workdir "$HOME/guard-demo"        # removed again when the demo ends
```

This builds the two tiny C helpers in a throwaway directory, starts a Broker against a local mock receiver on `127.0.0.1` (dummy webhook URL; nothing leaves the machine), **registers a `discord.post` delegation**, and runs [`examples/discord-agent-sample.mjs`](../examples/discord-agent-sample.mjs) twice, through **actuate**. It runs as **one** OS user, so it shows the Guard/Broker/delegation flow, not the user separation. After each phase it prints `actuate_pending` (cards / attempts / warnings) and the types in `actuator-journal.jsonl`. Expected end of output: `observe phase PASS; enforce phase PASS`. The states it prints:

| state | what the sample prints | meaning |
|---|---|---|
| `2-pending` | `decision: APPROVE`, `nonce` | a card; nothing has been sent |
| `1-observed` | `decision: OBSERVED`, `sent:false` | observe mode: approved, recorded, **not posted** |
| `3-executed` | `decision: EXECUTED`, `message_id` | posted (the `message_id` is Discord's, via `?wait=true`; here the mock's) |
| `4a-rejected` / `4b-after-restart` | `REJECTED`, then `DENY` + `DENIED_CONTENT_RESUBMITTED` | the owner rejected a draft; after the agent restarted, the same text is still blocked |

The unattended sample signs the card with a throwaway key in the work directory so the demo can run without a TTY. The real approval is step 9. To see the same flow with a **real SSH signature** (the real `tools/immune-approve.py sign` fed through a pipe, no TTY needed), run `node examples/loopback-demo.mjs --ssh [--workdir DIR]`: it prints the English approval screen to standard output and ends with `EXECUTED` and a `message_id` (enforce phase only). `reasons: ["ABOVE_RECIPIENT_CEILING"]` on the demo card is the intended policy trigger: an external/partner recipient exceeds the auto-allow ceiling, so Guard pauses for explicit human approval rather than sending automatically.

## 2. One-time root preparation (once, with sudo)

```sh
sudo useradd --create-home --shell /bin/bash agent      # NOT in sudo/wheel
sudo groupadd guardsock && sudo usermod -aG guardsock agent
sudo install -d -o owner -g guardsock -m 2750 /srv/guard-run            # socket + ready file
sudo install -d -o owner -g guardsock -m 2750 /srv/guard-run/approver   # public side of the approver key
```

`owner` is your normal user. `/srv/guard-run` must be owned by `owner` (or root) and not group/other-writable — the Broker checks this at start. `guardsock` can only enter and read it.

## 3. Owner's workdir (as `owner`, no sudo)

```sh
umask 077
mkdir -p ~/.guard-broker/bin ~/.guard-broker/sig && chmod 700 ~/.guard-broker ~/.guard-broker/sig
head -c 32 /dev/urandom > ~/.guard-broker/evidence-hmac.key && chmod 600 ~/.guard-broker/evidence-hmac.key
cc -shared -fPIC -o ~/.guard-broker/bin/libset-nondumpable.so "$DA/src/set-nondumpable.c"
cc -O2           -o ~/.guard-broker/bin/broker-peercred       "$DA/src/broker-peercred.c"
chmod 755 ~/.guard-broker/bin/*
```

| path | mode | holds |
|---|---|---|
| `~/.guard-broker/` | 0700, owner | the Broker's working directory (its cwd) |
| `guard-broker.json` | **0600**, ≤ 4 KiB | config (step 5) |
| `evidence-hmac.key` | 0600, exactly 32 bytes | evidence key K; never leaves the Broker |
| `webhook-url` | 0600 (0400 also accepted), 1–512 bytes | the Discord webhook URL, one line |
| `delegations.json` | 0600 | the delegation store (step 6) |
| `sig/` | 0700, owner | scratch dir for `ssh-keygen -Y verify` (`approval.sig_dir`) |
| `actuator-journal.jsonl` | 0600 | created by the Broker: actuate journal, HMAC-chained |
| `webhook-journal.jsonl` | 0600 | created by the Broker: write-ahead send log, HMAC-chained |

The Broker also requires every ancestor directory of the key and URL files to be owned by root or by itself and not group/other-writable (a normal `/home/owner` is). **Paths are never passed on the command line or in the environment** (they would be readable from `/proc/<pid>/cmdline`): the Broker reads `./guard-broker.json` from its cwd, and that file names the key and URL files. There is deliberately no flag for them: `--config` / `--evidence-key-path` are refused, any other unknown flag is rejected by the argument parser, and the Broker also refuses to start if the old environment routes for the key path are set.

## 4. Webhook URL and a trial approver key

**The webhook URL is a secret.** Anyone who has it can post to your channel as the webhook. Creating one needs the *Manage Webhooks* permission on the server (ask an admin if *Integrations* is missing). Keep it only in the 0600 file below; never in chat, issues, screenshots, shell history or logs. If it leaks, delete the webhook in Discord (step 12) and make a new one.

In Discord: *Edit Channel → Integrations → Webhooks → New Webhook*, copy the URL. Do not paste it into chat or any other file. **You may write the URL into the file now; do not post with it in this document (see step 11).**

```sh
umask 077; cat > ~/.guard-broker/webhook-url     # paste, Enter, Ctrl-D
chmod 600 ~/.guard-broker/webhook-url
```

Messages appear with the author name `Guard ref <12 hex>`; `@everyone`/mentions are never sent (`allowed_mentions:{parse:[]}`). Only `https` Discord hosts are accepted in production configs.

Then a trial-only approver key, valid 14 days, usable only in the test namespace `immune-guard-test-v1` with principal `test-approver@orimusu`:

```sh
umask 077; mkdir -p ~/.guard-approver/screens && chmod 700 ~/.guard-approver ~/.guard-approver/screens
ssh-keygen -t ed25519 -C "guard-trial-$(date +%Y%m%d)" -f ~/.guard-approver/trial_ed25519      # set a passphrase
printf 'test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="%s",valid-before="%s" %s\n' \
  "$(date +%Y%m%d)" "$(date -d '+14 days' +%Y%m%d)" "$(cut -d' ' -f1,2 ~/.guard-approver/trial_ed25519.pub)" > /srv/guard-run/approver/allowed_signers
ssh-keygen -k -f /srv/guard-run/approver/krl
chmod 640 /srv/guard-run/approver/allowed_signers /srv/guard-run/approver/krl
```

## 5. Config: `~/.guard-broker/guard-broker.json` (0600)

Start from [`examples/guard-broker.json.example`](../examples/guard-broker.json.example) (plain JSON, no comments; it parses as shipped but its paths, uid and dates are **samples you must replace**). The example already names the delegation store, the `agents` table, the `discord.post` actuator, and the test-mode approver.

> **`webhook.test_loopback_only` must be `false` for a real Discord webhook, and it has no default.** The loopback demo and mock receivers need `true`; copying a demo config keeps `true`, and the Broker then refuses a Discord URL (`WEBHOOK_TEST_TARGET_NOT_LOOPBACK`). With `false`, only `https://discord.com/api/webhooks/<id>/<token>` URLs are accepted. `trial_expires_at` and `observe_until` in the example are fixed dates: replace them (an expired date is accepted at start but sends are then refused).

| field | required | meaning |
|---|---|---|
| `evidence_key_path` | yes | absolute, normalised path of the 32-byte key file |
| `allowed_uids` | no (default `[]`) | integer uids allowed to use **KEYED** operations: the agent's uid (`id -u agent`). Non-integer entries are dropped silently. Empty ⇒ every keyed operation is refused |
| `webhook.dest_id` | yes | the destination id the agent names, e.g. `discord:trial` |
| `webhook.url_path` | yes | absolute path of the URL file |
| `webhook.mode` | yes | `observe` or `enforce` |
| `webhook.observe_until` | no | ISO-8601 time. Before it, the effective mode is **observe even if `mode` is `enforce`**; after it, `enforce` takes over by itself |
| `webhook.trial_expires_at` | **yes** | ISO-8601 time. After it the Broker refuses to send (`WEBHOOK_TRIAL_EXPIRED`). Use the same day as the key's `valid-before` |
| `webhook.test_loopback_only` | **yes**, no default | `false` for real Discord; `true` only for tests: then only `http://127.0.0.1` is accepted |
| `delegations_path` | yes (for actuate) | absolute, normalised path of `delegations.json` |
| `agents` | yes (for actuate) | `{"agent:a1":[<uid of agent>]}`. Do not put the Broker uid or a Guard-host uid here |
| `actuators` | yes (for actuate) | `{"discord.post":{}}` — `discord.post` uses the webhook above; the URL never leaves the Broker |
| `approval` | yes (for actuate) | `{mode:'test', allowed_signers, krl, sig_dir}` — the Broker uses the same verifier as the Guard to check the owner's signature |
| `logged_push_uids` | no (default `[]`) | integer uids (for example the uid that runs `guard-mcp`) whose `git.push` without an owner-signed statement may take the logged path of [MCP-QUICKSTART.md](MCP-QUICKSTART.md) section 9. It grants nothing else. A malformed list stops the Broker (`BROKER_ACTUATORS: LOGGED_PUSH_UIDS_BAD`) |

- **There is no `owner_uid` field.** The owner is implicit: the OS user that runs the Broker. An unknown *top-level* key refuses the start (`BROKER_CONFIG_UNKNOWN_KEY: <name>`, exit 2; earlier versions ignored it without a warning), and so does a Broker-level key placed inside `actuators[kind]` (`BROKER_CONFIG_MISPLACED_KEY`); unknown keys inside `webhook` are refused too (`WEBHOOK_CONFIG_UNKNOWN_FIELD`). Unknown keys inside `approval` or an actuator's own section are still not checked.
- For the real-Discord procedure in step 11, keep `mode` as `observe` (or put a date a week out in `observe_until`) so even an accidental approval would not post.
- Any configuration error makes the Broker exit with code 2 and print a code only (never the URL).

## 6. Create and register the delegation

Copy [`examples/delegations.discord-trial.json.example`](../examples/delegations.discord-trial.json.example) to `~/.guard-broker/delegations.json`. Replace `expires_at` with a future time that has an explicit timezone offset, and keep `approval` as `"pre"` (the owner's approval is the Guard card; the Broker verifies that card as the proof). `agent` must be the same id the sink will name (the examples use `agent:a1`). `agents` in the config must list the **OS uid** of the `agent` user for that id.

```sh
umask 077
cp "$DA/examples/delegations.discord-trial.json.example" ~/.guard-broker/delegations.json
chmod 600 ~/.guard-broker/delegations.json
# edit expires_at, then:
node "$DA/bin/guard.mjs" delegation sha ~/.guard-broker/delegations.json
# prints one 64-hex id; the agent names this as DELEGATION_SHA. The Broker looks up the record itself.
```

A malformed record is refused (`DELEGATION_MALFORMED`). The agent cannot supply the record in the request.

## 7. Start the Broker (as `owner`) and check readiness

Run exactly **one** Broker per socket path. Before restarting after a config change, stop the old one (`pgrep -af guard-broker.mjs`, then `pkill -TERM -f 'guard-broker.mjs --socket /srv/guard-run/broker.sock'`; a clean stop removes `broker.ready`, `broker.sock` and the lock); a second Broker in the same state directory or on a live socket now refuses to start (`BROKER_ALREADY_RUNNING`, exit 2) and leaves the first untouched; a lock or socket left by a killed Broker is cleaned up on the next start. The Broker reads its config only at start (no reload), so restart it after every change. If you background it from your own script, use `( cd DIR && exec node … ) & PID=$!`: `$!` of `( cd DIR && node … & )` is the subshell, not node. A start-up failure prints one line with a code (never the URL); every code is explained in [TROUBLESHOOTING.md](TROUBLESHOOTING.md#3-real-setup-docsdiscord-quickstartmd).

```sh
cd ~/.guard-broker && exec node "$DA/tools/guard-broker.mjs" \
  --socket /srv/guard-run/broker.sock --socket-mode 0660 --serve-guard \
  --preload   "$HOME/.guard-broker/bin/libset-nondumpable.so" \
  --peercred-helper "$HOME/.guard-broker/bin/broker-peercred" \
  --ready-file /srv/guard-run/broker.ready
```

`systemctl --user` works too (`WorkingDirectory=%h/.guard-broker`, same `ExecStart`).

- `/srv/guard-run/broker.ready` appears only after the socket is accepting; it is removed at start-up and at stop. **Its mode is 0600**. So `agent` can see that it exists but **cannot read it**; the owner can read it:
  `cat /srv/guard-run/broker.ready` → JSON with `ready`, `pid`, `socket`, `key_id`, `socket_mode`, `webhook` (`dest_id`, `mode`, `configured_mode`, `observe_until`, `trial_expires_at`, `test_loopback_only`, `url_k`, `ready`, `refusal`) and `at`. No URL, no key.
- For the agent, readiness is: the file exists, then `createDiscordWebhookSink(...)` succeeds. It throws `WEBHOOK_NOT_READY` otherwise.
- **`health` is an agent-side (KEYED) operation.** `node "$DA/tools/guard-webhook-owner.mjs" --socket /srv/guard-run/broker.sock health` works only for a uid in `allowed_uids` (the agent). It returns one JSON line: `ok`, `dest_id`, `mode`, `configured_mode`, `observe_until`, `trial_expires_at`, `test_loopback_only`, `url_k` (a 16-hex HMAC of the URL, not the URL), `ready`, `refusal`. As `owner` — not in `allowed_uids` — it answers `PEER_NOT_ALLOWED`; read the ready file instead. The **OWNER-only** operations are `unknown`, `resolve`, `verify-screen` and `actuate-pending` (peer uid must equal the Broker's uid).

## 8. Agent side (as `agent`, no secrets)

Wire your send tool as in [`examples/discord-agent-sample.mjs`](../examples/discord-agent-sample.mjs): build one **delegated** sink and one Guard at start-up, then make the tool call `guard.call(session,'http_send',{to:'discord:trial', text})`. Replace the demo parts. The sink must name the delegation id from step 6 and the agent id; it never sees the webhook URL.

```js
process.env.IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET = '/srv/guard-run/broker.sock';
const sink = createDiscordWebhookSink({
  destId: 'discord:trial',
  delegationSha: process.env.DELEGATION_SHA,   // 64 hex from guard delegation sha
  agent: 'agent:a1'
});
const verifier = createSshVerifier({mode:'test', allowedSigners:'/srv/guard-run/approver/allowed_signers', krl:'/srv/guard-run/approver/krl'});
// createGuard({ ..., verifier, mode:'test', sinks:sink, requireApprovalScreen:true, evidenceBrokerSocket:<same path> })
// Do not set testOnlyUndelegatedExits. If you do not write it, the old no-delegation exit is closed. A send needs the owner's approval and signature.
```

`createSshVerifier` writes each signature to a temporary file for `ssh-keygen -Y verify`. Without `sigDir` it uses the OS temp directory; if you avoid `/tmp`, pass `sigDir:'<a 0700 directory of the agent>'` (or set `TMPDIR`).

**A complete real-signature script is [`examples/discord-agent-ssh.mjs`](../examples/discord-agent-ssh.mjs)** (delegated, same sink options): it builds the verifier above, sends, writes the card's statement to `$APPROVE_DIR/stmt.txt` (a 0700 directory the owner can write into), and waits for `sign.out` / `sign.err`.

## 9. Owner approval and signature

Every send starts as a card (`decision: APPROVE`), whatever the body: the Broker target is judged as an outside partner with the lowest ceiling, so a `discord.post` is never `AUTO` (the card lists `ABOVE_RECIPIENT_CEILING` when the body is labelled above public). Nothing has been posted yet. The owner, on a separate screen, signs the statement bytes:

```sh
# Type discord:trial when asked. sign.out = screen text + signature, sign.err = screen_sha256=...; examples/discord-agent-ssh.mjs reads exactly these two files.
python3 "$DA/tools/immune-approve.py" sign "$APPROVE_DIR/stmt.txt" \
  --key ~/.guard-approver/trial_ed25519 --ns immune-guard-test-v1 \
  --record ~/.guard-approver/screens > "$APPROVE_DIR/sign.out" 2> "$APPROVE_DIR/sign.err"
```

- The host passes the signature and `{screenSha:'<hex>'}` to `guard.approve(nonce, signature, {screenSha})`. With `requireApprovalScreen:true`, an approval without `screenSha` is refused (`APPROVAL_SCREEN_RECORD_REQUIRED`) and the card stays.
- The same signed statement is what the Broker checks on actuate. An agent calling actuate directly, without that signature, is refused.
- Later, prove a stored record matches what evidence holds (evidence keeps only the keyed `approval-screen.screen_k`):
  `node "$DA/tools/guard-webhook-owner.mjs" --socket /srv/guard-run/broker.sock verify-screen <screen-….txt> <screen_k>` → `match:true`.

## 10. After a send: journal and actuate_pending

This check is what the loopback demo already prints. As `owner`, after an approved send (on the mock, or later on Discord):

```sh
node "$DA/tools/guard-webhook-owner.mjs" --socket /srv/guard-run/broker.sock actuate-pending
# JSON: ok, cards (pending owner cards), attempts (unresolved / unverified), warnings (ids only; never a body or URL)
# After a completed send, cards and warnings should be empty.
cat ~/.guard-broker/actuator-journal.jsonl
# HMAC-chained lines. A completed send has a begin and an end (and often a verify). No webhook URL, no message body.
```

To reject, call `guard.reject(nonce)` (the sample does this). The rejected text is remembered in the evidence rows. After the agent restarts from those rows (`createEvidence(rows)`, `startTask(..., {afterCrash:true})`), submitting the same content is refused non-overridably: `DENY` with `DENIED_CONTENT_RESUBMITTED`. Rejecting or withdrawing a card that is already executing returns `DENY ALREADY_EXECUTING`. **The evidence rows live in the host's memory unless you store them**; this tree ships no file store for them — persisting and reloading them across restarts is your host's job.

A 5xx, timeout or disconnect after the request was sent yields `UNKNOWN_DELIVERY`. It is not a DENY and is never retried automatically.

```sh
node "$DA/tools/guard-webhook-owner.mjs" --socket /srv/guard-run/broker.sock unknown        # as owner: attempt_id and ref
# find the message with author "Guard ref <ref>" in the channel, then:
node "$DA/tools/guard-webhook-owner.mjs" --socket /srv/guard-run/broker.sock resolve <attempt_id> delivered   # or not_delivered
```

Until you resolve it, the same text to the same destination is held (`UNKNOWN_PRIOR_SAME_BODY`); other text is not.

## 11. The same procedure for a real Discord webhook (do not send)

Steps 2–10 are the procedure. The only differences for a real webhook:

- `webhook.test_loopback_only` is `false`.
- `webhook.url_path` points at the 0600 file that holds the real `https://discord.com/api/webhooks/…` URL.
- Keep `webhook.mode` as `observe`, or set `observe_until` to a time still in the future, so an accidental approval is recorded and **not posted**.
- Do not run `guard.approve` against a live destination in this procedure. Do not switch to `enforce` yet.

You may start the Broker and confirm the ready file, register the delegation, and wire the agent. The verified post is still step 1 (the loopback mock). A first live post is a later decision, not part of this document.

## 12. Stop

Delete the webhook in Discord (later sends stop with `WEBHOOK_GONE`), `shred`/`rm ~/.guard-broker/webhook-url`, remove the `allowed_signers` line (or add the key to the krl), stop the Broker (it removes the ready file and socket). Keep the evidence, `actuator-journal.jsonl` and `webhook-journal.jsonl` for audit.

## Known limits (short, honest)

- **O0 — over-refusal after a restart.** After the agent restarts and has lost the original incoming messages, a send can be refused (visible, with a reason, never silent) when numbers in it — a 2-digit quantity/date from a counterparty's mail, or a new 7-digit id — coincide by chance with fragments of confidential numbers. Measured on synthetic data, n=16 per cell: about 12/128 (mail numbers) and 4/128 (new id). Same host without restart, or text without digits: 0. We disclose rather than loosen the check.
- **Approval-screen record trust.** The `--record` file is written by the owner's own tool and compared by hash. It shows the bytes that tool printed; it does not prove what a human actually looked at or that the terminal showed them faithfully.
- **2000-character limit.** A message over 2000 characters (or the byte equivalent) is refused by the Broker (`WEBHOOK_CONTENT_TOO_LONG`). There is no splitting. Files/attachments are not supported (`WEBHOOK_FILES_UNSUPPORTED`).
- **`UNKNOWN_DELIVERY` hold.** On 5xx/timeout/disconnect the send state is unknown; the same body stays held until the owner resolves it by hand.
- Evidence rows are in memory (step 10). The approval-screen UI is English; statement bodies and file contents are shown as-is, including any Japanese in the message itself. The trial verifier is test mode only.

## Notes

- Ready-file mode is **0600** (the Broker's header comment says 0644; the actual mode is 0600 because the Broker sets a restrictive umask). Verified with `stat`.
- `health` is KEYED/agent-side and returns the full object above; `OWNER_ONLY` applies to `unknown`, `resolve`, `verify-screen`, and `actuate-pending`.
- There is no `owner_uid` config field: the owner is the Broker's own OS user. Unknown top-level config keys are ignored silently, so a typo does not raise an error.

## Existing tests only: `testOnlyUndelegatedExits`

This flag is **not part of the setup above**. It exists so in-tree tests (for example `test/characterization.test.mjs` and `test/guard-file-hook.test.mjs`) can still exercise the old no-delegation sinks. If you do not write it, that exit is closed. Opening it requires an explicit `testOnlyUndelegatedExits:true` at Guard construction (test mode only); a startup warning is printed. A send still needs the owner's approval and signature. Do not set the flag in an agent you run yourself. No environment variable and no test runner turns it on by itself.
