# Strict Deployment Kits (Docker & systemd)

> **Reference examples.** The Docker and systemd kits under `deploy/` have not been run under Docker or systemd, and no operation with two real OS users has been verified. What was verified is listed in section 5.

These kits run the HTTP surface (`guard http-serve`) as a dedicated service user and let an agent under another user reach it through one shared channel. They do not start the Broker socket daemon of `guard up`.

## 1. What is wired

| Part | How it is connected |
|---|---|
| Executor | `--executor /opt/orimusu-executor/executor.mjs`, a module you supply. `guard pin http` signs its digest. |
| Channel | `--channel-dir /run/orimusu-broker` creates `http.sock` (0660), which forwards to the server's `127.0.0.1` port. The directory must belong to the service user and be shared read-only with a client group (`2750`). |
| Token | `http-token.json` (0640) in the same directory holds the per-start token. Members of the client group can read it. |
| Credentials | `--credentials-dir DIR` reads one private file per credential and passes them to the executor as `credentials`. |

`guard pin http` takes the same `--channel-dir` and `--credentials-dir` and signs the channel directory and its group, and the credentials directory and the credential names. `guard http-serve` refuses to start with `HTTP_LAUNCH_MISMATCH` when these differ from the pin, also when both options are left out. If the pin is changed after the start, calls are refused with the same code. Credential values are not pinned, so you can rotate a value without pinning again. See [HTTP-SDK.md](HTTP-SDK.md).

The owner signer list and the journal key are the ones in `<state>/mcp-gate/` (`owner_signers` and `journal.hmac.key`). Keep the owner's private key outside the state directory.

## 2. Docker Compose (reference)

Files in [`deploy/docker/`](../deploy/docker/README.md): `Dockerfile`, `Dockerfile.dockerignore`, `docker-compose.strict.yml` and `.env.example`.

- `broker` runs as `10001` with the client group `10003`. It mounts `broker_state`, the channel volume, `./executor` and `./secrets` (both read-only).
- `agent` runs as `10002` with group `10003` and mounts only the channel volume, read-only. `ORIMUSU_BROKER_TOKEN_FILE` names the token file.
- `channel` shares the agent's network and runs `guard http-relay`, so `127.0.0.1:41880` inside the agent reaches the broker.

1. Render a copy if you need other IDs or another port: `node bin/guard.mjs deploy init-docker --render ./out-docker --broker-uid 10001 --agent-uid 10002 --client-gid 10003`.
2. Put your executor at `executor/executor.mjs` and each credential in `secrets/<name>`, owned by `10001` with mode `0400` in a `0700` directory.
3. Create and pin the state inside the container, for example with `docker compose run` and `pin http --dir /var/lib/orimusu-broker --owner-key ... --executor /opt/orimusu-executor/executor.mjs --channel-dir /run/orimusu-broker --credentials-dir /run/credentials --class SERVER/TOOL=LEVEL`. The owner key has to be made available for that one run.
4. `docker compose -f deploy/docker/docker-compose.strict.yml up -d --build`.

The broker joins a network with outbound access so that an executor can reach its service; restrict it for your use.

## 3. systemd (reference)

Files in `deploy/systemd/`: `orimusu-broker.service`, `orimusu-broker-remote-approve.service`, `orimusu-broker.sysusers.conf` and `orimusu-broker.tmpfiles.conf`.

- `orimusu-broker.service` starts `guard http-serve` with the executor, channel and credentials above. Credentials are read in place from `/etc/orimusu-broker/credentials`, so the pin can name that path.
- `/run/orimusu-broker` is `2750` for the group `orimusu-clients`. Add the agent's user to that group. The agent reads `/run/orimusu-broker/http-token.json` and calls `127.0.0.1:41880` directly.
- The remote approval unit is unchanged in purpose and keeps its own runtime directory. See [Remote Approval](REMOTE-APPROVAL.md).

`node bin/guard.mjs deploy init-systemd --render ./out-systemd --executor /opt/orimusu-executor/executor.mjs` renders adjusted copies of these files. Installing them needs root. Create the state as the service user with `guard pin http` before starting the service.

## 4. Fail-Closed Preflight Verification (`guard deploy check-strict`)

`guard deploy check-strict --config FILE [--json]` audits a strict deployment layout unprivileged and fails closed (exit code `1`) on any of the following misconfigurations:

| Error Code | Condition Rejected |
|---|---|
| `STRICT_ROOT_UID_FORBIDDEN` | `brokerUid` or `agentUid` is `0` (root) |
| `STRICT_UID_COLLISION` | `brokerUid === agentUid` (no OS-user separation) |
| `STRICT_DIR_PERMS_TOO_OPEN` | `stateDir` or `credentialsDir` has group/other bits set (must be `0700` or stricter) |
| `STRICT_SECRET_PERMS_TOO_OPEN` | Secret file or `allowed_signers` has group/other/exec bits set (e.g. `0644`; must be `0400` or `0600`). The one exception is `<stateDir>/mcp-gate/owner_signers`, the public-key list `guard pin http` writes as `0644`: it may be readable, never writable by group or others, and `mcp-gate` itself must be `0700` |
| `STRICT_EXECUTOR_MISSING` / `STRICT_EXECUTOR_WRITABLE` | `executorPath` is not a regular file, or group or others can write it |
| `STRICT_CHANNEL_BAD` | `channelDir` is not a directory shared read-only with its group (`0750` or `2750`) |
| `STRICT_SYMLINK_ESCAPE` | Any symbolic link on credentials/state/secret paths or symlink traversal escaping the allowed root (checked via `lstat`, component walk, `realpath`, and `O_NOFOLLOW`) |
| `STRICT_ALLOWED_SIGNERS_MISSING` / `_EMPTY` / `_INVALID` | Missing, empty, or malformed `allowed_signers` file |
| `STRICT_REMOTE_PLAINTEXT_FORBIDDEN` | Non-loopback remote approval host without native TLS (`tlsCert` + `tlsKey`) or explicit `trustProxyHttps` + `trustedProxies` |
| `STRICT_ENV_SECRET_LEAK` | Raw secret/token/key passed in deployment `env` (e.g. `GITHUB_TOKEN`, `SLACK_BOT_TOKEN`, `*_SECRET`, `*_API_KEY`) |
| `STRICT_PROTOTYPE_POLLUTION` | Config JSON contains `__proto__`, `constructor`, or `prototype` |

## Sample preflight config: `strict-check.json`

The repository ships a sample config at [`strict-check.json`](../strict-check.json) in the repository root, so the commands above run as written from that directory:

```bash
node bin/guard.mjs deploy check-strict --config ./strict-check.json
node bin/guard.mjs deploy check-strict --config ./strict-check.json --json
```

The sample describes the systemd host layout from section 3. It contains no secrets, only paths and UIDs:

| Field | Type | Meaning in the sample |
|---|---|---|
| `brokerUid` | integer | OS UID of the Broker; must not be `0` and must differ from `agentUid` (`10001`) |
| `agentUid` | integer | OS UID of the agent; must not be `0` (`10002`) |
| `stateDir` | string | Broker state directory, must exist with mode `0700` or stricter (`/var/lib/orimusu-broker`) |
| `credentialsDir` | string | Credentials directory, must exist with mode `0700` or stricter (`/etc/orimusu-broker/credentials`) |
| `secretFiles` | array of strings | Secret files that must exist with mode `0400` or `0600` and must not be symlinks (`service_token`) |
| `allowedSignersPath` | string | The signer list the HTTP surface uses, `<stateDir>/mcp-gate/owner_signers`; required, at least one valid signer line |
| `executorPath` | string | Optional: the executor module |
| `channelDir` | string | Optional: the shared channel directory |
| `remoteApproval` | object | Remote approval settings; the sample sets `enabled: false`. A non-loopback `host` needs native TLS (`tlsCert` + `tlsKey`) or `trustProxyHttps` with `trustedProxies` |
| `env` | object | Deployment environment keys to audit for plaintext secrets; path-valued keys ending in `_FILE`, `_PATH` or `_DIR` are allowed |

The optional `rootDir` field is omitted from the sample on purpose: when it is set and exists, every checked path, including `stateDir`, must resolve inside it, and the systemd layout keeps state (`/var/lib/orimusu-broker`) outside the credentials root (`/etc/orimusu-broker`). Set `rootDir` only if all of your state, credentials and secret paths live under one directory.

Relative paths in the config are resolved against the current working directory, so run the check from the repository root or use absolute paths.

On a machine where the strict layout has not been created yet, the sample loads without error and the check reports `STRICT PREFLIGHT: FAIL` with one structured finding per missing directory or file (exit code `1`). That is the expected fail-closed result, not a broken sample. Copy the file, point the paths at your real deployment layout, and rerun it; the check exits `0` only when every invariant passes. A missing or unreadable config file exits `2` with `Failed to load strict config`.

## 5. Verification scope

**Verified locally, without root (`node tools/run-tests.mjs --suite deploy`, repository-only):**
- The start commands of both kits, with their paths moved to a scratch directory, run an executor that receives its credentials, through the shared channel.
- The files the Dockerfile copies are enough to start the server, and `guard http-relay` in a separate network namespace reaches it.
- Unsafe channel and credential directories are refused, credentials do not appear in output or state, and the pin covers both settings.
- The kit files' hardening settings, `guard deploy` rendering and `check-strict`.

**Reference only, not verified:**
- Building the image and running the Compose file on a Docker Engine, including volume ownership and the read-only mounts.
- Starting the units under systemd and creating the users with `systemd-sysusers`.
- Any operation with two real OS users, including whether the client group separation holds as intended.
- Host firewalls and kernel or LSM policies. See [Limitations](LIMITATIONS.md) and [Security Model](SECURITY-MODEL.md).

## 6. Separate OS users in a guard init workspace

In the `strict` layout of `guard init --profile strict`, the Broker's state belongs to the Broker user. The MCP gate and the HTTP surface cannot be run there by the workspace owner or any other user:

- The kill switch is in `DIR/broker/kill-switch`. A process that cannot read it treats it as broken, so every gate call and every HTTP proposal is refused (`KILL_SWITCH_STATE_CORRUPT`).
- Such an entry also keeps its own information-flow store in `DIR/ifc`, apart from `DIR/broker/ifc`, and takes no `ifc`, `gate_safety` or tenant settings from `broker/guard-broker.json`. It prints a `GUARD_WARNING` saying so when it starts.

These stores are private to one OS user, and there is no supported way to share them across users. Run the MCP gate or the HTTP surface as the user that owns the whole state directory, as these kits do. This section was established by reading the code; it was not run with two users.
