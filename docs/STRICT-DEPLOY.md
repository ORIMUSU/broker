# Strict Profile Deployment Guide (Docker & systemd)

ORIMUSU Broker's `light` profile runs the agent and the Broker as one OS user for fast local evaluation. Before introducing production or shared-team credentials, deploy in the **`strict` profile on Linux**, where the Broker runs under a dedicated OS user / container UID that isolates service credentials, the HMAC journal key, and `allowed_signers` from the agent.

This guide covers the turnkey deployment kits shipped under [`deploy/docker/`](../deploy/docker/README.md) and `deploy/systemd/`, along with the unprivileged fail-closed preflight auditor (`guard deploy`).

---

## 1. Isolation Model & Trust Boundary

| Boundary Element | Broker (`orimusu-broker`, e.g. UID `10001`) | Agent (distinct non-root UID, e.g. `10002`) |
|---|---|---|
| Service credentials & HMAC key | Read-only `0400` via Docker `secrets:` or systemd `LoadCredential=` | **Zero access** (no mount, no env var, no directory read permission) |
| `allowed_signers` & KRL | Read-only `0400` (owner/admin managed) | **Zero write/read access** |
| Broker state (`/var/lib/orimusu-broker`, `0700`) | Read/write (owned by Broker UID only) | **Zero access** |
| Communication channel | Narrow runtime socket / loopback authenticated HTTP API | Connects only to the narrow runtime channel |
| Human approval signing | Verifies `sshsig` over Exact Statement + single-use nonce | Cannot forge `sshsig` or approve its own cards |

**Non-negotiable invariants:**
- Neither the Broker nor the agent runs as `root` (UID `0`).
- Broker UID and agent UID MUST be distinct.
- Secrets are NEVER baked into container images or passed via plaintext environment variables (`.env` or `Environment=`).
- Non-loopback remote approval MUST use native HTTPS/mTLS (`--tls-cert` + `--tls-key`, optional `--tls-ca`) or an explicit trusted reverse proxy with `--trust-proxy-https`.

---

## 2. Option A — Docker Compose Hardened Deployment (Minutes to Deploy)

Assets in `deploy/docker/`:
- [`deploy/docker/Dockerfile`](../deploy/docker/Dockerfile) — minimal `node:22-bookworm-slim` image with `openssh-client`, fixed non-root user `10001:10001`, selective `COPY` (zero secrets baked), read-only rootfs compatible, non-secret `HEALTHCHECK`.
- [`deploy/docker/docker-compose.strict.yml`](../deploy/docker/docker-compose.strict.yml) — `broker` (`10001:10001`) and `agent` (`10002:10002`), both `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit`, restricted `tmpfs`, and an internal network. Only `broker` mounts Docker `secrets:` (`mode: 0400`).
- [`deploy/docker/.env.example`](../deploy/docker/.env.example) — non-secret placeholders only.

### Steps

1. Inspect the plan or render customized Compose files locally (unprivileged, zero host writes):
   ```bash
   node bin/guard.mjs deploy init-docker --dry-run
   node bin/guard.mjs deploy init-docker --render ./out-docker --broker-uid 10001 --agent-uid 10002
   ```
2. Create the `0700` secrets directory and place `0400` files (`broker_hmac_key`, `allowed_signers`, `service_credentials.json`). Never commit these files.
3. Run the fail-closed preflight check:
   ```bash
   node bin/guard.mjs deploy check-strict --config ./strict-check.json
   ```
4. Start on a Docker Engine host:
   ```bash
   docker compose -f deploy/docker/docker-compose.strict.yml up -d --build
   ```

---

## 3. Option B — systemd Hardened Deployment (Linux Host)

Assets in `deploy/systemd/`:
- [`deploy/systemd/orimusu-broker.service`](../deploy/systemd/orimusu-broker.service) — local Broker daemon.
- [`deploy/systemd/orimusu-broker-remote-approve.service`](../deploy/systemd/orimusu-broker-remote-approve.service) — HTTPS/mTLS remote approval relay (see [Remote Approval](REMOTE-APPROVAL.md)).
- [`deploy/systemd/orimusu-broker.sysusers.conf`](../deploy/systemd/orimusu-broker.sysusers.conf) — dedicated `orimusu-broker` system user/group.
- [`deploy/systemd/orimusu-broker.tmpfiles.conf`](../deploy/systemd/orimusu-broker.tmpfiles.conf) — `0700` state and credentials directories.

Every `.service` unit enforces:
- `User=orimusu-broker`, `Group=orimusu-broker`, `UMask=0077`
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`
- `NoNewPrivileges=yes`, `CapabilityBoundingSet=`, `AmbientCapabilities=`
- `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`
- `LockPersonality=yes`, `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`
- Minimal `RestrictAddressFamilies=` and `LoadCredential=` for all secrets
- `MemoryDenyWriteExecute=no` (documented explicitly because Node.js V8 JIT requires W+X mappings unless `--jitless` is passed to `node`)

### Steps

1. Preview or render parameterized unit files without `sudo` or modifying `/etc`:
   ```bash
   node bin/guard.mjs deploy init-systemd --dry-run
   node bin/guard.mjs deploy init-systemd --render ./out-systemd --allowed-hosts approve.example.internal
   ```
2. Review the rendered units, run `node bin/guard.mjs deploy check-strict --config ./strict-check.json`, and then install on your target Linux host as root (`systemd-sysusers`, `systemd-tmpfiles --create`, `systemctl daemon-reload`, `systemctl enable --now`).

---

## 4. Fail-Closed Preflight Verification (`guard deploy check-strict`)

`guard deploy check-strict --config FILE [--json]` audits a strict deployment layout unprivileged and fails closed (exit code `1`) on any of the following misconfigurations:

| Error Code | Condition Rejected |
|---|---|
| `STRICT_ROOT_UID_FORBIDDEN` | `brokerUid` or `agentUid` is `0` (root) |
| `STRICT_UID_COLLISION` | `brokerUid === agentUid` (no OS-user separation) |
| `STRICT_DIR_PERMS_TOO_OPEN` | `stateDir` or `credentialsDir` has group/other bits set (must be `0700` or stricter) |
| `STRICT_SECRET_PERMS_TOO_OPEN` | Secret file or `allowed_signers` has group/other/exec bits set (e.g. `0644`; must be `0400` or `0600`) |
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
| `secretFiles` | array of strings | Secret files that must exist with mode `0400` or `0600` and must not be symlinks (`hmac_key`, `service_credentials.json`) |
| `allowedSignersPath` | string | OpenSSH `allowed_signers` file, required, mode `0400` or `0600`, at least one valid signer line |
| `remoteApproval` | object | Remote approval settings; the sample sets `enabled: false`. A non-loopback `host` needs native TLS (`tlsCert` + `tlsKey`) or `trustProxyHttps` with `trustedProxies` |
| `env` | object | Deployment environment keys to audit for plaintext secrets; path-valued keys ending in `_FILE`, `_PATH` or `_DIR` are allowed |

The optional `rootDir` field is omitted from the sample on purpose: when it is set and exists, every checked path, including `stateDir`, must resolve inside it, and the systemd layout keeps state (`/var/lib/orimusu-broker`) outside the credentials root (`/etc/orimusu-broker`). Set `rootDir` only if all of your state, credentials and secret paths live under one directory.

Relative paths in the config are resolved against the current working directory, so run the check from the repository root or use absolute paths.

On a machine where the strict layout has not been created yet, the sample loads without error and the check reports `STRICT PREFLIGHT: FAIL` with one structured finding per missing directory or file (exit code `1`). That is the expected fail-closed result, not a broken sample. Copy the file, point the paths at your real deployment layout, and rerun it; the check exits `0` only when every invariant passes. A missing or unreadable config file exits `2` with `Failed to load strict config`.

---

## 5. Verification Scope (Verified Offline vs. Target Host Required)

**Verified locally and offline (`node tools/run-tests.mjs --suite deploy`):**
- Static and parsed security invariant assertions on `deploy/docker/Dockerfile`, `deploy/docker/.dockerignore`, `deploy/docker/docker-compose.strict.yml`, and `deploy/docker/.env.example`.
- Strict unit-file parser validation of every required hardening directive in `deploy/systemd/*.service`, `sysusers.conf`, and `tmpfiles.conf`.
- End-to-end execution of `guard deploy check-strict`, `init-systemd --dry-run/--render`, and `init-docker --dry-run/--render`, including adversarial misconfiguration rejection tests (`0644` secrets, `0755` dirs, UID collisions, root UID, symlink escapes, missing `allowed_signers`, plaintext remote config, env secret leaks, prototype pollution).

**Requires verification on your real production Linux host (not executed in offline CI):**
- Running `docker compose up` against a live Docker Engine daemon to confirm runtime container boot, Docker secret mounts, and kernel namespace/seccomp isolation.
- Running `systemd-analyze verify` and `systemctl start` on a real systemd-booted Linux host with root privileges (unprivileged container sandboxes without systemd PID 1 cannot create `/run/systemd/` or allocate system users).
- Host-level firewall, kernel/AppArmor/SELinux policies, and physical/VM access controls. See [Limitations](LIMITATIONS.md) and [Security Model](SECURITY-MODEL.md).
