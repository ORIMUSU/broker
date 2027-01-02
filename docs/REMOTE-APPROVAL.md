# Remote Approval (`guard remote-approve`)

ORIMUSU Broker supports remote human approval over HTTPS / mTLS and an offline-verifiable Slack relay **without weakening the cryptographic `sshsig` signing boundary**.

By default a remote approval is only recorded. The MCP gate and HTTP run a card approved remotely only when `remote_approval` is enabled in `mcp-gate/gate.json`.

---

## 0. Running cards approved remotely (opt-in)

Add this to `mcp-gate/gate.json`, then pin again with `guard pin mcp` and `guard pin http` and restart the gate, `guard http-serve` and `guard remote-approve`:

```json
"remote_approval": { "enabled": true, "krl": "/abs/revoked.krl", "revoked_fingerprints": "/abs/revoked.txt" }
```

`krl` and `revoked_fingerprints` are optional absolute paths. The setting is covered by both pins. Each file must belong to the user running the gate, have one link and not be writable by others, and every folder above it must belong to that user or root and not be writable by others (sticky folders such as /tmp excepted).

- The statement starts with `IMMUNE-REMOTE-APPROVE-v2` and holds the whole card, including its full arguments, together with the single-use `challenge_nonce` and the challenge expiry. Read that statement before signing it with the owner key under the namespace returned by the server, which is the local card namespace `immune-guard-mcp-call-v1`. Anyone holding the server's Bearer token can read these arguments. Slack receives only the digest.
- The MCP gate and HTTP rebuild the statement from the card and check the signature themselves, with the same `owner_signers`, `principal` and namespace as `guard mcp approve`. They also apply the `krl` and `revoked_fingerprints` of this setting. A record without that signature runs nothing. The card is then used once, under the same pin, kill switch, denial and other checks as a local approval.
- In this mode `--allowed-signers` must hold the same content as `owner_signers` (`REMOTE_SIGNERS_MISMATCH`), and revocations must be set in `remote_approval` (`REMOTE_REVOCATION_UNPINNED`). Other team approvers cannot approve executable cards.
- A review card for a changed tool definition is approved for that one call only; deciding the definition still needs `guard mcp approve --decide` or `guard pin mcp`.

### Pins

`guard remote-approve` needs the workspace's `mcp-gate/gate.json`. Before issuing a challenge, including the Slack approval guidance, and before accepting a signature, it checks that the card still matches the signed pin of the entry that issued it: the MCP pin, or the HTTP pin and the gate pin it follows. With an external anchor, the journal head and those pins are confirmed by the anchor, and a rolled-back pin stops the start and the approval with `MCP_PIN_ROLLED_BACK`. Denying a card does not need the pin.

---

A signature is not recorded while the workspace kill switch stops the card's tool; the answer is the kill switch code and the challenge stays usable.

## 1. Threat Model & Core Invariant

Remote Web endpoints and Slack channels are **untrusted relays, never trusted signers**.

- **Approving an action (`APPROVED`)** ALWAYS requires independent cryptographic verification of an owner's OpenSSH private-key signature (`sshsig`, namespace `immune-guard-remote-approve-v1`, or `immune-guard-mcp-call-v1` with `remote_approval`) over the **Exact Statement** using `/usr/bin/ssh-keygen -Y verify`:
  - Signer key must appear in `allowed_signers` and must NOT be revoked (via OpenSSH KRL `-r` or a revoked-fingerprints list).
  - `statement_sha256` must match the exact canonical statement bytes issued for that card.
  - A 256-bit single-use `challenge_nonce` embedded inside the signed statement is consumed atomically on disk (`mcp-gate/remote-nonces/`); any replay fails closed with `409`, even across server restarts.
  - Card and challenge TTLs are enforced fail-closed (`410`).
- **A Bearer token, reverse-proxy header, or Slack button click alone can NEVER approve a card.**
- **Denying an action (`OWNER_DENIED`)** is privilege-reducing: an authenticated remote Web `POST /v1/approvals/:id/deny` or a cryptographically verified Slack `deny` webhook transitions the card fail-closed to persistent `OWNER_DENIED` (`do_not_retry: true`), saved in `mcp-gate/denied/` and `mcp-gate/denied/targets/` so identical retries remain blocked across full restarts.

---

## 2. Transport Security: Mandatory HTTPS / mTLS or Trusted Proxy

Plaintext HTTP is **forbidden** on any non-loopback bind address (`0.0.0.0`, `::`, LAN IP, hostname). Attempting to start `guard remote-approve` on a non-loopback host without TLS fails closed at startup with `REMOTE_TLS_REQUIRED` before listening.

Two remote transport modes are supported:

### Mode A: Native HTTPS (and optional mTLS)
```bash
node bin/guard.mjs remote-approve \
  --dir ~/guard-ws \
  --host 0.0.0.0 \
  --port 8443 \
  --allowed-hosts approve.example.com:8443 \
  --allowed-signers ~/guard-ws/mcp-gate/owner_signers \
  --krl ~/guard-ws/mcp-gate/revoked.krl \
  --tls-cert /etc/orimusu-broker/server.crt \
  --tls-key /etc/orimusu-broker/server.key \
  --tls-ca /etc/orimusu-broker/client-ca.crt \
  --token-file ~/guard-ws/mcp-gate/remote.token
```
- Providing `--tls-ca` enables **mutual TLS (mTLS)** with `requestCert: true, rejectUnauthorized: true` and TLS 1.2+ minimum.

### Mode B: Trusted Reverse Proxy (`--trust-proxy-https`)
When TLS terminates at a local reverse proxy (e.g., nginx or Envoy on loopback), pass `--trust-proxy-https` and `--trusted-proxies 127.0.0.1,::1`. Every request is verified to come from a listed proxy peer IP **and** carry `X-Forwarded-Proto: https`; otherwise it fails closed with `403 PROXY_HTTPS_REQUIRED`.

### Request Hardening
- Strict `Host` allowlist (`403 HOST_NOT_ALLOWED`).
- Strict `Origin` and CSRF validation with zero permissive CORS headers (`403 ORIGIN_NOT_ALLOWED` / `403 CSRF_TOKEN_INVALID`).
- Security headers on every response: `Strict-Transport-Security`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`.
- Strict `Content-Type` enforcement (`415`), request body byte cap (`413`), malformed JSON and deep prototype-pollution (`__proto__`, `constructor`, `prototype`) rejection (`400`), and per-IP sliding-window rate limiting (`429` with `Retry-After`).

---

## 3. Team Multi-Approver `allowed_signers`, Revocation & Attribution

Without `remote_approval`, multiple team approvers can be listed in `allowed_signers` using standard OpenSSH format. Their approvals are recorded and do not run the card:

```text
alice@team ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
bob@team ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
```

On every `POST /v1/approvals/:id/submit-signature`:
1. The server identifies the matching principal via `ssh-keygen -Y find-principals` and resolves the exact `SHA256:...` key fingerprint.
2. Unregistered keys fail closed with `403 UNREGISTERED_KEY`.
3. Keys revoked in the OpenSSH KRL (`--krl`) or the revoked-fingerprints list (`--revoked-fingerprints`) fail closed with `403 REVOKED_KEY`.
4. `ssh-keygen -Y verify` verifies the signature over the Exact Statement bytes (and passes `-r <krl>` when configured). Tampered statements or invalid signatures fail closed with `409`.
5. On success, `approver_principal`, `approver_key_fingerprint`, `statement_sha256`, `challenge_nonce_sha256`, `channel`, and `verified_at` are recorded in both `mcp-gate/cards/<id>.remote-approved.json` and the chained HMAC journal (`mcp-gate/hmac-journal.jsonl`).

---

## 4. API Endpoints

| Method & Path | Auth | Purpose |
|---|---|---|
| `GET /v1/health` | Host + rate limit | Service health, TLS/mTLS flags, approver count (zero secrets) |
| `GET /v1/approvals/:id` | Bearer token | Returns sanitized WYSIWYS card summary, `exact_statement`, `statement_sha256`, single-use `challenge_nonce`, TTL, and ready-to-run `ssh-keygen -Y sign` command |
| `POST /v1/approvals/:id/submit-signature` | Bearer token + `sshsig` | Verifies `{ signature, statement_sha256, challenge_nonce }` independently -> `APPROVED` |
| `POST /v1/approvals/:id/deny` | Bearer token | Transitions card to persistent `OWNER_DENIED` (`do_not_retry: true`) |
| `POST /v1/slack/interactions` | Slack `X-Slack-Signature` | Handles verified Slack interactive callbacks |

---

## 5. Slack Relay (`src/remote/slack-relay.mjs`)

- **No outbound notifications**: Broker only receives verified Slack callbacks and never posts to Slack. Your own integration posts the message: a button whose `value` is the JSON string `{"action":"approve","card_id":"<32-hex card id>"}` or `{"action":"deny","card_id":"<32-hex card id>"}`. Do not put raw card arguments into that message.
- **Webhook verification**: Verifies `X-Slack-Signature` (`v0=HMAC-SHA256` over `v0:<timestamp>:<raw_body>` using `crypto.timingSafeEqual`), enforces `X-Slack-Request-Timestamp` within `±300s` (`401`), and deduplicates deliveries via a replay cache (`409`).
- **Approve vs. Deny boundary**:
  - Clicking **Approve** in Slack **never** approves the card; it returns an ephemeral message with the `statement_sha256`, `challenge_nonce`, and `ssh-keygen -Y sign` submission instructions while the card remains `pending`.
  - Clicking **Deny** in Slack (after signature, timestamp, and replay verification) transitions the card to persistent `OWNER_DENIED` and records Slack user attribution in the HMAC journal.

---

## 6. Verification Scope & Production Prerequisites

What is verified locally in `node tools/run-tests.mjs --suite remote` (repository-only):
- Real local ephemeral OpenSSL CA, server cert, and client cert **HTTPS** and **mTLS** end-to-end approval flows.
- Real `/usr/bin/ssh-keygen -Y sign` multi-approver verification, principal & fingerprint attribution, OpenSSH KRL revocation, fingerprint-list revocation, unregistered key rejection, replay rejection across restarts, statement tampering rejection, and TTL expiry.
- Plaintext non-loopback startup rejection, trusted-proxy HTTPS enforcement, Host/Origin/CSRF/Content-Type/body-cap/prototype-pollution/rate-limit hardening.
- Offline simulated Slack webhook verification (valid, forged, stale timestamp, replay, approve-stays-pending boundary, restart-persistent deny).

What is **not** verified by the local offline suite and remains a deployment prerequisite for real team production:
- Live Slack workspace App configuration and public ingress routing / firewall rules.
- Production PKI / CA lifecycle, certificate rotation, and HSM/KMS-backed TLS key storage.
- Multi-user OS isolation (`strict` profile with dedicated Broker OS user and root-owned `allowed_signers` / KRL files; see [Limitations](LIMITATIONS.md)).
