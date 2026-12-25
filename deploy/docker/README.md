# ORIMUSU Broker — Docker Strict Deployment Kit

This directory contains a hardened Docker and Docker Compose deployment kit for running **ORIMUSU Broker** in a separated-UID container topology.

## Security Boundary

- **`broker` container** runs as fixed non-root UID/GID `10001:10001` with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`.
- Service credentials, `allowed_signers`, and the HMAC journal key are mounted exclusively into the `broker` container via Docker `secrets:` (`0400`, owned by `10001:10001`) and are never baked into the image or passed as plaintext environment variables.
- **`agent` container** runs as a strictly distinct non-root UID/GID `10002:10002` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, zero `secrets:`, and zero mounts to `broker_state`.

## Quickstart (Minutes to Deploy)

1. Prepare local `0700` secrets directory and `0400` files (never commit them):
   ```bash
   mkdir -m 0700 -p deploy/docker/secrets
   # Populate broker_hmac_key, allowed_signers, and service_credentials.json with chmod 0400
   ```
2. Review or render a customized plan without touching the host:
   ```bash
   node bin/guard.mjs deploy init-docker --dry-run
   ```
3. Run fail-closed preflight verification before starting containers:
   ```bash
   node bin/guard.mjs deploy check-strict --config ./strict-check.json
   ```
4. Build and start on a Docker Engine host:
   ```bash
   docker compose -f deploy/docker/docker-compose.strict.yml up -d --build
   ```

## Verification Scope Note

The repository's `--suite deploy` test suite verifies Dockerfile and Compose hardening invariants, non-root UID separation, zero secret leakage, and fail-closed preflight checks offline. Runtime container startup, Docker secret mounting, and kernel namespace enforcement require verification on your target Docker Engine host. See [docs/STRICT-DEPLOY.md](../../docs/STRICT-DEPLOY.md).
