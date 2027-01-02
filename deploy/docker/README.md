# ORIMUSU Broker Docker Compose kit (reference example)

This kit has not been run on a Docker Engine. See [docs/STRICT-DEPLOY.md](../../docs/STRICT-DEPLOY.md) for what was verified.

- `broker` (UID 10001) runs `guard http-serve` with the executor from `./executor/executor.mjs` and the credentials from `./secrets/`.
- `agent` (UID 10002) mounts only the channel volume. Both share the client group 10003.
- `channel` runs `guard http-relay` in the agent's network, so the agent can call `127.0.0.1:41880`.

```bash
node bin/guard.mjs deploy init-docker --dry-run
node bin/guard.mjs deploy check-strict --config ./strict-check.json
```
