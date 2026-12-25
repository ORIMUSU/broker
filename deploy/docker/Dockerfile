# ORIMUSU Broker — Hardened Strict-Profile Container Image
# Non-root dedicated user (10001:10001), read-only rootfs compatible, zero baked secrets.
FROM node:22-bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 -r orimusu-broker \
 && useradd -u 10001 -g 10001 -r -s /usr/sbin/nologin -d /var/lib/orimusu-broker orimusu-broker \
 && mkdir -p /app /var/lib/orimusu-broker /run/orimusu-broker \
 && chown 10001:10001 /var/lib/orimusu-broker /run/orimusu-broker \
 && chmod 0700 /var/lib/orimusu-broker \
 && chmod 0750 /run/orimusu-broker

WORKDIR /app

# Copy only immutable runtime application files (never secrets, .env, keys, or state).
COPY --chown=root:root package.json /app/package.json
COPY --chown=root:root bin/ /app/bin/
COPY --chown=root:root src/ /app/src/
COPY --chown=root:root schemas/ /app/schemas/
COPY --chown=root:root examples/ /app/examples/

ENV NODE_ENV=production
ENV GUARD_NO_NATIVE_NOTIFY=1

USER 10001:10001

# Non-secret local liveness probe (verifies runtime process and writable state dir without exposing tokens).
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "const fs=require('node:fs');fs.accessSync('/var/lib/orimusu-broker',fs.constants.R_OK|fs.constants.W_OK);process.exit(0);"]

ENTRYPOINT ["node", "/app/bin/guard.mjs"]
CMD ["http-serve", "--dir", "/var/lib/orimusu-broker", "--host", "127.0.0.1", "--port", "41880", "--token-file", "/run/orimusu-broker/http-token"]
