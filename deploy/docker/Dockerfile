# ORIMUSU Broker deployment kit (reference example): HTTP surface image.
# Non-root user 10001:10001 and client group 10003. No credentials are copied into the image.
FROM node:22-bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client git \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 -r orimusu-broker \
 && groupadd -g 10003 -r orimusu-clients \
 && useradd -u 10001 -g 10001 -r -s /usr/sbin/nologin -d /var/lib/orimusu-broker orimusu-broker \
 && mkdir -p /app /var/lib/orimusu-broker /run/orimusu-broker \
 && chown 10001:10001 /var/lib/orimusu-broker \
 && chown 10001:10003 /run/orimusu-broker \
 && chmod 0700 /var/lib/orimusu-broker \
 && chmod 2750 /run/orimusu-broker

WORKDIR /app

# Only runtime application files (never credentials, .env, keys or state).
COPY --chown=root:root package.json /app/package.json
COPY --chown=root:root bin/ /app/bin/
COPY --chown=root:root src/ /app/src/
COPY --chown=root:root tools/ /app/tools/
COPY --chown=root:root sdk/ /app/sdk/
COPY --chown=root:root config/ /app/config/
COPY --chown=root:root presets/ /app/presets/
COPY --chown=root:root deploy/ /app/deploy/
COPY --chown=root:root examples/ /app/examples/

ENV NODE_ENV=production
ENV GUARD_NO_NATIVE_NOTIFY=1

USER 10001:10001

# Liveness: the channel socket of the running server exists.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "process.exit(require('node:fs').existsSync('/run/orimusu-broker/http.sock')?0:1)"]

ENTRYPOINT ["node", "/app/bin/guard.mjs"]
CMD ["http-serve", "--dir", "/var/lib/orimusu-broker", "--host", "127.0.0.1", "--port", "41880", "--profile", "strict", "--channel-dir", "/run/orimusu-broker", "--executor", "/opt/orimusu-executor/executor.mjs", "--credentials-dir", "/run/credentials"]
