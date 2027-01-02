// ORIMUSU Broker v0.5 Thin JS/ESM SDK Client (zero external dependencies; Node built-ins only).
import { request as httpRequest } from 'node:http';

export class BrokerError extends Error {
  constructor(message, { status = 0, code = 'BROKER_ERROR', body = null } = {}) {
    super(message);
    this.name = 'BrokerError';
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

export class BrokerAuthError extends BrokerError {
  constructor(message = 'Unauthorized', opts = {}) {
    super(message, { ...opts, status: opts.status ?? 401, code: opts.code ?? 'HTTP_UNAUTHORIZED' });
    this.name = 'BrokerAuthError';
  }
}

export class BrokerDeniedError extends BrokerError {
  constructor(message = 'Action denied', opts = {}) {
    super(message, { ...opts, status: opts.status ?? 403, code: opts.code ?? 'OWNER_DENIED' });
    this.name = 'BrokerDeniedError';
    this.reasonCode = opts.reasonCode ?? opts.body?.reason_code ?? this.code;
    this.doNotRetry = Boolean(opts.doNotRetry ?? opts.body?.do_not_retry ?? true);
  }
}

export class BrokerApprovalPendingError extends BrokerError {
  constructor(message = 'Action requires owner approval', opts = {}) {
    super(message, { ...opts, status: opts.status ?? 202, code: opts.code ?? 'APPROVAL_PENDING' });
    this.name = 'BrokerApprovalPendingError';
    this.cardId = opts.cardId ?? opts.body?.card_id ?? null;
    this.cardSha256 = opts.cardSha256 ?? opts.body?.card_sha256 ?? null;
    this.expiresAt = opts.expiresAt ?? opts.body?.expires_at ?? null;
    this.policy = opts.policy ?? opts.body?.policy ?? null;
  }
}

export class BrokerConflictError extends BrokerError {
  constructor(message = 'Conflict', opts = {}) {
    super(message, { ...opts, status: opts.status ?? 409, code: opts.code ?? 'BROKER_CONFLICT' });
    this.name = 'BrokerConflictError';
  }
}

export class OrimusuBrokerClient {
  constructor({ baseUrl, token, timeoutMs = 30000 } = {}) {
    if (typeof baseUrl !== 'string' || !baseUrl.length) {
      throw new TypeError('baseUrl is required');
    }
    if (typeof token !== 'string' || !token.length) {
      throw new TypeError('token is required');
    }
    const parsed = new URL(baseUrl);
    if (parsed.protocol !== 'http:' || parsed.hostname !== '127.0.0.1') {
      throw new TypeError('ORIMUSU Broker HTTP SDK only connects to http://127.0.0.1:<port>');
    }
    if (parsed.username !== '' || parsed.password !== '') {
      throw new TypeError('ORIMUSU Broker HTTP SDK rejects URLs containing userinfo (username/password)');
    }
    this._baseUrl = parsed;
    this._token = token;
    this._timeoutMs = timeoutMs;
  }

  _request(method, path, body = undefined, timeoutMs = this._timeoutMs) {
    return new Promise((resolve, reject) => {
      const payload = body !== undefined ? JSON.stringify(body) : null;
      const headers = {
        Authorization: 'Bearer ' + this._token,
        Accept: 'application/json',
      };
      if (payload !== null) {
        headers['Content-Type'] = 'application/json';
        headers['Content-Length'] = Buffer.byteLength(payload, 'utf8');
      }
      const req = httpRequest(
        {
          protocol: 'http:',
          hostname: '127.0.0.1',
          port: Number(this._baseUrl.port || 80),
          path,
          method,
          headers,
          timeout: timeoutMs,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            let json = null;
            try {
              json = raw.trim() ? JSON.parse(raw) : null;
            } catch {
              json = null;
            }
            const status = res.statusCode ?? 0;
            if (status === 401) {
              reject(new BrokerAuthError(json?.error || 'Unauthorized', { status, code: json?.code, body: json }));
              return;
            }
            if (status === 403) {
              reject(new BrokerDeniedError(json?.error || json?.reason_code || 'Denied', {
                status,
                code: json?.code,
                reasonCode: json?.reason_code,
                doNotRetry: json?.do_not_retry,
                body: json,
              }));
              return;
            }
            if (status === 409) {
              reject(new BrokerConflictError(json?.error || json?.code || 'Conflict', { status, code: json?.code, body: json }));
              return;
            }
            if (status < 200 || status >= 300) {
              reject(new BrokerError(json?.error || 'HTTP ' + status, { status, code: json?.code || 'HTTP_' + status, body: json }));
              return;
            }
            resolve({ status, data: json });
          });
        },
      );
      req.on('timeout', () => {
        req.destroy(new BrokerError('Request timed out', { code: 'HTTP_TIMEOUT' }));
      });
      req.on('error', (err) => {
        if (err instanceof BrokerError) reject(err);
        else reject(new BrokerError(err.message || 'Network error', { code: err.code || 'HTTP_NETWORK_ERROR' }));
      });
      if (payload !== null) req.write(payload);
      req.end();
    });
  }

  async health() {
    const { data } = await this._request('GET', '/v1/health');
    return data;
  }

  async listGrants() {
    const { data } = await this._request('GET', '/v1/grants');
    return data.grants;
  }

  async listDenies() {
    const { data } = await this._request('GET', '/v1/denies');
    return data.denies;
  }

  async proposeAction({ server, tool, args, idempotencyKey }) {
    const { data } = await this._request('POST', '/v1/actions/propose', { server, tool, args, ...(idempotencyKey !== undefined ? { idempotency_key: idempotencyKey } : {}) });
    return data;
  }

  async getApproval(cardId, { waitMs = 0 } = {}) {
    const qs = waitMs > 0 ? '?wait_ms=' + encodeURIComponent(String(waitMs)) : '';
    const { data } = await this._request('GET', '/v1/approvals/' + encodeURIComponent(cardId) + qs, undefined, Math.max(this._timeoutMs, waitMs + 5000));
    return data;
  }

  async waitForApproval(cardId, { timeoutMs = 30000, pollIntervalMs = 100 } = {}) {
    const deadline = Date.now() + timeoutMs;
    while (true) {
      const remaining = Math.max(0, deadline - Date.now());
      const waitChunk = Math.min(remaining, 2000);
      const st = await this.getApproval(cardId, { waitMs: waitChunk });
      if (st.state !== 'pending') return st;
      if (Date.now() >= deadline) {
        return st;
      }
      await new Promise((r) => setTimeout(r, Math.min(pollIntervalMs, Math.max(10, deadline - Date.now()))));
    }
  }

  async executeApproved(cardId, { expectedArgsSha256 } = {}) {
    const body = expectedArgsSha256 ? { expected_args_sha256: expectedArgsSha256 } : {};
    const { data } = await this._request('POST', '/v1/approvals/' + encodeURIComponent(cardId) + '/execute', body);
    return data;
  }

  /**
   * Convenience wrapper for agent tool loops: proposes an action, optionally waits for owner
   * approval when pending, and executes the approved card once signed.
   */
  async runGuardedAction({ server, tool, args, idempotencyKey, waitForApproval = false, timeoutMs = 30000 } = {}) {
    const proposal = await this.proposeAction({ server, tool, args, idempotencyKey });
    if (proposal.status === 'executed') {
      return proposal;
    }
    if (proposal.status === 'pending_approval') {
      if (!waitForApproval) {
        throw new BrokerApprovalPendingError('Owner approval required', {
          cardId: proposal.card_id,
          cardSha256: proposal.card_sha256,
          expiresAt: proposal.expires_at,
          policy: proposal.policy,
          body: proposal,
        });
      }
      const st = await this.waitForApproval(proposal.card_id, { timeoutMs });
      if (st.state === 'denied') {
        throw new BrokerDeniedError('Owner denied approval card', {
          status: 403,
          code: 'OWNER_DENIED',
          reasonCode: 'OWNER_DENIED',
          doNotRetry: true,
          body: st,
        });
      }
      if (st.state !== 'approved') {
        throw new BrokerApprovalPendingError('Approval card not approved: ' + st.state, {
          cardId: proposal.card_id,
          cardSha256: proposal.card_sha256,
          expiresAt: proposal.expires_at,
          policy: proposal.policy,
          body: st,
        });
      }
      return await this.executeApproved(proposal.card_id, {
        expectedArgsSha256: proposal.args_sha256,
      });
    }
    return proposal;
  }
}
