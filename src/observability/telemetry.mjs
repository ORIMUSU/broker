// ORIMUSU Broker Stage C-4: OpenTelemetry-Compatible Observability & Prometheus 0.0.4 Metrics
// Zero external dependencies. Automatically redacts secrets and PII from all span
// attributes and metric labels before emission.
import { randomBytes } from 'node:crypto';

const SENSITIVE_KEY_RE = /(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|authorization|cookie|credential|ssn|credit[_-]?card)/i;

const SECRET_VALUE_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b(?:sk_live|sk_test|pk_live|pk_test)_[A-Za-z0-9]{8,}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{10,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b/gi,
  /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,
];

export function redactString(str) {
  let out = String(str);
  for (const re of SECRET_VALUE_PATTERNS) {
    out = out.replace(re, '[REDACTED]');
  }
  return out;
}

export function redactAttributes(attrs = {}) {
  const clean = {};
  for (const [k, v] of Object.entries(attrs || {})) {
    if (SENSITIVE_KEY_RE.test(k)) {
      clean[k] = '[REDACTED]';
    } else if (typeof v === 'string') {
      clean[k] = redactString(v);
    } else if (typeof v === 'number' || typeof v === 'boolean') {
      clean[k] = v;
    } else if (v === null || v === undefined) {
      clean[k] = '';
    } else {
      clean[k] = redactString(JSON.stringify(v));
    }
  }
  return clean;
}

const PROM_LABEL_KEY_RE = /^[a-zA-Z_][a-zA-Z0-9_]*$/;

function escapePromLabel(val) {
  return String(val).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n').replace(/\r/g, '\\r');
}

function escapePromHelp(val) {
  return String(val).replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/\r/g, '\\r');
}

function assertPromLabelKey(key) {
  if (!PROM_LABEL_KEY_RE.test(key)) {
    const err = new Error('Invalid Prometheus label key');
    err.code = 'PROMETHEUS_LABEL_KEY_INVALID';
    throw err;
  }
}

function formatLabels(labels) {
  const entries = Object.entries(redactAttributes(labels)).sort(([a], [b]) => a.localeCompare(b));
  if (entries.length === 0) return '';
  return '{' + entries.map(([k, v]) => {
    assertPromLabelKey(k);
    return `${k}="${escapePromLabel(v)}"`;
  }).join(',') + '}';
}

function labelKey(labels) {
  const entries = Object.entries(redactAttributes(labels)).sort(([a], [b]) => a.localeCompare(b));
  return JSON.stringify(entries);
}

/**
 * Prometheus text exposition format (0.0.4) registry supporting counters, gauges, and histograms.
 */
export class MetricsRegistry {
  constructor() {
    this._metrics = new Map();
  }

  _ensure(name, type, help, extra = {}) {
    if (!/^[a-zA-Z_:][a-zA-Z0-9_:]*$/.test(name)) {
      throw new Error('Invalid Prometheus metric name: ' + name);
    }
    let m = this._metrics.get(name);
    if (!m) {
      m = { name, type, help: String(help || name), series: new Map(), ...extra };
      this._metrics.set(name, m);
    }
    return m;
  }

  incCounter(name, help, labels = {}, delta = 1) {
    const m = this._ensure(name, 'counter', help);
    const k = labelKey(labels);
    const entry = m.series.get(k) || { labels: redactAttributes(labels), value: 0 };
    entry.value += Number(delta);
    m.series.set(k, entry);
  }

  setGauge(name, help, labels = {}, value = 0) {
    const m = this._ensure(name, 'gauge', help);
    const k = labelKey(labels);
    m.series.set(k, { labels: redactAttributes(labels), value: Number(value) });
  }

  observeHistogram(name, help, labels = {}, value = 0, buckets = [1, 5, 10, 25, 50, 100, 250, 500, 1000]) {
    const sortedBuckets = [...buckets].sort((a, b) => a - b);
    const m = this._ensure(name, 'histogram', help, { buckets: sortedBuckets });
    const k = labelKey(labels);
    let entry = m.series.get(k);
    if (!entry) {
      entry = {
        labels: redactAttributes(labels),
        counts: new Array(sortedBuckets.length).fill(0),
        sum: 0,
        count: 0,
      };
      m.series.set(k, entry);
    }
    const v = Number(value);
    for (let i = 0; i < sortedBuckets.length; i++) {
      if (v <= sortedBuckets[i]) entry.counts[i] += 1;
    }
    entry.sum += v;
    entry.count += 1;
  }

  toPrometheusText() {
    const lines = [];
    for (const m of this._metrics.values()) {
      lines.push(`# HELP ${m.name} ${escapePromHelp(m.help)}`);
      lines.push(`# TYPE ${m.name} ${m.type}`);
      if (m.type === 'counter' || m.type === 'gauge') {
        for (const s of m.series.values()) {
          lines.push(`${m.name}${formatLabels(s.labels)} ${s.value}`);
        }
      } else if (m.type === 'histogram') {
        for (const s of m.series.values()) {
          for (let i = 0; i < m.buckets.length; i++) {
            const bLabels = { ...s.labels, le: String(m.buckets[i]) };
            lines.push(`${m.name}_bucket${formatLabels(bLabels)} ${s.counts[i]}`);
          }
          lines.push(`${m.name}_bucket${formatLabels({ ...s.labels, le: '+Inf' })} ${s.count}`);
          lines.push(`${m.name}_sum${formatLabels(s.labels)} ${s.sum}`);
          lines.push(`${m.name}_count${formatLabels(s.labels)} ${s.count}`);
        }
      }
    }
    return lines.join('\n') + '\n';
  }
}

// ---- W3C Trace Context (traceparent) & OTLP JSON Span Exporter ----

const TRACEPARENT_RE = /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;

export function parseTraceparent(header) {
  if (typeof header !== 'string') return null;
  const m = TRACEPARENT_RE.exec(header.trim().toLowerCase());
  if (!m) return null;
  const [, version, traceId, spanId, traceFlags] = m;
  if (version === 'ff') return null;
  if (/^0+$/.test(traceId) || /^0+$/.test(spanId)) return null;
  return { version, traceId, spanId, traceFlags };
}

export function formatTraceparent({ version = '00', traceId, spanId, traceFlags = '01' }) {
  return `${version}-${traceId}-${spanId}-${traceFlags}`;
}

export function createTraceContext(parentHeader = null) {
  const parsed = parentHeader ? parseTraceparent(parentHeader) : null;
  const traceId = parsed ? parsed.traceId : randomBytes(16).toString('hex');
  const parentSpanId = parsed ? parsed.spanId : null;
  const spanId = randomBytes(8).toString('hex');
  const traceFlags = parsed ? parsed.traceFlags : '01';
  return {
    traceId,
    parentSpanId,
    spanId,
    traceFlags,
    traceparent: formatTraceparent({ traceId, spanId, traceFlags }),
  };
}

function toOtlpAttributes(cleanAttrs) {
  return Object.entries(cleanAttrs).map(([key, val]) => {
    if (typeof val === 'number') {
      return Number.isInteger(val)
        ? { key, value: { intValue: String(val) } }
        : { key, value: { doubleValue: val } };
    }
    if (typeof val === 'boolean') {
      return { key, value: { boolValue: val } };
    }
    return { key, value: { stringValue: String(val) } };
  });
}

export class OtlpTracer {
  constructor({ serviceName = 'orimusu-broker', serviceVersion = '0.6.0-rc2' } = {}) {
    this.serviceName = serviceName;
    this.serviceVersion = serviceVersion;
    this._finishedSpans = [];
  }

  startSpan(name, { parentTraceparent = null, attributes = {} } = {}) {
    const ctx = createTraceContext(parentTraceparent);
    const startTimeUnixNano = String(BigInt(Date.now()) * 1_000_000n);
    const spanAttrs = redactAttributes(attributes);
    let ended = false;

    const spanObj = {
      name: String(name),
      context: ctx,
      setAttribute(key, value) {
        Object.assign(spanAttrs, redactAttributes({ [key]: value }));
      },
      end(statusCode = 'OK', statusMessage = '') {
        if (ended) return;
        ended = true;
        const endTimeUnixNano = String(BigInt(Date.now()) * 1_000_000n);
        this._record({
          traceId: ctx.traceId,
          spanId: ctx.spanId,
          ...(ctx.parentSpanId ? { parentSpanId: ctx.parentSpanId } : {}),
          name: String(name),
          kind: 1,
          startTimeUnixNano,
          endTimeUnixNano,
          attributes: toOtlpAttributes(spanAttrs),
          status: {
            code: statusCode === 'ERROR' ? 2 : 1,
            ...(statusMessage ? { message: redactString(statusMessage) } : {}),
          },
        });
      },
      _record: (rec) => {
        this._finishedSpans.push(rec);
      },
    };
    return spanObj;
  }

  exportOtlpJson() {
    return {
      resourceSpans: [
        {
          resource: {
            attributes: [
              { key: 'service.name', value: { stringValue: this.serviceName } },
              { key: 'service.version', value: { stringValue: this.serviceVersion } },
            ],
          },
          scopeSpans: [
            {
              scope: {
                name: 'orimusu.broker.telemetry',
                version: this.serviceVersion,
              },
              spans: [...this._finishedSpans],
            },
          ],
        },
      ],
    };
  }
}
