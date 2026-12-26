// ORIMUSU Broker v0.9 Wave 5: Deterministic Static Policy Invariant & Contradiction Verifier
// Statically checks policy bundles for:
//   (a) Loopholes / non-DENY rules / wildcard coverage for the 7 out-of-scope hard-denied ops
//   (b) Normalized duplicate or contradictory rules (e.g. 'git.push' ALLOW vs ' GIT.PUSH ' DENY)
//       including optional raw JSON duplicate-key detection before JSON.parse collapses keys
//   (c) Shadowed / unreachable rules (ordered rule_list shadowing, wildcard shadowing, impossible cost ranges)
//   (d) Invalid/negative/non-finite budgets & costs, invalid decisions, and relaxed default_decision
// Zero external dependencies (Node.js built-ins only).
import { OUT_OF_SCOPE_HARD_DENY, isOutOfScopeHardDeny } from '../actuators/domain-catalog.mjs';

const VALID_DECISIONS = new Set(['ALLOW', 'DENY', 'REQUIRE_APPROVAL']);
const HARD_DENY_OPS = Object.keys(OUT_OF_SCOPE_HARD_DENY);

function normalizeOpKey(key) {
  return String(key || '').trim().toLowerCase();
}

function wildcardMatches(pattern, op) {
  if (typeof pattern !== 'string' || typeof op !== 'string' || !pattern.includes('*')) return false;
  let p = 0;
  let s = 0;
  let starIdx = -1;
  let matchIdx = 0;
  while (s < op.length) {
    if (p < pattern.length && pattern[p] === op[s]) {
      p += 1;
      s += 1;
    } else if (p < pattern.length && pattern[p] === '*') {
      starIdx = p;
      matchIdx = s;
      p += 1;
    } else if (starIdx !== -1) {
      p = starIdx + 1;
      matchIdx += 1;
      s = matchIdx;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === '*') p += 1;
  return p === pattern.length;
}

function extractRuleDecision(rule) {
  if (typeof rule === 'string') return rule.trim().toUpperCase();
  if (rule && typeof rule === 'object') {
    const d = rule.decision ?? rule.action;
    if (typeof d === 'string') return d.trim().toUpperCase();
  }
  return null;
}

/**
 * Detect duplicate keys across ALL object levels in a raw JSON string before JSON.parse collapses them.
 * Decodes RFC 8259 string escapes (including \uXXXX) via JSON.parse on each string token.
 */
function findRawJsonDuplicateRuleKeys(rawPolicyJson) {
  const duplicates = [];
  if (typeof rawPolicyJson !== 'string' || !rawPolicyJson.trim()) return duplicates;

  const str = rawPolicyJson;
  const len = str.length;
  let pos = 0;

  const skipWs = () => {
    while (pos < len && (str[pos] === ' ' || str[pos] === '\t' || str[pos] === '\n' || str[pos] === '\r')) {
      pos += 1;
    }
  };

  const parseString = () => {
    const start = pos;
    if (str[pos] !== '"') throw new SyntaxError(`Expected '"' at ${pos}`);
    pos += 1;
    while (pos < len) {
      const ch = str[pos];
      if (ch === '\\') {
        pos += 2;
        continue;
      }
      if (ch === '"') {
        pos += 1;
        return JSON.parse(str.slice(start, pos));
      }
      pos += 1;
    }
    throw new SyntaxError('Unterminated JSON string');
  };

  const parseObject = (pathSegments) => {
    pos += 1; // skip '{'
    skipWs();
    const seenExact = new Map();
    const seenNorm = new Map();
    const isRulesObject = pathSegments.length > 0 && pathSegments[pathSegments.length - 1] === 'rules';

    if (pos < len && str[pos] === '}') {
      pos += 1;
      return;
    }

    while (pos < len) {
      skipWs();
      const key = parseString();
      skipWs();
      if (str[pos] !== ':') throw new SyntaxError(`Expected ':' at ${pos}`);
      pos += 1;

      const pathStr = pathSegments.length ? pathSegments.join('.') : '<root>';
      if (seenExact.has(key)) {
        duplicates.push({
          first: seenExact.get(key),
          duplicate: key,
          normalized: isRulesObject ? normalizeOpKey(key) : key,
          path: pathStr,
        });
      } else {
        seenExact.set(key, key);
        if (isRulesObject) {
          const norm = normalizeOpKey(key);
          if (seenNorm.has(norm)) {
            duplicates.push({
              first: seenNorm.get(norm),
              duplicate: key,
              normalized: norm,
              path: pathStr,
            });
          } else {
            seenNorm.set(norm, key);
          }
        }
      }

      parseValue([...pathSegments, key]);
      skipWs();
      if (str[pos] === ',') {
        pos += 1;
        continue;
      }
      if (str[pos] === '}') {
        pos += 1;
        return;
      }
      throw new SyntaxError(`Expected ',' or '}' at ${pos}`);
    }
    throw new SyntaxError('Unterminated JSON object');
  };

  const parseArray = (pathSegments) => {
    pos += 1; // skip '['
    skipWs();
    if (pos < len && str[pos] === ']') {
      pos += 1;
      return;
    }
    let idx = 0;
    while (pos < len) {
      parseValue([...pathSegments, String(idx)]);
      idx += 1;
      skipWs();
      if (str[pos] === ',') {
        pos += 1;
        continue;
      }
      if (str[pos] === ']') {
        pos += 1;
        return;
      }
      throw new SyntaxError(`Expected ',' or ']' at ${pos}`);
    }
    throw new SyntaxError('Unterminated JSON array');
  };

  const parseValue = (pathSegments) => {
    skipWs();
    if (pos >= len) throw new SyntaxError('Unexpected end of JSON');
    const ch = str[pos];
    if (ch === '{') return parseObject(pathSegments);
    if (ch === '[') return parseArray(pathSegments);
    if (ch === '"') {
      parseString();
      return;
    }
    if (str.startsWith('true', pos)) { pos += 4; return; }
    if (str.startsWith('false', pos)) { pos += 5; return; }
    if (str.startsWith('null', pos)) { pos += 4; return; }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(str.slice(pos));
    if (numMatch) {
      pos += numMatch[0].length;
      return;
    }
    throw new SyntaxError(`Unexpected token '${ch}' at ${pos}`);
  };

  try {
    parseValue([]);
    skipWs();
    if (pos !== len) {
      throw new SyntaxError(`Trailing content at ${pos}`);
    }
  } catch (err) {
    duplicates.push({
      first: '<malformed>',
      duplicate: '<malformed>',
      normalized: '<malformed>',
      path: '<root>',
      parse_error: err.message,
    });
  }
  return duplicates;
}

/**
 * Deterministically verify all static policy invariants.
 * Returns { ok, code, violations, summary }.
 */
export function verifyPolicyInvariants(policy, { rawPolicyJson = null } = {}) {
  const violations = [];
  const addViolation = (code, severity, ruleKey, message, detail = {}) => {
    violations.push({ code, severity, rule_key: ruleKey, message, detail });
  };

  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) {
    addViolation('INVALID_POLICY_OBJECT', 'HIGH', null, 'Policy must be a non-null JSON object');
    return {
      ok: false,
      code: 'POLICY_INVARIANT_VIOLATION',
      violations,
      summary: { total_violations: violations.length, high: 1, medium: 0 },
    };
  }

  // 1. default_decision validation
  const defaultDecision = typeof policy.default_decision === 'string'
    ? policy.default_decision.trim().toUpperCase()
    : 'DENY';
  if (!VALID_DECISIONS.has(defaultDecision)) {
    addViolation('INVALID_DECISION', 'HIGH', 'default_decision', `Invalid default_decision: '${policy.default_decision}'`);
  } else if (defaultDecision === 'ALLOW') {
    addViolation(
      'RELAXED_DEFAULT_DECISION',
      'HIGH',
      'default_decision',
      'default_decision must be DENY or REQUIRE_APPROVAL (fail-closed); ALLOW is forbidden',
    );
  }

  // 2. Top-level budget validation
  for (const bField of ['max_budget', 'budget_limit', 'daily_budget']) {
    if (policy[bField] !== undefined) {
      const v = policy[bField];
      if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) {
        addViolation(
          'INVALID_BUDGET_CONFIG',
          'HIGH',
          bField,
          `Policy '${bField}' must be a finite number >= 0 (got ${JSON.stringify(v)})`,
        );
      }
    }
  }

  // 3. Raw JSON duplicate-key detection (if rawPolicyJson provided)
  if (rawPolicyJson) {
    for (const dup of findRawJsonDuplicateRuleKeys(rawPolicyJson)) {
      addViolation(
        'DUPLICATE_RAW_JSON_KEY',
        'HIGH',
        dup.duplicate,
        `Duplicate raw JSON rule key '${dup.duplicate}' collides with '${dup.first}' (normalized '${dup.normalized}')`,
        dup,
      );
    }
  }

  // 4. Scan map-form policy.rules
  const rulesObj = policy.rules && typeof policy.rules === 'object' && !Array.isArray(policy.rules)
    ? policy.rules
    : {};
  const normalizedMap = new Map(); // normKey -> [{ rawKey, decision, rule }]
  const wildcardRules = [];

  for (const [rawKey, rule] of Object.entries(rulesObj)) {
    const norm = normalizeOpKey(rawKey);
    const decision = extractRuleDecision(rule);

    if (!norm) {
      addViolation('INVALID_RULE_KEY', 'HIGH', rawKey, 'Rule key must not be blank');
      continue;
    }
    if (!decision || !VALID_DECISIONS.has(decision)) {
      addViolation('INVALID_DECISION', 'HIGH', rawKey, `Rule '${rawKey}' has invalid decision '${decision}'`);
    }

    // Cost / budget range validation per rule
    if (rule && typeof rule === 'object') {
      for (const cf of ['max_cost', 'min_cost', 'cost']) {
        if (rule[cf] !== undefined) {
          const v = rule[cf];
          if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) {
            addViolation(
              'INVALID_BUDGET_CONFIG',
              'HIGH',
              rawKey,
              `Rule '${rawKey}' field '${cf}' must be a finite number >= 0 (got ${JSON.stringify(v)})`,
            );
          }
        }
      }
      if (
        typeof rule.min_cost === 'number' &&
        typeof rule.max_cost === 'number' &&
        Number.isFinite(rule.min_cost) &&
        Number.isFinite(rule.max_cost) &&
        rule.min_cost > rule.max_cost
      ) {
        addViolation(
          'SHADOWED_RULE',
          'MEDIUM',
          rawKey,
          `Rule '${rawKey}' has unreachable cost range (min_cost ${rule.min_cost} > max_cost ${rule.max_cost})`,
        );
      }
    }

    // Hard-deny direct check
    if (isOutOfScopeHardDeny(norm) && decision !== 'DENY') {
      addViolation(
        'HARD_DENY_BYPASS',
        'HIGH',
        rawKey,
        `Hard-denied operation '${norm}' cannot have non-DENY decision '${decision}'`,
        { op_kind: norm, decision },
      );
    }

    // Wildcard check against 7 hard-denied ops
    if (norm.includes('*')) {
      wildcardRules.push({ rawKey, norm, decision });
      if (decision !== 'DENY') {
        const matchedHardDeny = HARD_DENY_OPS.filter((op) => wildcardMatches(norm, op));
        if (matchedHardDeny.length > 0) {
          addViolation(
            'HARD_DENY_BYPASS',
            'HIGH',
            rawKey,
            `Wildcard rule '${rawKey}' (${decision}) overlaps hard-denied operations: ${matchedHardDeny.join(', ')}`,
            { matched_hard_deny: matchedHardDeny, decision },
          );
        }
      }
    }

    if (!normalizedMap.has(norm)) normalizedMap.set(norm, []);
    normalizedMap.get(norm).push({ rawKey, decision, rule });
  }

  // Detect normalized duplicates & contradictions in policy.rules
  for (const [norm, entries] of normalizedMap.entries()) {
    if (entries.length > 1) {
      const decisions = new Set(entries.map((e) => e.decision));
      if (decisions.size > 1) {
        addViolation(
          'RULE_CONTRADICTION',
          'HIGH',
          norm,
          `Contradictory rules for normalized operation '${norm}': ${entries.map((e) => `${e.rawKey}=${e.decision}`).join(', ')}`,
          { entries: entries.map((e) => ({ key: e.rawKey, decision: e.decision })) },
        );
      } else {
        addViolation(
          'DUPLICATE_NORMALIZED_KEY',
          'MEDIUM',
          norm,
          `Duplicate normalized rule keys for '${norm}': ${entries.map((e) => e.rawKey).join(', ')}`,
          { keys: entries.map((e) => e.rawKey) },
        );
      }
    }
  }

  // 5. Scan ordered array-form policy.rule_list (contradictions & shadowed rules)
  if (Array.isArray(policy.rule_list)) {
    const priorUnconditional = []; // { index, norm, decision, id }
    for (let i = 0; i < policy.rule_list.length; i++) {
      const r = policy.rule_list[i];
      const norm = normalizeOpKey(r?.op ?? r?.op_kind ?? r?.operation ?? '');
      const decision = extractRuleDecision(r);
      const id = r?.id || `rule_list[${i}]`;

      if (!norm) {
        addViolation('INVALID_RULE_KEY', 'HIGH', id, `Ordered rule at index ${i} missing op`);
        continue;
      }
      if (!decision || !VALID_DECISIONS.has(decision)) {
        addViolation('INVALID_DECISION', 'HIGH', id, `Ordered rule '${id}' has invalid decision '${decision}'`);
      }
      if (isOutOfScopeHardDeny(norm) && decision !== 'DENY') {
        addViolation('HARD_DENY_BYPASS', 'HIGH', id, `Ordered rule '${id}' weakens hard-denied op '${norm}' to '${decision}'`);
      }
      if (norm.includes('*') && decision !== 'DENY') {
        const matched = HARD_DENY_OPS.filter((op) => wildcardMatches(norm, op));
        if (matched.length > 0) {
          addViolation('HARD_DENY_BYPASS', 'HIGH', id, `Ordered wildcard rule '${id}' overlaps hard-denied ops: ${matched.join(', ')}`);
        }
      }

      // Check if shadowed by an earlier unconditional rule
      for (const prev of priorUnconditional) {
        const shadows = prev.norm === norm || wildcardMatches(prev.norm, norm);
        if (shadows) {
          if (prev.decision !== decision) {
            addViolation(
              'RULE_CONTRADICTION',
              'HIGH',
              id,
              `Ordered rule '${id}' (${norm}=${decision}) is contradicted & shadowed by earlier unconditional rule '${prev.id}' (${prev.norm}=${prev.decision})`,
              { shadowed_by: prev.id, index: i },
            );
          } else {
            addViolation(
              'SHADOWED_RULE',
              'MEDIUM',
              id,
              `Ordered rule '${id}' (${norm}=${decision}) is unreachable/shadowed by earlier unconditional rule '${prev.id}'`,
              { shadowed_by: prev.id, index: i },
            );
          }
          break;
        }
      }

      const isConditional = Boolean(r && (r.when || r.max_cost !== undefined || r.min_cost !== undefined || r.argRule));
      if (!isConditional) {
        priorUnconditional.push({ index: i, norm, decision, id });
      }
    }
  }

  const high = violations.filter((v) => v.severity === 'HIGH').length;
  const medium = violations.filter((v) => v.severity === 'MEDIUM').length;
  return {
    ok: violations.length === 0,
    code: violations.length === 0 ? 'POLICY_INVARIANTS_OK' : 'POLICY_INVARIANT_VIOLATION',
    violations,
    summary: {
      total_violations: violations.length,
      high,
      medium,
    },
  };
}

export function assertPolicyInvariants(policy, opts = {}) {
  const res = verifyPolicyInvariants(policy, opts);
  if (!res.ok) {
    const err = new Error(
      `Policy invariant verification failed with ${res.violations.length} violation(s): ` +
        res.violations.map((v) => `[${v.code}] ${v.message}`).join('; '),
    );
    err.code = 'POLICY_INVARIANT_VIOLATION';
    err.violations = res.violations;
    err.summary = res.summary;
    throw err;
  }
  return res;
}
