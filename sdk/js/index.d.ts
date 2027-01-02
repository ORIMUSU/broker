// TypeScript declarations for ORIMUSU Broker v0.5 Thin JS/ESM SDK Client.

export type ReadbackStatus = 'MATCH' | 'MISMATCH' | 'UNVERIFIED';

export interface ReadbackResult {
  status: ReadbackStatus;
  source?: 'readback_hook' | 'executor' | 'none';
  detail?: string;
  observed?: unknown;
  at?: string;
}

export interface HealthResponse {
  ok: true;
  api_version: 'v1';
  version: string;
  surface: 'http';
  bind: '127.0.0.1';
  port: number;
  profile: 'light' | 'strict';
  hmac_journal: boolean;
}

export interface GrantSummary {
  grant_id: string;
  agent: string;
  op_kind: string;
  target_kind: string;
  target_pattern: string;
  max_uses: number;
  used_count: number;
  remaining_uses: number;
  budget: {
    metric: string;
    unit: string;
    max_total: number;
    max_per_op: number;
    per_window?: { window_s: number; max_amount: number };
  };
  total_spent: number;
  remaining_total: number;
  allow_high_risk: boolean;
  issued_at: string;
  expires_at: string;
  active: boolean;
}

export interface DenySummary {
  target_hash: string;
  server: string | null;
  tool: string | null;
  args_sha256: string | null;
  card_id: string | null;
  code: string;
  do_not_retry: true;
  at: string | null;
  reason: string | null;
}

export interface ExecutedActionResponse {
  ok: true;
  status: 'executed';
  decision: 'ALLOW' | 'LOGGED' | 'GRANT' | 'APPROVE';
  server: string;
  tool: string;
  args_sha256: string;
  result: unknown;
  readback: ReadbackResult;
  grant_id?: string;
  remaining_uses?: number;
  remaining_total?: number;
  card_id?: string;
  rule_id?: string | null;
  reason?: string;
  risk?: string;
}

export interface PendingApprovalResponse {
  ok: true;
  status: 'pending_approval';
  decision: 'APPROVE';
  card_id: string;
  card_sha256: string;
  expires_at: string;
  policy: {
    rule_id: string | null;
    reason: string;
    action: 'APPROVE';
    risk: string;
    grant_fallback?: string;
  };
  server: string;
  tool: string;
  args_sha256: string;
  preview: string;
}

export type ProposeActionResponse = ExecutedActionResponse | PendingApprovalResponse;

export interface ApprovalStatusResponse {
  ok: true;
  card_id: string;
  state: 'pending' | 'approved' | 'denied' | 'used' | 'expired' | 'tampered' | 'invalid_signature';
  card_sha256?: string;
  server?: string;
  tool?: string;
  args_sha256?: string;
  expires_at?: string;
  policy?: PendingApprovalResponse['policy'] | null;
  reason_code?: string;
  do_not_retry?: boolean;
  denied_at?: string | null;
  reason?: string | null;
}

export class BrokerError extends Error {
  status: number;
  code: string;
  body: unknown;
  constructor(message: string, opts?: { status?: number; code?: string; body?: unknown });
}

export class BrokerAuthError extends BrokerError {}

export class BrokerDeniedError extends BrokerError {
  reasonCode: string;
  doNotRetry: boolean;
}

export class BrokerApprovalPendingError extends BrokerError {
  cardId: string | null;
  cardSha256: string | null;
  expiresAt: string | null;
  policy: PendingApprovalResponse['policy'] | null;
}

export class BrokerConflictError extends BrokerError {}

export interface ClientOptions {
  baseUrl: string;
  token: string;
  timeoutMs?: number;
}

export class OrimusuBrokerClient {
  constructor(options: ClientOptions);
  health(): Promise<HealthResponse>;
  listGrants(): Promise<GrantSummary[]>;
  listDenies(): Promise<DenySummary[]>;
  proposeAction(input: { server: string; tool: string; args: Record<string, unknown>; idempotencyKey?: string }): Promise<ProposeActionResponse>;
  getApproval(cardId: string, opts?: { waitMs?: number }): Promise<ApprovalStatusResponse>;
  waitForApproval(cardId: string, opts?: { timeoutMs?: number; pollIntervalMs?: number }): Promise<ApprovalStatusResponse>;
  executeApproved(cardId: string, opts?: { expectedArgsSha256?: string }): Promise<ExecutedActionResponse>;
  runGuardedAction(input: {
    server: string;
    tool: string;
    args: Record<string, unknown>;
    idempotencyKey?: string;
    waitForApproval?: boolean;
    timeoutMs?: number;
  }): Promise<ExecutedActionResponse>;
}
