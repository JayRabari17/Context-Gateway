import type { DatabaseSync } from "node:sqlite";

export type AuditMode = "mcp" | "ui" | "doctor";
export type AuditDecision =
  | "allow"
  | "deny_unmapped"
  | "deny_scope"
  | "deny_schema_drift"
  | "error"
  | "allow_draft"
  | "queue_write"
  | "approve_write"
  | "reject_write"
  | "deny_write_policy"
  | "deny_recipient"
  | "deny_rate_limit"
  | "ui_mutation";

export const VALID_AUDIT_DECISIONS: ReadonlySet<AuditDecision> = new Set([
  "allow",
  "deny_unmapped",
  "deny_scope",
  "deny_schema_drift",
  "error",
  "allow_draft",
  "queue_write",
  "approve_write",
  "reject_write",
  "deny_write_policy",
  "deny_recipient",
  "deny_rate_limit",
  "ui_mutation",
]);

export interface AuditLogEntry {
  mode: AuditMode;
  workspaceId: string | null;
  attemptedPathHash: string;
  toolName: string;
  accountId?: string | null;
  scopeRef?: string | null;
  decision: AuditDecision;
  bytesReturned?: number;
  latencyMs?: number;
}

export interface AuditLogRow {
  log_id: number;
  ts: string;
  mode: AuditMode;
  workspace_id: string | null;
  attempted_path_hash: string;
  tool_name: string;
  account_id: string | null;
  scope_ref: string | null;
  decision: AuditDecision;
  bytes_returned: number;
  latency_ms: number;
}

function sanitizeAuditField(value: string | null | undefined, maxLen = 128): string | null {
  if (value === null || value === undefined) return null;
  // Strip C0/C1 control characters to prevent log injection and cap length
  const cleaned = value.replace(/[\u0000-\u001F\u007F-\u009F]/g, "").trim();
  if (!cleaned) return null;
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 3)}...` : cleaned;
}

/**
 * Metadata-only append-only audit logger.
 * Never logs raw email/chat text or unhashed unmapped filesystem paths.
 */
export class AuditLogger {
  private readonly insertStmt;

  constructor(private readonly db: DatabaseSync) {
    this.insertStmt = this.db.prepare(`
      INSERT INTO audit_logs (
        ts, mode, workspace_id, attempted_path_hash,
        tool_name, account_id, scope_ref, decision,
        bytes_returned, latency_ms
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
  }

  log(entry: AuditLogEntry): void {
    this.insertStmt.run(
      new Date().toISOString(),
      entry.mode,
      sanitizeAuditField(entry.workspaceId, 64),
      sanitizeAuditField(entry.attemptedPathHash, 64) ?? "unknown",
      sanitizeAuditField(entry.toolName, 64) ?? "unknown",
      sanitizeAuditField(entry.accountId, 64),
      sanitizeAuditField(entry.scopeRef, 128),
      entry.decision,
      Math.max(0, Math.floor(entry.bytesReturned ?? 0)),
      Math.max(0, Math.floor(entry.latencyMs ?? 0))
    );
  }

  listRecent(limit = 50): AuditLogRow[] {
    const safeLimit = Number.isFinite(limit) ? Math.max(1, Math.min(500, Math.floor(limit))) : 50;
    const stmt = this.db.prepare(
      `SELECT log_id, ts, mode, workspace_id, attempted_path_hash, tool_name, account_id, scope_ref, decision, bytes_returned, latency_ms
       FROM audit_logs
       ORDER BY log_id DESC
       LIMIT ?`
    );
    return stmt.all(safeLimit) as unknown as AuditLogRow[];
  }
}
