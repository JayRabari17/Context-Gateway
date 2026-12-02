import type { DatabaseSync } from "node:sqlite";

export type AuditMode = "mcp" | "ui" | "doctor";
export type AuditDecision =
  | "allow"
  | "deny_unmapped"
  | "deny_scope"
  | "deny_schema_drift"
  | "error";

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
      entry.workspaceId,
      entry.attemptedPathHash,
      entry.toolName,
      entry.accountId ?? null,
      entry.scopeRef ?? null,
      entry.decision,
      entry.bytesReturned ?? 0,
      entry.latencyMs ?? 0
    );
  }

  listRecent(limit = 50): AuditLogRow[] {
    const stmt = this.db.prepare(
      `SELECT log_id, ts, mode, workspace_id, attempted_path_hash, tool_name, account_id, scope_ref, decision, bytes_returned, latency_ms
       FROM audit_logs
       ORDER BY log_id DESC
       LIMIT ?`
    );
    return stmt.all(limit) as unknown as AuditLogRow[];
  }
}
