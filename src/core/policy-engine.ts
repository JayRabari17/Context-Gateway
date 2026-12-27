import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { normalizePathForComparison } from "./paths.js";

import { getProviderSpec, type ProviderType, type ScopeKind } from "../upstream/provider-catalog.js";
export type { ProviderType, ScopeKind };

export type TransportType = "streamable_http" | "stdio" | "direct_api";

export type CacheMode = "none" | "memory" | "encrypted_disk";
export type SanitizationMode =
  | "deterministic"
  | "quarantined_reader_external_only"
  | "quarantined_reader_all";

export type AccessMode = "read_only" | "draft_only" | "write_gated";
export type WriteActionKind = "create_draft" | "send_reply" | "post_message";
export type PendingWriteStatus = "pending" | "approved" | "rejected" | "expired" | "executed";
export type SourceTaintLevel = "clean" | "external_context_read";

const ACCESS_MODE_RANK: Record<AccessMode, number> = {
  read_only: 0,
  draft_only: 1,
  write_gated: 2,
};

/**
 * Strict lattice minimum: effective access mode can never exceed either the
 * workspace ceiling or the individual mapping's configured mode. Fails closed
 * to `read_only` on unknown values.
 */
export function computeEffectiveAccessMode(
  workspaceMax: AccessMode | string | null | undefined,
  mappingMode: AccessMode | string | null | undefined
): AccessMode {
  const wsRank =
    workspaceMax && workspaceMax in ACCESS_MODE_RANK
      ? ACCESS_MODE_RANK[workspaceMax as AccessMode]
      : 0;
  const mapRank =
    mappingMode && mappingMode in ACCESS_MODE_RANK
      ? ACCESS_MODE_RANK[mappingMode as AccessMode]
      : 0;
  const eff = Math.min(wsRank, mapRank);
  if (eff >= 2) return "write_gated";
  if (eff === 1) return "draft_only";
  return "read_only";
}

export interface WorkspacePolicy {
  workspaceId: string;
  canonicalPath: string;
  gitRemoteFingerprint: string | null;
  label: string;
  cacheMode: CacheMode;
  cacheTtlSeconds: number;
  maxMessagesPerScope: number;
  maxResponseChars: number;
  sanitizationMode: SanitizationMode;
  readerLlmProfileId: string | null;
  maxAccessMode: AccessMode;
  allowExternalRecipients: boolean;
  allowedRecipientDomains: string[];
  maxWritesPerHour: number;
  maxWriteBodyBytes: number;
}

export interface AuthorizedScope {
  contextId: string; // opaque mapping_id UUID
  workspaceId: string;
  accountId: string;
  providerType: ProviderType;
  transportType: TransportType;
  endpointOrCmd: string;
  args: string[];
  credentialRef: string;
  pinnedSchemaHash: string | null;
  scopeKind: ScopeKind;
  externalId: string;
  displayTitle: string;
  labelMaxThreads: number;
  labelLookbackDays: number;
  accessMode: AccessMode;
  effectiveAccessMode: AccessMode;
  allowedRecipients: string[];
  maxDraftsPerDay: number;
  maxSendsPerDay: number;
}

export interface OpaqueContextItem {
  context_id: string;
  source_type: ScopeKind;
  title: string;
  access_mode: AccessMode;
}

export interface PendingWriteActionRow {
  action_id: string;
  workspace_id: string;
  mapping_id: string;
  account_id: string;
  action_kind: WriteActionKind;
  recipients_json: string;
  subject: string;
  body_text: string;
  body_sha256: string;
  body_bytes: number;
  status: PendingWriteStatus;
  source_taint_level: SourceTaintLevel;
  created_at: number;
  expires_at: number;
  decided_at: number | null;
  decision_note: string | null;
}

export const UNMAPPED_WORKSPACE_MESSAGE =
  "UNMAPPED_WORKSPACE: No context is configured for the active workspace";

export const RESOURCE_NOT_FOUND_MESSAGE =
  "RESOURCE_NOT_FOUND: Requested context resource was not found";

interface WorkspaceRow {
  workspace_id: string;
  canonical_path: string;
  git_remote_fingerprint: string | null;
  label: string;
  cache_mode: CacheMode;
  cache_ttl_seconds: number;
  max_messages_per_scope: number;
  max_response_chars: number;
  sanitization_mode: SanitizationMode;
  reader_llm_profile_id: string | null;
  max_access_mode: AccessMode;
  allow_external_recipients: number;
  allowed_recipient_domains_json: string;
  max_writes_per_hour: number;
  max_write_body_bytes: number;
}

interface JoinedScopeRow {
  mapping_id: string;
  workspace_id: string;
  account_id: string;
  provider_type: ProviderType;
  transport_type: TransportType;
  endpoint_or_cmd: string;
  args_json: string;
  credential_ref: string;
  pinned_schema_hash: string | null;
  scope_kind: ScopeKind;
  external_id: string;
  display_title: string;
  label_max_threads: number;
  label_lookback_days: number;
  access_mode: AccessMode;
  allowed_recipients_json: string;
  max_drafts_per_day: number;
  max_sends_per_day: number;
}

function parseStringArrayJson(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      return parsed
        .filter((v): v is string => typeof v === "string" && v.trim().length > 0)
        .map((v) => v.trim());
    }
  } catch {
    return [];
  }
  return [];
}

function mapWorkspaceRow(row: WorkspaceRow): WorkspacePolicy {
  return {
    workspaceId: row.workspace_id,
    canonicalPath: row.canonical_path,
    gitRemoteFingerprint: row.git_remote_fingerprint,
    label: row.label,
    cacheMode: row.cache_mode,
    cacheTtlSeconds: row.cache_ttl_seconds,
    maxMessagesPerScope: row.max_messages_per_scope,
    maxResponseChars: row.max_response_chars,
    sanitizationMode: row.sanitization_mode,
    readerLlmProfileId: row.reader_llm_profile_id,
    maxAccessMode: row.max_access_mode ?? "read_only",
    allowExternalRecipients: Number(row.allow_external_recipients ?? 0) === 1,
    allowedRecipientDomains: parseStringArrayJson(row.allowed_recipient_domains_json).map((d) =>
      d.toLowerCase()
    ),
    maxWritesPerHour: row.max_writes_per_hour ?? 10,
    maxWriteBodyBytes: row.max_write_body_bytes ?? 16384,
  };
}

function mapScopeRow(row: JoinedScopeRow, workspaceMax: AccessMode): AuthorizedScope {
  const accessMode = row.access_mode ?? "read_only";
  return {
    contextId: row.mapping_id,
    workspaceId: row.workspace_id,
    accountId: row.account_id,
    providerType: row.provider_type,
    transportType: row.transport_type,
    endpointOrCmd: row.endpoint_or_cmd,
    args: parseStringArrayJson(row.args_json),
    credentialRef: row.credential_ref,
    pinnedSchemaHash: row.pinned_schema_hash,
    scopeKind: row.scope_kind,
    externalId: row.external_id,
    displayTitle: row.display_title,
    labelMaxThreads: row.label_max_threads,
    labelLookbackDays: row.label_lookback_days,
    accessMode,
    effectiveAccessMode: computeEffectiveAccessMode(workspaceMax, accessMode),
    allowedRecipients: parseStringArrayJson(row.allowed_recipients_json).map((r) =>
      r.toLowerCase()
    ),
    maxDraftsPerDay: row.max_drafts_per_day ?? 20,
    maxSendsPerDay: row.max_sends_per_day ?? 5,
  };
}

const SIMPLE_EMAIL_RE = /^[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})$/i;

export function normalizeRecipientAddress(raw: string): { email: string; domain: string } | null {
  const trimmed = raw.trim().toLowerCase();
  // Reject display-name spoofing or header injection characters
  if (/[\r\n<>,"';]/.test(trimmed)) return null;
  const match = SIMPLE_EMAIL_RE.exec(trimmed);
  if (!match?.[1]) return null;
  return { email: trimmed, domain: match[1].toLowerCase() };
}

export type WriteAuthorizationResult =
  | {
      ok: true;
      workspace: WorkspacePolicy;
      scope: AuthorizedScope;
      normalizedRecipients: string[];
      bodyBytes: number;
      bodySha256: string;
    }
  | {
      ok: false;
      code:
        | "UNMAPPED_WORKSPACE"
        | "RESOURCE_NOT_FOUND"
        | "WRITE_POLICY_DENIED"
        | "RECIPIENT_DENIED"
        | "BODY_TOO_LARGE"
        | "RATE_LIMIT_EXCEEDED";
      message: string;
      workspace: WorkspacePolicy | null;
      scope: AuthorizedScope | null;
    };

/**
 * Pure policy engine binding an immutable canonical workspace path to its
 * authorized conversation scopes and enforcing granular read/draft/write-gated
 * access rules. Fails closed on unmapped workspaces, cross-workspace probes,
 * unauthorized recipients, or rate/size limit violations.
 */
export class PolicyEngine {
  private readonly findWorkspaceStmt;
  private readonly listScopesStmt;
  private readonly getScopeByIdStmt;

  constructor(private readonly db: DatabaseSync) {
    this.findWorkspaceStmt = this.db.prepare(`
      SELECT workspace_id, canonical_path, git_remote_fingerprint, label,
             cache_mode, cache_ttl_seconds, max_messages_per_scope,
             max_response_chars, sanitization_mode, reader_llm_profile_id,
             max_access_mode, allow_external_recipients, allowed_recipient_domains_json,
             max_writes_per_hour, max_write_body_bytes
      FROM workspaces
      WHERE canonical_path = ?
      LIMIT 1
    `);

    this.listScopesStmt = this.db.prepare(`
      SELECT sm.mapping_id, sm.workspace_id, sm.account_id,
             a.provider_type, a.transport_type, a.endpoint_or_cmd,
             a.args_json, a.credential_ref, a.pinned_schema_hash,
             sm.scope_kind, sm.external_id, sm.display_title,
             sm.label_max_threads, sm.label_lookback_days,
             sm.access_mode, sm.allowed_recipients_json,
             sm.max_drafts_per_day, sm.max_sends_per_day
      FROM scope_mappings sm
      INNER JOIN accounts a ON a.account_id = sm.account_id
      WHERE sm.workspace_id = ?
        AND sm.enabled = 1
        AND a.status = 'active'
      ORDER BY sm.created_at ASC, sm.mapping_id ASC
    `);

    // Guardrail: Explicitly enforce mapping_id + workspace_id + enabled = 1
    this.getScopeByIdStmt = this.db.prepare(`
      SELECT sm.mapping_id, sm.workspace_id, sm.account_id,
             a.provider_type, a.transport_type, a.endpoint_or_cmd,
             a.args_json, a.credential_ref, a.pinned_schema_hash,
             sm.scope_kind, sm.external_id, sm.display_title,
             sm.label_max_threads, sm.label_lookback_days,
             sm.access_mode, sm.allowed_recipients_json,
             sm.max_drafts_per_day, sm.max_sends_per_day
      FROM scope_mappings sm
      INNER JOIN accounts a ON a.account_id = sm.account_id
      WHERE sm.mapping_id = ?
        AND sm.workspace_id = ?
        AND sm.enabled = 1
        AND a.status = 'active'
      LIMIT 1
    `);
  }

  getWorkspacePolicy(canonicalWorkspacePath: string): WorkspacePolicy | null {
    const normalized = normalizePathForComparison(canonicalWorkspacePath);
    const row = this.findWorkspaceStmt.get(normalized) as WorkspaceRow | undefined;
    return row ? mapWorkspaceRow(row) : null;
  }

  listAuthorizedScopes(
    canonicalWorkspacePath: string
  ):
    | { mapped: false; workspace: null; scopes: [] }
    | { mapped: true; workspace: WorkspacePolicy; scopes: AuthorizedScope[] } {
    const workspace = this.getWorkspacePolicy(canonicalWorkspacePath);
    if (!workspace) {
      return { mapped: false, workspace: null, scopes: [] };
    }
    const rows = this.listScopesStmt.all(workspace.workspaceId) as unknown as JoinedScopeRow[];
    return {
      mapped: true,
      workspace,
      scopes: rows.map((r) => mapScopeRow(r, workspace.maxAccessMode)),
    };
  }

  resolveAuthorizedScope(
    canonicalWorkspacePath: string,
    contextId: string
  ):
    | { ok: true; workspace: WorkspacePolicy; scope: AuthorizedScope }
    | { ok: false; reason: "unmapped_workspace" | "resource_not_found"; workspace: WorkspacePolicy | null } {
    const workspace = this.getWorkspacePolicy(canonicalWorkspacePath);
    if (!workspace) {
      return { ok: false, reason: "unmapped_workspace", workspace: null };
    }
    const row = this.getScopeByIdStmt.get(contextId, workspace.workspaceId) as
      | JoinedScopeRow
      | undefined;
    if (!row) {
      return { ok: false, reason: "resource_not_found", workspace };
    }
    return {
      ok: true,
      workspace,
      scope: mapScopeRow(row, workspace.maxAccessMode),
    };
  }

  /**
   * Authorizes a scoped draft or gated write action against:
   * 1. Workspace & mapping effective access mode lattice
   * 2. Body size limit (`maxWriteBodyBytes`)
   * 3. Recipient/domain allowlist (fail-closed for email scopes)
   * 4. Sliding-window rate limits (`maxWritesPerHour`, `maxDraftsPerDay`, `maxSendsPerDay`)
   */
  authorizeWriteAction(params: {
    canonicalWorkspacePath: string;
    contextId: string;
    actionKind: WriteActionKind;
    recipients: string[];
    bodyText: string;
    internalDomains?: ReadonlySet<string>;
    nowEpochSec?: number;
  }): WriteAuthorizationResult {
    const resolved = this.resolveAuthorizedScope(params.canonicalWorkspacePath, params.contextId);
    if (!resolved.ok) {
      return {
        ok: false,
        code: resolved.reason === "unmapped_workspace" ? "UNMAPPED_WORKSPACE" : "RESOURCE_NOT_FOUND",
        message:
          resolved.reason === "unmapped_workspace"
            ? UNMAPPED_WORKSPACE_MESSAGE
            : RESOURCE_NOT_FOUND_MESSAGE,
        workspace: resolved.workspace,
        scope: null,
      };
    }

    const { workspace, scope } = resolved;

    // 0. Provider capability matrix check (reject unsupported native drafts or writes on read-only providers)
    const providerSpec = getProviderSpec(scope.providerType);
    if (providerSpec) {
      if (params.actionKind === "create_draft" && !providerSpec.capabilities.draft) {
        return {
          ok: false,
          code: "WRITE_POLICY_DENIED",
          message: `WRITE_POLICY_DENIED: Provider '${scope.providerType}' does not support native draft_only actions.`,
          workspace,
          scope,
        };
      }
      if (params.actionKind !== "create_draft" && !providerSpec.capabilities.writeGated) {
        return {
          ok: false,
          code: "WRITE_POLICY_DENIED",
          message: `WRITE_POLICY_DENIED: Provider '${scope.providerType}' is strictly read-only.`,
          workspace,
          scope,
        };
      }
    }

    // 1. Access mode lattice check
    const requiredMode: AccessMode =
      params.actionKind === "create_draft" ? "draft_only" : "write_gated";
    if (ACCESS_MODE_RANK[scope.effectiveAccessMode] < ACCESS_MODE_RANK[requiredMode]) {
      return {
        ok: false,
        code: "WRITE_POLICY_DENIED",
        message: `WRITE_POLICY_DENIED: Scope effective access mode '${scope.effectiveAccessMode}' does not permit '${params.actionKind}' (requires '${requiredMode}').`,
        workspace,
        scope,
      };
    }

    // 2. Body byte size check
    const bodyBytes = Buffer.byteLength(params.bodyText, "utf8");
    if (bodyBytes <= 0) {
      return {
        ok: false,
        code: "WRITE_POLICY_DENIED",
        message: "WRITE_POLICY_DENIED: Message body cannot be empty.",
        workspace,
        scope,
      };
    }
    if (bodyBytes > workspace.maxWriteBodyBytes) {
      return {
        ok: false,
        code: "BODY_TOO_LARGE",
        message: `BODY_TOO_LARGE: Body size (${bodyBytes} bytes) exceeds workspace cap (${workspace.maxWriteBodyBytes} bytes).`,
        workspace,
        scope,
      };
    }

    // 3. Recipient allowlist check (required for email scopes; optional/target-bound for Teams scopes)
    const normalizedRecipients: string[] = [];
    const isEmailScope = scope.scopeKind === "gmail_thread" || scope.scopeKind === "gmail_label";

    if (isEmailScope) {
      if (params.recipients.length === 0) {
        return {
          ok: false,
          code: "RECIPIENT_DENIED",
          message: "RECIPIENT_DENIED: At least one allowlisted recipient email is required.",
          workspace,
          scope,
        };
      }

      const allowedExact = new Set(scope.allowedRecipients);
      const allowedDomains = new Set(workspace.allowedRecipientDomains);
      const internalDomains = params.internalDomains ?? new Set<string>();

      for (const rawRecipient of params.recipients) {
        const parsed = normalizeRecipientAddress(rawRecipient);
        if (!parsed) {
          return {
            ok: false,
            code: "RECIPIENT_DENIED",
            message: `RECIPIENT_DENIED: Invalid or unsafe recipient address '${rawRecipient}'.`,
            workspace,
            scope,
          };
        }

        const inExactAllowlist = allowedExact.has(parsed.email);
        const inDomainAllowlist = allowedDomains.has(parsed.domain);
        const isInternal = internalDomains.has(parsed.domain);

        if (!inExactAllowlist && !inDomainAllowlist) {
          return {
            ok: false,
            code: "RECIPIENT_DENIED",
            message: `RECIPIENT_DENIED: Recipient '${parsed.email}' is not in the workspace or mapping allowlist.`,
            workspace,
            scope,
          };
        }

        if (!workspace.allowExternalRecipients && !isInternal && !inExactAllowlist && !inDomainAllowlist) {
          return {
            ok: false,
            code: "RECIPIENT_DENIED",
            message: `RECIPIENT_DENIED: External recipient '${parsed.email}' is blocked by workspace policy.`,
            workspace,
            scope,
          };
        }

        if (!workspace.allowExternalRecipients && internalDomains.size > 0 && !isInternal && !inExactAllowlist) {
          return {
            ok: false,
            code: "RECIPIENT_DENIED",
            message: `RECIPIENT_DENIED: External domain '${parsed.domain}' is blocked because allow_external_recipients is disabled.`,
            workspace,
            scope,
          };
        }

        normalizedRecipients.push(parsed.email);
      }
    }

    // 4. Sliding-window rate limits
    const nowEpochSec = params.nowEpochSec ?? Math.floor(Date.now() / 1000);
    const oneHourAgoIso = new Date((nowEpochSec - 3600) * 1000).toISOString();
    const oneDayAgoIso = new Date((nowEpochSec - 86400) * 1000).toISOString();

    const hourlyCountRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM audit_logs
         WHERE workspace_id = ?
           AND decision IN ('allow_draft', 'queue_write', 'approve_write')
           AND ts >= ?`
      )
      .get(workspace.workspaceId, oneHourAgoIso) as { cnt: number };

    if ((hourlyCountRow?.cnt ?? 0) >= workspace.maxWritesPerHour) {
      return {
        ok: false,
        code: "RATE_LIMIT_EXCEEDED",
        message: `RATE_LIMIT_EXCEEDED: Workspace hourly write limit (${workspace.maxWritesPerHour}/hr) reached.`,
        workspace,
        scope,
      };
    }

    const dailyDecision = params.actionKind === "create_draft" ? "allow_draft" : "queue_write";
    const dailyCap =
      params.actionKind === "create_draft" ? scope.maxDraftsPerDay : scope.maxSendsPerDay;
    const dailyCountRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM audit_logs
         WHERE workspace_id = ?
           AND scope_ref = ?
           AND decision = ?
           AND ts >= ?`
      )
      .get(workspace.workspaceId, scope.contextId, dailyDecision, oneDayAgoIso) as { cnt: number };

    if ((dailyCountRow?.cnt ?? 0) >= dailyCap) {
      return {
        ok: false,
        code: "RATE_LIMIT_EXCEEDED",
        message: `RATE_LIMIT_EXCEEDED: Mapping daily ${params.actionKind} limit (${dailyCap}/day) reached.`,
        workspace,
        scope,
      };
    }

    const bodySha256 = crypto.createHash("sha256").update(params.bodyText, "utf8").digest("hex");
    return {
      ok: true,
      workspace,
      scope,
      normalizedRecipients,
      bodyBytes,
      bodySha256,
    };
  }

  enqueuePendingWrite(params: {
    workspaceId: string;
    mappingId: string;
    accountId: string;
    actionKind: WriteActionKind;
    recipients: string[];
    subject: string;
    bodyText: string;
    bodySha256: string;
    bodyBytes: number;
    sourceTaintLevel: SourceTaintLevel;
    ttlSeconds?: number;
  }): PendingWriteActionRow {
    const actionId = crypto.randomUUID();
    const nowSec = Math.floor(Date.now() / 1000);
    const expiresAt = nowSec + (params.ttlSeconds ?? 3600);

    this.db
      .prepare(
        `INSERT INTO pending_write_actions (
           action_id, workspace_id, mapping_id, account_id, action_kind,
           recipients_json, subject, body_text, body_sha256, body_bytes,
           status, source_taint_level, created_at, expires_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`
      )
      .run(
        actionId,
        params.workspaceId,
        params.mappingId,
        params.accountId,
        params.actionKind,
        JSON.stringify(params.recipients),
        params.subject,
        params.bodyText,
        params.bodySha256,
        params.bodyBytes,
        params.sourceTaintLevel,
        nowSec,
        expiresAt
      );

    return this.getPendingWriteById(actionId)!;
  }

  getPendingWriteById(actionId: string): PendingWriteActionRow | null {
    const row = this.db
      .prepare("SELECT * FROM pending_write_actions WHERE action_id = ? LIMIT 1")
      .get(actionId) as PendingWriteActionRow | undefined;
    return row ?? null;
  }

  listPendingWrites(workspaceId?: string): PendingWriteActionRow[] {
    if (workspaceId) {
      return this.db
        .prepare(
          `SELECT * FROM pending_write_actions
           WHERE workspace_id = ?
           ORDER BY created_at DESC LIMIT 100`
        )
        .all(workspaceId) as unknown as PendingWriteActionRow[];
    }
    return this.db
      .prepare("SELECT * FROM pending_write_actions ORDER BY created_at DESC LIMIT 100")
      .all() as unknown as PendingWriteActionRow[];
  }

  markPendingWriteDecision(
    actionId: string,
    status: "approved" | "rejected" | "executed" | "expired",
    note?: string
  ): void {
    this.db
      .prepare(
        `UPDATE pending_write_actions
         SET status = ?, decided_at = ?, decision_note = ?
         WHERE action_id = ?`
      )
      .run(status, Math.floor(Date.now() / 1000), note ?? null, actionId);
  }
}
