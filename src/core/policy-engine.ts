import type { DatabaseSync } from "node:sqlite";
import { normalizePathForComparison } from "./paths.js";

export type ProviderType =
  | "gmail_mcp"
  | "workiq_teams_mcp"
  | "gmail_direct"
  | "graph_teams_direct";

export type TransportType = "streamable_http" | "stdio" | "direct_api";

export type ScopeKind =
  | "gmail_thread"
  | "gmail_label"
  | "teams_chat"
  | "teams_channel";

export type CacheMode = "none" | "memory" | "encrypted_disk";
export type SanitizationMode =
  | "deterministic"
  | "quarantined_reader_external_only"
  | "quarantined_reader_all";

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
}

export interface OpaqueContextItem {
  context_id: string;
  source_type: ScopeKind;
  title: string;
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
  };
}

function mapScopeRow(row: JoinedScopeRow): AuthorizedScope {
  let args: string[] = [];
  try {
    const parsed = JSON.parse(row.args_json) as unknown;
    if (Array.isArray(parsed) && parsed.every((v) => typeof v === "string")) {
      args = parsed;
    }
  } catch {
    args = [];
  }

  return {
    contextId: row.mapping_id,
    workspaceId: row.workspace_id,
    accountId: row.account_id,
    providerType: row.provider_type,
    transportType: row.transport_type,
    endpointOrCmd: row.endpoint_or_cmd,
    args,
    credentialRef: row.credential_ref,
    pinnedSchemaHash: row.pinned_schema_hash,
    scopeKind: row.scope_kind,
    externalId: row.external_id,
    displayTitle: row.display_title,
    labelMaxThreads: row.label_max_threads,
    labelLookbackDays: row.label_lookback_days,
  };
}

/**
 * Pure policy engine binding an immutable canonical workspace path to its
 * authorized conversation scopes. Fails closed on unmapped workspaces or
 * cross-workspace context_id lookups.
 */
export class PolicyEngine {
  private readonly findWorkspaceStmt;
  private readonly listScopesStmt;
  private readonly getScopeByIdStmt;

  constructor(private readonly db: DatabaseSync) {
    this.findWorkspaceStmt = this.db.prepare(`
      SELECT workspace_id, canonical_path, git_remote_fingerprint, label,
             cache_mode, cache_ttl_seconds, max_messages_per_scope,
             max_response_chars, sanitization_mode, reader_llm_profile_id
      FROM workspaces
      WHERE canonical_path = ?
      LIMIT 1
    `);

    this.listScopesStmt = this.db.prepare(`
      SELECT sm.mapping_id, sm.workspace_id, sm.account_id,
             a.provider_type, a.transport_type, a.endpoint_or_cmd,
             a.args_json, a.credential_ref, a.pinned_schema_hash,
             sm.scope_kind, sm.external_id, sm.display_title,
             sm.label_max_threads, sm.label_lookback_days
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
             sm.label_max_threads, sm.label_lookback_days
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
      scopes: rows.map(mapScopeRow),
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
      scope: mapScopeRow(row),
    };
  }
}
