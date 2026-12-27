import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { IncomingMessage, ServerResponse } from "node:http";
import { z } from "zod";
import { AuditLogger } from "../core/audit.js";
import { PolicyEngine, type AccessMode } from "../core/policy-engine.js";
import { DeterministicSanitizer, sanitizeMessage } from "../core/sanitizer.js";
import { resolveCanonicalWorkspace } from "../core/workspace-resolver.js";
import type { GatewayDatabase } from "../storage/db.js";
import type { SecretStore } from "../storage/secrets.js";
import { GoogleGmailMcpAdapter } from "../upstream/adapters/google-gmail-mcp.js";
import { MockUpstreamMcpServer } from "../upstream/adapters/mock-mcp.js";
import { WorkIqTeamsMcpAdapter } from "../upstream/adapters/workiq-teams-mcp.js";
import {
  probeAndComputeSchemaHash,
  type UpstreamTransportSpec,
} from "../upstream/mcp-client-pool.js";
import { resolveBearerTokenFromVault } from "../upstream/oauth.js";
import {
  ALL_PROVIDER_TYPES,
  ALL_SCOPE_KINDS,
  getProviderSpec,
  serializeCatalogForUi,
  validateScopeForProvider,
  type ProviderType,
  type ScopeKind,
} from "../upstream/provider-catalog.js";
import type { GatewayProviderRegistry } from "../upstream/registry.js";
import { assertSafeUpstreamUrl } from "../upstream/safe-http.js";

const AccessModeSchema = z.enum(["read_only", "draft_only", "write_gated"]);

const CreateAccountSchema = z.object({
  accountId: z.string().min(2).max(80).regex(/^[A-Za-z0-9:_-]+$/),
  providerType: z.enum(ALL_PROVIDER_TYPES as [ProviderType, ...ProviderType[]]),
  transportType: z.enum(["streamable_http", "stdio"]).default("streamable_http"),
  endpointOrCmd: z.string().min(1),
  args: z.array(z.string()).optional(),
  displayName: z.string().min(1).max(120),
  accessToken: z.string().optional(),
  pinnedSchemaHash: z.string().optional(),
});

const CreateWorkspaceSchema = z.object({
  canonicalPath: z.string().min(1),
  label: z.string().min(1).max(120),
  cacheMode: z.enum(["none", "memory", "encrypted_disk"]).default("memory"),
  cacheTtlSeconds: z.number().int().min(0).max(86400).default(300),
  maxMessagesPerScope: z.number().int().min(1).max(50).default(25),
  maxResponseChars: z.number().int().min(1000).max(200000).default(40000),
  maxAccessMode: AccessModeSchema.default("read_only"),
  allowExternalRecipients: z.boolean().default(false),
  allowedRecipientDomains: z.array(z.string().min(1).max(120)).max(50).default([]),
  maxWritesPerHour: z.number().int().min(0).max(100).default(10),
  maxWriteBodyBytes: z.number().int().min(256).max(131072).default(16384),
});

const PatchWorkspaceSchema = z.object({
  label: z.string().min(1).max(120).optional(),
  cacheMode: z.enum(["none", "memory", "encrypted_disk"]).optional(),
  cacheTtlSeconds: z.number().int().min(0).max(86400).optional(),
  maxMessagesPerScope: z.number().int().min(1).max(50).optional(),
  maxResponseChars: z.number().int().min(1000).max(200000).optional(),
  maxAccessMode: AccessModeSchema.optional(),
  allowExternalRecipients: z.boolean().optional(),
  allowedRecipientDomains: z.array(z.string().min(1).max(120)).max(50).optional(),
  maxWritesPerHour: z.number().int().min(0).max(100).optional(),
  maxWriteBodyBytes: z.number().int().min(256).max(131072).optional(),
});

const CreateMappingSchema = z.object({
  workspaceId: z.string().min(1),
  accountId: z.string().min(1),
  scopeKind: z.enum(ALL_SCOPE_KINDS as [ScopeKind, ...ScopeKind[]]),
  externalId: z.string().min(1).max(256),
  displayTitle: z.string().min(1).max(160),
  labelMaxThreads: z.number().int().min(1).max(50).default(10),
  labelLookbackDays: z.number().int().min(1).max(365).default(30),
  accessMode: AccessModeSchema.default("read_only"),
  allowedRecipients: z.array(z.string().min(3).max(254)).max(50).default([]),
  maxDraftsPerDay: z.number().int().min(0).max(200).default(20),
  maxSendsPerDay: z.number().int().min(0).max(50).default(5),
});

const PatchMappingSchema = z.object({
  displayTitle: z.string().min(1).max(160).optional(),
  enabled: z.boolean().optional(),
  accessMode: AccessModeSchema.optional(),
  allowedRecipients: z.array(z.string().min(3).max(254)).max(50).optional(),
  labelMaxThreads: z.number().int().min(1).max(50).optional(),
  labelLookbackDays: z.number().int().min(1).max(365).optional(),
});

const PreviewSchema = z.object({
  workspaceId: z.string().min(1),
  contextId: z.string().min(1),
  limit: z.number().int().min(1).max(50).optional(),
});

const ApprovalDecisionSchema = z.object({
  note: z.string().max(240).optional(),
});

export interface UiRouteContext {
  gatewayDb: GatewayDatabase;
  secretStore: SecretStore;
  providerRegistry?: GatewayProviderRegistry;
  initialWorkspacePath?: string;
  idleTimeoutMs?: number;
  onShutdownRequested: () => void;
  upstreamTransportFactory?: (account: {
    accountId: string;
    providerType: ProviderType;
    transportType: "streamable_http" | "stdio";
    endpointOrCmd: string;
    args: string[];
    credentialRef: string;
  }) => UpstreamTransportSpec;
}

export function buildIdeConfigSnippets(canonicalPath: string): Record<string, string> {
  return {
    cursor: JSON.stringify(
      {
        mcpServers: {
          "context-gateway": {
            command: "npx",
            args: ["-y", "@jayrabari/context-gateway", "mcp", "--workspace", canonicalPath],
          },
        },
      },
      null,
      2
    ),
    claudeCode: `claude mcp add --transport stdio context-gateway -- npx -y @jayrabari/context-gateway mcp --workspace "${canonicalPath}"`,
    zed: JSON.stringify(
      {
        context_servers: {
          "context-gateway": {
            command: "context-gateway",
            args: ["mcp", "--workspace", canonicalPath],
          },
        },
      },
      null,
      2
    ),
  };
}

export async function readJsonBody(req: IncomingMessage, maxBytes = 65536): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new Error("Request body too large");
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString("utf8").trim();
  if (!text) return {};
  return JSON.parse(text);
}

export function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(body);
}

export async function handleApiRoute(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  ctx: UiRouteContext
): Promise<void> {
  const { db } = ctx.gatewayDb;
  const audit = new AuditLogger(db);
  const policyEngine = new PolicyEngine(db);
  const method = req.method ?? "GET";
  const pathname = url.pathname;

  if (method === "GET" && pathname === "/api/state") {
    const accounts = db
      .prepare(
        `SELECT account_id, provider_type, display_name, transport_type, endpoint_or_cmd, pinned_schema_hash, schema_pinned_at, status
         FROM accounts ORDER BY account_id ASC`
      )
      .all();
    const workspaces = db
      .prepare(
        `SELECT workspace_id, canonical_path, git_remote_fingerprint, label, cache_mode,
                cache_ttl_seconds, max_messages_per_scope, max_response_chars,
                max_access_mode, allow_external_recipients, allowed_recipient_domains_json,
                max_writes_per_hour, max_write_body_bytes
         FROM workspaces ORDER BY label ASC`
      )
      .all();
    const mappings = db
      .prepare(
        `SELECT mapping_id, workspace_id, account_id, scope_kind, external_id, display_title,
                label_max_threads, label_lookback_days, enabled,
                access_mode, allowed_recipients_json, max_drafts_per_day, max_sends_per_day
         FROM scope_mappings ORDER BY created_at DESC`
      )
      .all();
    const pendingWrites = policyEngine.listPendingWrites();
    const auditLogs = audit.listRecent(50);
    sendJson(res, 200, {
      accounts,
      workspaces,
      mappings,
      pendingWrites,
      auditLogs,
      catalog: serializeCatalogForUi(),
      initialWorkspacePath: ctx.initialWorkspacePath ?? "",
      idleTimeoutMs: ctx.idleTimeoutMs ?? 300000,
    });
    return;
  }

  // --- 1-Click Interactive Demo Sandbox Bootstrap ---
  if (method === "POST" && pathname === "/api/demo/bootstrap") {
    const now = new Date().toISOString();
    const expectedHash = await MockUpstreamMcpServer.computeExpectedSchemaHash();
    const demoAccountId = "mock:demo";
    db.prepare(
      `INSERT INTO accounts (account_id, provider_type, display_name, transport_type, endpoint_or_cmd, args_json, credential_ref, pinned_schema_hash, schema_pinned_at, status, created_at, updated_at)
       VALUES (?, 'mock_mcp', 'Demo Sandbox (Gmail + Teams)', 'stdio', 'mock-in-memory', '[]', 'cred:mock:demo', ?, ?, 'active', ?, ?)
       ON CONFLICT(account_id) DO UPDATE SET
         pinned_schema_hash = excluded.pinned_schema_hash,
         schema_pinned_at = excluded.schema_pinned_at,
         status = 'active',
         updated_at = excluded.updated_at`
    ).run(demoAccountId, expectedHash, now, now, now);

    // Ensure a real existing demo workspace directory
    let demoDir = ctx.initialWorkspacePath;
    if (!demoDir || !fs.existsSync(demoDir)) {
      demoDir = path.join(os.tmpdir(), "context-gateway-demo-acme");
      fs.mkdirSync(demoDir, { recursive: true });
    }
    const resolved = resolveCanonicalWorkspace({ workspaceFlag: demoDir });
    const existingWs = db
      .prepare("SELECT workspace_id FROM workspaces WHERE canonical_path = ?")
      .get(resolved.canonicalPath) as { workspace_id: string } | undefined;

    const workspaceId = existingWs?.workspace_id ?? crypto.randomUUID();
    db.prepare(
      `INSERT INTO workspaces (
         workspace_id, canonical_path, git_remote_fingerprint, label, cache_mode,
         cache_ttl_seconds, max_messages_per_scope, max_response_chars, sanitization_mode,
         max_access_mode, allow_external_recipients, allowed_recipient_domains_json,
         max_writes_per_hour, max_write_body_bytes, created_at, updated_at
       ) VALUES (?, ?, ?, 'ACME Payments API (Demo)', 'memory', 300, 25, 40000, 'deterministic', 'write_gated', 0, '["internal.dev"]', 10, 16384, ?, ?)
       ON CONFLICT(canonical_path) DO UPDATE SET
         max_access_mode = 'write_gated',
         allowed_recipient_domains_json = '["internal.dev"]',
         updated_at = excluded.updated_at`
    ).run(workspaceId, resolved.canonicalPath, resolved.gitRemoteFingerprint, now, now);

    const demoMappings: Array<{
      scopeKind: "gmail_thread" | "gmail_label" | "teams_chat" | "teams_channel";
      externalId: string;
      title: string;
      accessMode: AccessMode;
      allowedRecipients: string[];
    }> = [
      {
        scopeKind: "gmail_thread",
        externalId: "thread-acme-101",
        title: "ACME Payment Webhook Spec",
        accessMode: "draft_only",
        allowedRecipients: ["alice@internal.dev"],
      },
      {
        scopeKind: "teams_chat",
        externalId: "teams-chat-55",
        title: "ACME Incident War Room",
        accessMode: "write_gated",
        allowedRecipients: [],
      },
      {
        scopeKind: "teams_channel",
        externalId: "team-eng-01:chan-api-design",
        title: "Engineering / API Design",
        accessMode: "read_only",
        allowedRecipients: [],
      },
    ];

    let teamsMappingId = "";
    for (const m of demoMappings) {
      const existing = db
        .prepare(
          `SELECT mapping_id FROM scope_mappings
           WHERE workspace_id = ? AND account_id = ? AND scope_kind = ? AND external_id = ?`
        )
        .get(workspaceId, demoAccountId, m.scopeKind, m.externalId) as
        | { mapping_id: string }
        | undefined;
      const mid = existing?.mapping_id ?? crypto.randomUUID();
      if (m.scopeKind === "teams_chat") teamsMappingId = mid;

      db.prepare(
        `INSERT INTO scope_mappings (
           mapping_id, workspace_id, account_id, scope_kind, external_id, display_title,
           label_max_threads, label_lookback_days, enabled, access_mode, allowed_recipients_json, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, 10, 30, 1, ?, ?, ?)
         ON CONFLICT(workspace_id, account_id, scope_kind, external_id) DO UPDATE SET
           access_mode = excluded.access_mode,
           allowed_recipients_json = excluded.allowed_recipients_json,
           enabled = 1`
      ).run(
        mid,
        workspaceId,
        demoAccountId,
        m.scopeKind,
        m.externalId,
        m.title,
        m.accessMode,
        JSON.stringify(m.allowedRecipients),
        now
      );
    }

    // Seed 1 pending write approval item if none pending yet
    const existingPending = policyEngine
      .listPendingWrites(workspaceId)
      .filter((p) => p.status === "pending");
    if (existingPending.length === 0 && teamsMappingId) {
      const sampleBody =
        "Verified HMAC-SHA256 webhook signature check in staging; pool limit 40 is holding steady.";
      policyEngine.enqueuePendingWrite({
        workspaceId,
        mappingId: teamsMappingId,
        accountId: demoAccountId,
        actionKind: "post_message",
        recipients: [],
        subject: "ACME Incident War Room Update",
        bodyText: sampleBody,
        bodySha256: crypto.createHash("sha256").update(sampleBody, "utf8").digest("hex"),
        bodyBytes: Buffer.byteLength(sampleBody, "utf8"),
        sourceTaintLevel: "external_context_read",
      });
    }

    audit.log({
      mode: "ui",
      workspaceId,
      attemptedPathHash: resolved.pathHash,
      toolName: "ui_demo_bootstrap",
      accountId: demoAccountId,
      decision: "ui_mutation",
    });

    sendJson(res, 200, { ok: true, workspaceId, accountId: demoAccountId });
    return;
  }

  // --- Accounts ---
  if (method === "POST" && pathname === "/api/accounts") {
    const body = CreateAccountSchema.parse(await readJsonBody(req));
    const spec = getProviderSpec(body.providerType);
    if (spec && body.transportType === "streamable_http" && spec.hostAllowlist.length > 0) {
      try {
        assertSafeUpstreamUrl(body.endpointOrCmd, spec.hostAllowlist);
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : "Disallowed upstream endpoint URL" });
        return;
      }
    }
    const credentialRef = `cred:${body.accountId}`;
    const now = new Date().toISOString();
    let pinnedHash = body.pinnedSchemaHash ?? null;
    if (body.providerType === "mock_mcp" && !pinnedHash) {
      pinnedHash = await MockUpstreamMcpServer.computeExpectedSchemaHash();
    }

    db.prepare(
      `INSERT INTO accounts (account_id, provider_type, display_name, transport_type, endpoint_or_cmd, args_json, credential_ref, pinned_schema_hash, schema_pinned_at, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
       ON CONFLICT(account_id) DO UPDATE SET
         provider_type = excluded.provider_type,
         display_name = excluded.display_name,
         transport_type = excluded.transport_type,
         endpoint_or_cmd = excluded.endpoint_or_cmd,
         args_json = excluded.args_json,
         pinned_schema_hash = COALESCE(excluded.pinned_schema_hash, accounts.pinned_schema_hash),
         schema_pinned_at = CASE WHEN excluded.pinned_schema_hash IS NOT NULL THEN excluded.schema_pinned_at ELSE accounts.schema_pinned_at END,
         updated_at = excluded.updated_at`
    ).run(
      body.accountId,
      body.providerType,
      body.displayName,
      body.transportType,
      body.endpointOrCmd,
      JSON.stringify(body.args ?? []),
      credentialRef,
      pinnedHash,
      pinnedHash ? now : null,
      now,
      now
    );

    if (body.accessToken && body.accessToken.trim()) {
      await ctx.secretStore.setSecret(credentialRef, body.accessToken.trim());
    }

    audit.log({
      mode: "ui",
      workspaceId: null,
      attemptedPathHash: "ui",
      toolName: "ui_upsert_account",
      accountId: body.accountId,
      decision: "allow",
    });

    sendJson(res, 200, { ok: true, accountId: body.accountId, pinnedSchemaHash: pinnedHash });
    return;
  }

  const pinMatch = /^\/api\/accounts\/([^/]+)\/pin$/.exec(pathname);
  if (method === "POST" && pinMatch?.[1]) {
    const accountId = decodeURIComponent(pinMatch[1]);
    const row = db
      .prepare(
        `SELECT account_id, provider_type, transport_type, endpoint_or_cmd, args_json, credential_ref
         FROM accounts WHERE account_id = ?`
      )
      .get(accountId) as
      | {
          account_id: string;
          provider_type: ProviderType;
          transport_type: "streamable_http" | "stdio";
          endpoint_or_cmd: string;
          args_json: string;
          credential_ref: string;
        }
      | undefined;
    if (!row) {
      sendJson(res, 404, { error: "Account not found" });
      return;
    }

    let schemaHash: string;
    const restAdapterForPin = ctx.providerRegistry?.resolveRestAdapter(row.provider_type);
    if (restAdapterForPin) {
      schemaHash = `direct_rest:${row.provider_type}:v1`;
    } else if (row.provider_type === "mock_mcp") {
      schemaHash = await MockUpstreamMcpServer.computeExpectedSchemaHash();
    } else {
      const args = JSON.parse(row.args_json) as string[];
      const transportSpec: UpstreamTransportSpec = ctx.upstreamTransportFactory
        ? ctx.upstreamTransportFactory({
            accountId: row.account_id,
            providerType: row.provider_type,
            transportType: row.transport_type,
            endpointOrCmd: row.endpoint_or_cmd,
            args,
            credentialRef: row.credential_ref,
          })
        : row.transport_type === "stdio"
          ? { type: "stdio", command: row.endpoint_or_cmd, args }
          : {
              type: "streamable_http",
              url: row.endpoint_or_cmd,
              getAccessToken: () =>
                resolveBearerTokenFromVault(ctx.secretStore, row.credential_ref),
            };

      const probed = await probeAndComputeSchemaHash(transportSpec);
      schemaHash = probed.schemaHash;
    }

    const now = new Date().toISOString();
    db.prepare(
      `UPDATE accounts SET pinned_schema_hash = ?, schema_pinned_at = ?, updated_at = ? WHERE account_id = ?`
    ).run(schemaHash, now, now, accountId);

    audit.log({
      mode: "ui",
      workspaceId: null,
      attemptedPathHash: "ui",
      toolName: "ui_pin_schema",
      accountId,
      decision: "ui_mutation",
    });

    sendJson(res, 200, { ok: true, accountId, pinnedSchemaHash: schemaHash });
    return;
  }

  const delAccountMatch = /^\/api\/accounts\/([^/]+)$/.exec(pathname);
  if (method === "DELETE" && delAccountMatch?.[1]) {
    const accountId = decodeURIComponent(delAccountMatch[1]);
    const depCount = db
      .prepare("SELECT COUNT(*) AS cnt FROM scope_mappings WHERE account_id = ?")
      .get(accountId) as { cnt: number };
    if ((depCount?.cnt ?? 0) > 0) {
      sendJson(res, 409, {
        error: `Cannot remove account '${accountId}' while ${depCount.cnt} scope mapping(s) still reference it. Unmap them first.`,
      });
      return;
    }
    db.prepare("DELETE FROM accounts WHERE account_id = ?").run(accountId);
    await ctx.secretStore.deleteSecret(`cred:${accountId}`);
    audit.log({
      mode: "ui",
      workspaceId: null,
      attemptedPathHash: "ui",
      toolName: "ui_delete_account",
      accountId,
      decision: "ui_mutation",
    });
    sendJson(res, 200, { ok: true });
    return;
  }

  // --- Workspaces ---
  if (method === "POST" && pathname === "/api/workspaces") {
    const body = CreateWorkspaceSchema.parse(await readJsonBody(req));
    const resolved = resolveCanonicalWorkspace({ workspaceFlag: body.canonicalPath });
    const workspaceId = crypto.randomUUID();
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO workspaces (
         workspace_id, canonical_path, git_remote_fingerprint, label, cache_mode,
         cache_ttl_seconds, max_messages_per_scope, max_response_chars, sanitization_mode,
         max_access_mode, allow_external_recipients, allowed_recipient_domains_json,
         max_writes_per_hour, max_write_body_bytes, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'deterministic', ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(canonical_path) DO UPDATE SET
         label = excluded.label,
         cache_mode = excluded.cache_mode,
         cache_ttl_seconds = excluded.cache_ttl_seconds,
         max_messages_per_scope = excluded.max_messages_per_scope,
         max_response_chars = excluded.max_response_chars,
         max_access_mode = excluded.max_access_mode,
         allow_external_recipients = excluded.allow_external_recipients,
         allowed_recipient_domains_json = excluded.allowed_recipient_domains_json,
         max_writes_per_hour = excluded.max_writes_per_hour,
         max_write_body_bytes = excluded.max_write_body_bytes,
         updated_at = excluded.updated_at`
    ).run(
      workspaceId,
      resolved.canonicalPath,
      resolved.gitRemoteFingerprint,
      body.label,
      body.cacheMode,
      body.cacheTtlSeconds,
      body.maxMessagesPerScope,
      body.maxResponseChars,
      body.maxAccessMode,
      body.allowExternalRecipients ? 1 : 0,
      JSON.stringify(body.allowedRecipientDomains.map((d) => d.trim().toLowerCase()).filter(Boolean)),
      body.maxWritesPerHour,
      body.maxWriteBodyBytes,
      now,
      now
    );

    const saved = db
      .prepare("SELECT workspace_id, canonical_path FROM workspaces WHERE canonical_path = ?")
      .get(resolved.canonicalPath) as { workspace_id: string; canonical_path: string };

    audit.log({
      mode: "ui",
      workspaceId: saved.workspace_id,
      attemptedPathHash: resolved.pathHash,
      toolName: "ui_upsert_workspace",
      decision: "ui_mutation",
    });

    sendJson(res, 200, { ok: true, workspaceId: saved.workspace_id, canonicalPath: saved.canonical_path });
    return;
  }

  const wsMatch = /^\/api\/workspaces\/([^/]+)$/.exec(pathname);
  if (method === "PATCH" && wsMatch?.[1]) {
    const workspaceId = decodeURIComponent(wsMatch[1]);
    const body = PatchWorkspaceSchema.parse(await readJsonBody(req));
    const existing = db
      .prepare("SELECT * FROM workspaces WHERE workspace_id = ?")
      .get(workspaceId) as Record<string, unknown> | undefined;
    if (!existing) {
      sendJson(res, 404, { error: "Workspace not found" });
      return;
    }

    db.prepare(
      `UPDATE workspaces SET
         label = COALESCE(?, label),
         cache_mode = COALESCE(?, cache_mode),
         cache_ttl_seconds = COALESCE(?, cache_ttl_seconds),
         max_messages_per_scope = COALESCE(?, max_messages_per_scope),
         max_response_chars = COALESCE(?, max_response_chars),
         max_access_mode = COALESCE(?, max_access_mode),
         allow_external_recipients = COALESCE(?, allow_external_recipients),
         allowed_recipient_domains_json = COALESCE(?, allowed_recipient_domains_json),
         max_writes_per_hour = COALESCE(?, max_writes_per_hour),
         max_write_body_bytes = COALESCE(?, max_write_body_bytes),
         updated_at = ?
       WHERE workspace_id = ?`
    ).run(
      body.label ?? null,
      body.cacheMode ?? null,
      body.cacheTtlSeconds ?? null,
      body.maxMessagesPerScope ?? null,
      body.maxResponseChars ?? null,
      body.maxAccessMode ?? null,
      body.allowExternalRecipients === undefined ? null : body.allowExternalRecipients ? 1 : 0,
      body.allowedRecipientDomains === undefined
        ? null
        : JSON.stringify(body.allowedRecipientDomains.map((d) => d.trim().toLowerCase()).filter(Boolean)),
      body.maxWritesPerHour ?? null,
      body.maxWriteBodyBytes ?? null,
      new Date().toISOString(),
      workspaceId
    );

    audit.log({
      mode: "ui",
      workspaceId,
      attemptedPathHash: "ui",
      toolName: "ui_update_workspace_policy",
      decision: "ui_mutation",
    });

    sendJson(res, 200, { ok: true, workspaceId });
    return;
  }

  if (method === "DELETE" && wsMatch?.[1]) {
    const workspaceId = decodeURIComponent(wsMatch[1]);
    db.prepare("DELETE FROM workspaces WHERE workspace_id = ?").run(workspaceId);
    audit.log({
      mode: "ui",
      workspaceId,
      attemptedPathHash: "ui",
      toolName: "ui_delete_workspace",
      decision: "ui_mutation",
    });
    sendJson(res, 200, { ok: true });
    return;
  }

  // --- Scope Mappings ---
  if (method === "POST" && pathname === "/api/mappings") {
    const body = CreateMappingSchema.parse(await readJsonBody(req));
    const acctRow = db
      .prepare("SELECT provider_type FROM accounts WHERE account_id = ?")
      .get(body.accountId) as { provider_type: ProviderType } | undefined;
    if (!acctRow) {
      sendJson(res, 404, { error: "Account not found" });
      return;
    }
    const scopeCheck = validateScopeForProvider(acctRow.provider_type, body.scopeKind, body.externalId);
    if (!scopeCheck.valid) {
      sendJson(res, 400, { error: scopeCheck.reason ?? "Invalid scope for provider" });
      return;
    }
    const mappingId = crypto.randomUUID();
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO scope_mappings (
         mapping_id, workspace_id, account_id, scope_kind, external_id, display_title,
         label_max_threads, label_lookback_days, enabled,
         access_mode, allowed_recipients_json, max_drafts_per_day, max_sends_per_day, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
       ON CONFLICT(workspace_id, account_id, scope_kind, external_id) DO UPDATE SET
         display_title = excluded.display_title,
         label_max_threads = excluded.label_max_threads,
         label_lookback_days = excluded.label_lookback_days,
         access_mode = excluded.access_mode,
         allowed_recipients_json = excluded.allowed_recipients_json,
         max_drafts_per_day = excluded.max_drafts_per_day,
         max_sends_per_day = excluded.max_sends_per_day,
         enabled = 1`
    ).run(
      mappingId,
      body.workspaceId,
      body.accountId,
      body.scopeKind,
      body.externalId,
      body.displayTitle,
      body.labelMaxThreads,
      body.labelLookbackDays,
      body.accessMode,
      JSON.stringify(body.allowedRecipients.map((r) => r.trim().toLowerCase()).filter(Boolean)),
      body.maxDraftsPerDay,
      body.maxSendsPerDay,
      now
    );

    const saved = db
      .prepare(
        `SELECT mapping_id FROM scope_mappings
         WHERE workspace_id = ? AND account_id = ? AND scope_kind = ? AND external_id = ?`
      )
      .get(body.workspaceId, body.accountId, body.scopeKind, body.externalId) as {
      mapping_id: string;
    };

    audit.log({
      mode: "ui",
      workspaceId: body.workspaceId,
      attemptedPathHash: "ui",
      toolName: "ui_upsert_mapping",
      accountId: body.accountId,
      scopeRef: saved.mapping_id,
      decision: "ui_mutation",
    });

    sendJson(res, 200, { ok: true, mappingId: saved.mapping_id });
    return;
  }

  const mappingMatch = /^\/api\/mappings\/([^/]+)$/.exec(pathname);
  if (method === "PATCH" && mappingMatch?.[1]) {
    const mappingId = decodeURIComponent(mappingMatch[1]);
    const body = PatchMappingSchema.parse(await readJsonBody(req));
    const existing = db
      .prepare("SELECT mapping_id, workspace_id, account_id FROM scope_mappings WHERE mapping_id = ?")
      .get(mappingId) as { mapping_id: string; workspace_id: string; account_id: string } | undefined;
    if (!existing) {
      sendJson(res, 404, { error: "Mapping not found" });
      return;
    }

    db.prepare(
      `UPDATE scope_mappings SET
         display_title = COALESCE(?, display_title),
         enabled = COALESCE(?, enabled),
         access_mode = COALESCE(?, access_mode),
         allowed_recipients_json = COALESCE(?, allowed_recipients_json),
         label_max_threads = COALESCE(?, label_max_threads),
         label_lookback_days = COALESCE(?, label_lookback_days)
       WHERE mapping_id = ?`
    ).run(
      body.displayTitle ?? null,
      body.enabled === undefined ? null : body.enabled ? 1 : 0,
      body.accessMode ?? null,
      body.allowedRecipients === undefined
        ? null
        : JSON.stringify(body.allowedRecipients.map((r) => r.trim().toLowerCase()).filter(Boolean)),
      body.labelMaxThreads ?? null,
      body.labelLookbackDays ?? null,
      mappingId
    );

    audit.log({
      mode: "ui",
      workspaceId: existing.workspace_id,
      attemptedPathHash: "ui",
      toolName: "ui_update_mapping",
      accountId: existing.account_id,
      scopeRef: mappingId,
      decision: "ui_mutation",
    });

    sendJson(res, 200, { ok: true, mappingId });
    return;
  }

  if (method === "DELETE" && mappingMatch?.[1]) {
    const mappingId = decodeURIComponent(mappingMatch[1]);
    const existing = db
      .prepare("SELECT workspace_id, account_id FROM scope_mappings WHERE mapping_id = ?")
      .get(mappingId) as { workspace_id: string; account_id: string } | undefined;
    db.prepare("DELETE FROM scope_mappings WHERE mapping_id = ?").run(mappingId);
    audit.log({
      mode: "ui",
      workspaceId: existing?.workspace_id ?? null,
      attemptedPathHash: "ui",
      toolName: "ui_delete_mapping",
      accountId: existing?.account_id ?? null,
      scopeRef: mappingId,
      decision: "ui_mutation",
    });
    sendJson(res, 200, { ok: true });
    return;
  }

  // --- UI-only Live Upstream Search for 1-Click Mapping ---
  if (method === "GET" && pathname === "/api/upstream/search") {
    const accountId = url.searchParams.get("accountId") ?? "";
    const query = url.searchParams.get("q") ?? "";
    const row = db
      .prepare(
        `SELECT account_id, provider_type, transport_type, endpoint_or_cmd, args_json, credential_ref, pinned_schema_hash
         FROM accounts WHERE account_id = ?`
      )
      .get(accountId) as
      | {
          account_id: string;
          provider_type: ProviderType;
          transport_type: "streamable_http" | "stdio";
          endpoint_or_cmd: string;
          args_json: string;
          credential_ref: string;
          pinned_schema_hash: string | null;
        }
      | undefined;
    if (!row) {
      sendJson(res, 404, { error: "Account not found" });
      return;
    }

    if (row.provider_type === "mock_mcp") {
      const mockServer = ctx.providerRegistry?.getMockServer() ?? new MockUpstreamMcpServer();
      const items = mockServer.listDiscoverableScopes(query);
      sendJson(res, 200, { provider: "mock_mcp", items });
      return;
    }

    const restAdapter = ctx.providerRegistry?.resolveRestAdapter(row.provider_type);
    if (restAdapter) {
      try {
        const items = await restAdapter.discoverScopes(
          {
            accountId: row.account_id,
            endpointOrCmd: row.endpoint_or_cmd,
            credentialRef: row.credential_ref,
          },
          query
        );
        sendJson(res, 200, {
          provider: row.provider_type,
          items: items.map((i) => ({
            scopeKind: i.scopeKind,
            externalId: i.externalId,
            title: i.displayTitle,
            subtitle: i.subtitle,
          })),
        });
      } catch (err) {
        sendJson(res, 502, { error: err instanceof Error ? err.message : String(err) });
      }
      return;
    }

    const args = JSON.parse(row.args_json) as string[];
    const transportOverride = ctx.upstreamTransportFactory
      ? () =>
          ctx.upstreamTransportFactory!({
            accountId: row.account_id,
            providerType: row.provider_type,
            transportType: row.transport_type,
            endpointOrCmd: row.endpoint_or_cmd,
            args,
            credentialRef: row.credential_ref,
          })
      : undefined;

    if (row.provider_type === "gmail_mcp") {
      const adapter = new GoogleGmailMcpAdapter({
        secretStore: ctx.secretStore,
        mode: "ui",
        transportOverride,
      });
      try {
        const result = await adapter.uiSearchForBinding(
          {
            accountId: row.account_id,
            transportType: row.transport_type,
            endpointOrCmd: row.endpoint_or_cmd,
            args,
            credentialRef: row.credential_ref,
            pinnedSchemaHash: row.pinned_schema_hash,
          },
          query
        );
        const items = [
          ...result.labels.map((l) => ({
            scopeKind: "gmail_label",
            externalId: l.id,
            title: `Label: ${l.name}`,
          })),
          ...result.threads.map((t) => ({
            scopeKind: "gmail_thread",
            externalId: t.id,
            title: t.snippet ? t.snippet.slice(0, 80) : `Thread ${t.id}`,
          })),
        ];
        sendJson(res, 200, { provider: "gmail_mcp", ...result, items });
      } finally {
        await adapter.close();
      }
      return;
    }

    const adapter = new WorkIqTeamsMcpAdapter({
      secretStore: ctx.secretStore,
      mode: "ui",
      transportOverride,
    });
    try {
      const result = await adapter.uiListChatsAndChannels({
        accountId: row.account_id,
        transportType: row.transport_type,
        endpointOrCmd: row.endpoint_or_cmd,
        args,
        credentialRef: row.credential_ref,
        pinnedSchemaHash: row.pinned_schema_hash,
      });
      const qLower = query.trim().toLowerCase();
      const items = [
        ...result.chats.map((c) => ({
          scopeKind: "teams_chat",
          externalId: c.id,
          title: c.topic || `Teams Chat ${c.id}`,
        })),
        ...result.channels.map((ch) => ({
          scopeKind: "teams_channel",
          externalId: ch.id,
          title: ch.displayName,
        })),
      ].filter((it) => !qLower || it.title.toLowerCase().includes(qLower) || it.externalId.toLowerCase().includes(qLower));
      sendJson(res, 200, { provider: "workiq_teams_mcp", ...result, items });
    } finally {
      await adapter.close();
    }
    return;
  }

  // --- Live Sanitized Agent Context Preview ---
  if (method === "POST" && pathname === "/api/preview") {
    const body = PreviewSchema.parse(await readJsonBody(req));
    const wsRow = db
      .prepare("SELECT canonical_path FROM workspaces WHERE workspace_id = ?")
      .get(body.workspaceId) as { canonical_path: string } | undefined;
    if (!wsRow) {
      sendJson(res, 404, { error: "Workspace not found" });
      return;
    }

    const auth = policyEngine.resolveAuthorizedScope(wsRow.canonical_path, body.contextId);
    if (!auth.ok) {
      sendJson(res, 404, { error: "Scope mapping not found or disabled" });
      return;
    }

    const adapter = ctx.providerRegistry?.resolve(auth.scope);
    if (!adapter) {
      sendJson(res, 400, { error: "No provider adapter available for this scope" });
      return;
    }

    const conv = await adapter.readScope({
      scope: auth.scope,
      limit: body.limit ?? Math.min(10, auth.workspace.maxMessagesPerScope),
    });

    const internalDomains = new Set(auth.workspace.allowedRecipientDomains);
    const sanitized = conv.messages.map((m) => sanitizeMessage(m, internalDomains));
    const strippedHiddenArtifacts = sanitized.reduce((sum, m) => sum + m.strippedHiddenArtifacts, 0);
    const sanitizer = new DeterministicSanitizer();
    const processed = await sanitizer.process(sanitized, {
      mode: auth.workspace.sanitizationMode,
      maxResponseChars: auth.workspace.maxResponseChars,
      sourceTitle: `${auth.scope.displayTitle} (${auth.scope.scopeKind})`,
    });

    sendJson(res, 200, {
      ok: true,
      contextId: auth.scope.contextId,
      title: auth.scope.displayTitle,
      scopeKind: auth.scope.scopeKind,
      effectiveAccessMode: auth.scope.effectiveAccessMode,
      messageCount: sanitized.length,
      strippedHiddenArtifacts,
      estimatedTokens: Math.ceil(processed.content.length / 4),
      warnings: processed.warnings,
      previewText: processed.content,
    });
    return;
  }

  // --- IDE Config Snippets ---
  if (method === "GET" && pathname === "/api/config-snippets") {
    const workspaceId = url.searchParams.get("workspaceId") ?? "";
    const wsRow = db
      .prepare("SELECT canonical_path, label FROM workspaces WHERE workspace_id = ?")
      .get(workspaceId) as { canonical_path: string; label: string } | undefined;
    const targetPath = wsRow?.canonical_path ?? ctx.initialWorkspacePath ?? "<YOUR_PROJECT_FOLDER>";
    sendJson(res, 200, {
      workspaceId: workspaceId || null,
      canonicalPath: targetPath,
      snippets: buildIdeConfigSnippets(targetPath),
    });
    return;
  }

  // --- Pending Write Approvals ---
  const approveMatch = /^\/api\/approvals\/([^/]+)\/(approve|reject)$/.exec(pathname);
  if (method === "POST" && approveMatch?.[1] && approveMatch[2]) {
    const actionId = decodeURIComponent(approveMatch[1]);
    const decisionVerb = approveMatch[2] as "approve" | "reject";
    const body = ApprovalDecisionSchema.parse(await readJsonBody(req));

    const pending = policyEngine.getPendingWriteById(actionId);
    if (!pending) {
      sendJson(res, 404, { error: "Pending write action not found" });
      return;
    }
    if (pending.status !== "pending") {
      sendJson(res, 409, { error: `Action is already '${pending.status}'` });
      return;
    }

    if (decisionVerb === "reject") {
      policyEngine.markPendingWriteDecision(actionId, "rejected", body.note ?? "Rejected by user in Mapping UI");
      audit.log({
        mode: "ui",
        workspaceId: pending.workspace_id,
        attemptedPathHash: "ui",
        toolName: "ui_reject_write",
        accountId: pending.account_id,
        scopeRef: pending.mapping_id,
        decision: "reject_write",
      });
      sendJson(res, 200, { ok: true, actionId, status: "rejected" });
      return;
    }

    // Verify integrity against body_sha256 before executing
    const actualHash = crypto.createHash("sha256").update(pending.body_text, "utf8").digest("hex");
    if (actualHash !== pending.body_sha256) {
      sendJson(res, 409, { error: "Integrity check failed: body SHA-256 mismatch" });
      return;
    }

    const wsRow = db
      .prepare("SELECT canonical_path FROM workspaces WHERE workspace_id = ?")
      .get(pending.workspace_id) as { canonical_path: string } | undefined;
    if (!wsRow) {
      sendJson(res, 404, { error: "Workspace no longer exists" });
      return;
    }

    const auth = policyEngine.resolveAuthorizedScope(wsRow.canonical_path, pending.mapping_id);
    if (!auth.ok || auth.scope.effectiveAccessMode !== "write_gated") {
      sendJson(res, 403, { error: "Scope is no longer authorized for write_gated dispatch" });
      return;
    }

    const adapter = ctx.providerRegistry?.resolve(auth.scope);
    if (adapter?.sendApprovedReply) {
      const recipients = JSON.parse(pending.recipients_json) as string[];
      await adapter.sendApprovedReply({
        scope: auth.scope,
        recipients,
        subject: pending.subject,
        bodyText: pending.body_text,
        actionId: pending.action_id,
      });
    }

    policyEngine.markPendingWriteDecision(
      actionId,
      "executed",
      body.note ?? "Approved and dispatched by user in Mapping UI"
    );
    audit.log({
      mode: "ui",
      workspaceId: pending.workspace_id,
      attemptedPathHash: "ui",
      toolName: "ui_approve_write",
      accountId: pending.account_id,
      scopeRef: pending.mapping_id,
      decision: "approve_write",
      bytesReturned: pending.body_bytes,
    });
    sendJson(res, 200, { ok: true, actionId, status: "executed" });
    return;
  }

  if (method === "POST" && pathname === "/api/heartbeat") {
    sendJson(res, 200, { ok: true });
    return;
  }

  if (method === "POST" && pathname === "/api/shutdown") {
    sendJson(res, 200, { ok: true, message: "Shutting down ephemeral Mapping UI" });
    setImmediate(() => ctx.onShutdownRequested());
    return;
  }

  sendJson(res, 404, { error: "API route not found" });
}
