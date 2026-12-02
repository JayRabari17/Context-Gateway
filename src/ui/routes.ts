import crypto from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { z } from "zod";
import { AuditLogger } from "../core/audit.js";
import { resolveCanonicalWorkspace } from "../core/workspace-resolver.js";
import type { GatewayDatabase } from "../storage/db.js";
import type { SecretStore } from "../storage/secrets.js";
import { GoogleGmailMcpAdapter } from "../upstream/adapters/google-gmail-mcp.js";
import { WorkIqTeamsMcpAdapter } from "../upstream/adapters/workiq-teams-mcp.js";
import {
  probeAndComputeSchemaHash,
  type UpstreamTransportSpec,
} from "../upstream/mcp-client-pool.js";
import { resolveBearerTokenFromVault } from "../upstream/oauth.js";

const CreateAccountSchema = z.object({
  accountId: z.string().min(2).max(80).regex(/^[A-Za-z0-9:_-]+$/),
  providerType: z.enum(["gmail_mcp", "workiq_teams_mcp"]),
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
  maxResponseChars: z.number().int().min(500).max(200000).default(40000),
});

const CreateMappingSchema = z.object({
  workspaceId: z.string().min(1),
  accountId: z.string().min(1),
  scopeKind: z.enum(["gmail_thread", "gmail_label", "teams_chat", "teams_channel"]),
  externalId: z.string().min(1).max(256),
  displayTitle: z.string().min(1).max(160),
  labelMaxThreads: z.number().int().min(1).max(50).default(10),
  labelLookbackDays: z.number().int().min(1).max(365).default(30),
});

export interface UiRouteContext {
  gatewayDb: GatewayDatabase;
  secretStore: SecretStore;
  onShutdownRequested: () => void;
  upstreamTransportFactory?: (account: {
    accountId: string;
    providerType: "gmail_mcp" | "workiq_teams_mcp";
    transportType: "streamable_http" | "stdio";
    endpointOrCmd: string;
    args: string[];
    credentialRef: string;
  }) => UpstreamTransportSpec;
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
        `SELECT workspace_id, canonical_path, git_remote_fingerprint, label, cache_mode, cache_ttl_seconds, max_messages_per_scope, max_response_chars
         FROM workspaces ORDER BY label ASC`
      )
      .all();
    const mappings = db
      .prepare(
        `SELECT mapping_id, workspace_id, account_id, scope_kind, external_id, display_title, label_max_threads, label_lookback_days, enabled
         FROM scope_mappings ORDER BY created_at DESC`
      )
      .all();
    const auditLogs = audit.listRecent(30);
    sendJson(res, 200, { accounts, workspaces, mappings, auditLogs });
    return;
  }

  if (method === "POST" && pathname === "/api/accounts") {
    const body = CreateAccountSchema.parse(await readJsonBody(req));
    const credentialRef = `cred:${body.accountId}`;
    if (body.accessToken && body.accessToken.trim()) {
      await ctx.secretStore.setSecret(credentialRef, body.accessToken.trim());
    }
    const now = new Date().toISOString();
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
      body.pinnedSchemaHash ?? null,
      body.pinnedSchemaHash ? now : null,
      now,
      now
    );

    audit.log({
      mode: "ui",
      workspaceId: null,
      attemptedPathHash: "ui",
      toolName: "ui_upsert_account",
      accountId: body.accountId,
      decision: "allow",
    });

    sendJson(res, 200, { ok: true, accountId: body.accountId });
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
          provider_type: "gmail_mcp" | "workiq_teams_mcp";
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

    const { schemaHash } = await probeAndComputeSchemaHash(transportSpec);
    const now = new Date().toISOString();
    db.prepare(
      `UPDATE accounts SET pinned_schema_hash = ?, schema_pinned_at = ?, updated_at = ? WHERE account_id = ?`
    ).run(schemaHash, now, now, accountId);

    sendJson(res, 200, { ok: true, accountId, pinnedSchemaHash: schemaHash });
    return;
  }

  const delAccountMatch = /^\/api\/accounts\/([^/]+)$/.exec(pathname);
  if (method === "DELETE" && delAccountMatch?.[1]) {
    const accountId = decodeURIComponent(delAccountMatch[1]);
    db.prepare("DELETE FROM accounts WHERE account_id = ?").run(accountId);
    await ctx.secretStore.deleteSecret(`cred:${accountId}`);
    sendJson(res, 200, { ok: true });
    return;
  }

  if (method === "POST" && pathname === "/api/workspaces") {
    const body = CreateWorkspaceSchema.parse(await readJsonBody(req));
    const resolved = resolveCanonicalWorkspace({ workspaceFlag: body.canonicalPath });
    const workspaceId = crypto.randomUUID();
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO workspaces (workspace_id, canonical_path, git_remote_fingerprint, label, cache_mode, cache_ttl_seconds, max_messages_per_scope, max_response_chars, sanitization_mode, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'deterministic', ?, ?)
       ON CONFLICT(canonical_path) DO UPDATE SET
         label = excluded.label,
         cache_mode = excluded.cache_mode,
         cache_ttl_seconds = excluded.cache_ttl_seconds,
         max_messages_per_scope = excluded.max_messages_per_scope,
         max_response_chars = excluded.max_response_chars,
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
      now,
      now
    );

    const saved = db
      .prepare("SELECT workspace_id, canonical_path FROM workspaces WHERE canonical_path = ?")
      .get(resolved.canonicalPath) as { workspace_id: string; canonical_path: string };

    sendJson(res, 200, { ok: true, workspace: saved });
    return;
  }

  const delWsMatch = /^\/api\/workspaces\/([^/]+)$/.exec(pathname);
  if (method === "DELETE" && delWsMatch?.[1]) {
    const workspaceId = decodeURIComponent(delWsMatch[1]);
    db.prepare("DELETE FROM workspaces WHERE workspace_id = ?").run(workspaceId);
    sendJson(res, 200, { ok: true });
    return;
  }

  if (method === "POST" && pathname === "/api/mappings") {
    const body = CreateMappingSchema.parse(await readJsonBody(req));
    const mappingId = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO scope_mappings (mapping_id, workspace_id, account_id, scope_kind, external_id, display_title, label_max_threads, label_lookback_days, enabled, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
    ).run(
      mappingId,
      body.workspaceId,
      body.accountId,
      body.scopeKind,
      body.externalId,
      body.displayTitle,
      body.labelMaxThreads,
      body.labelLookbackDays,
      now
    );
    sendJson(res, 200, { ok: true, mappingId });
    return;
  }

  const delMapMatch = /^\/api\/mappings\/([^/]+)$/.exec(pathname);
  if (method === "DELETE" && delMapMatch?.[1]) {
    const mappingId = decodeURIComponent(delMapMatch[1]);
    db.prepare("DELETE FROM scope_mappings WHERE mapping_id = ?").run(mappingId);
    sendJson(res, 200, { ok: true });
    return;
  }

  // UI-only upstream search/list proxy (never exposed to MCP agent mode)
  if (method === "GET" && pathname === "/api/upstream/search") {
    const accountId = url.searchParams.get("accountId") ?? "";
    const query = url.searchParams.get("q") ?? "";
    const account = db
      .prepare(
        `SELECT account_id, provider_type, transport_type, endpoint_or_cmd, args_json, credential_ref, pinned_schema_hash
         FROM accounts WHERE account_id = ?`
      )
      .get(accountId) as
      | {
          account_id: string;
          provider_type: "gmail_mcp" | "workiq_teams_mcp";
          transport_type: "streamable_http" | "stdio";
          endpoint_or_cmd: string;
          args_json: string;
          credential_ref: string;
          pinned_schema_hash: string | null;
        }
      | undefined;

    if (!account) {
      sendJson(res, 404, { error: "Account not found" });
      return;
    }

    const args = JSON.parse(account.args_json) as string[];
    const transportOverride = ctx.upstreamTransportFactory
      ? () =>
          ctx.upstreamTransportFactory!({
            accountId: account.account_id,
            providerType: account.provider_type,
            transportType: account.transport_type,
            endpointOrCmd: account.endpoint_or_cmd,
            args,
            credentialRef: account.credential_ref,
          })
      : undefined;

    if (account.provider_type === "gmail_mcp") {
      const adapter = new GoogleGmailMcpAdapter({
        secretStore: ctx.secretStore,
        transportOverride,
        mode: "ui",
      });
      try {
        const result = await adapter.uiSearchForBinding(
          {
            accountId: account.account_id,
            transportType: account.transport_type,
            endpointOrCmd: account.endpoint_or_cmd,
            args,
            credentialRef: account.credential_ref,
            pinnedSchemaHash: account.pinned_schema_hash,
          },
          query
        );
        sendJson(res, 200, result);
      } finally {
        await adapter.close();
      }
      return;
    }

    const adapter = new WorkIqTeamsMcpAdapter({
      secretStore: ctx.secretStore,
      transportOverride,
      mode: "ui",
    });
    try {
      const result = await adapter.uiListChatsAndChannels({
        accountId: account.account_id,
        transportType: account.transport_type,
        endpointOrCmd: account.endpoint_or_cmd,
        args,
        credentialRef: account.credential_ref,
        pinnedSchemaHash: account.pinned_schema_hash,
      });
      sendJson(res, 200, result);
    } finally {
      await adapter.close();
    }
  }

  if (method === "POST" && pathname === "/api/heartbeat") {
    sendJson(res, 200, { ok: true });
    return;
  }

  if (method === "POST" && pathname === "/api/shutdown") {
    sendJson(res, 200, { ok: true, shuttingDown: true });
    setImmediate(() => ctx.onShutdownRequested());
    return;
  }

  sendJson(res, 404, { error: "Not found" });
}
