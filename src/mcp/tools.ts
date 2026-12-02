import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import type { AuditLogger } from "../core/audit.js";
import { L1MemoryCache, L2EncryptedSqliteCache } from "../core/cache.js";
import {
  PolicyEngine,
  RESOURCE_NOT_FOUND_MESSAGE,
  UNMAPPED_WORKSPACE_MESSAGE,
  type AuthorizedScope,
  type OpaqueContextItem,
  type WorkspacePolicy,
} from "../core/policy-engine.js";
import {
  DeterministicSanitizer,
  sanitizeMessage,
  type SanitizationMiddleware,
} from "../core/sanitizer.js";
import type { ResolvedWorkspaceInput } from "../core/workspace-resolver.js";
import { SchemaDriftError, type ProviderAdapter } from "../upstream/provider.interface.js";

export type ProviderResolver = (scope: AuthorizedScope) => ProviderAdapter | null;

export interface GatewayToolsDeps {
  boundWorkspace: ResolvedWorkspaceInput;
  policyEngine: PolicyEngine;
  audit: AuditLogger;
  cache: L1MemoryCache<string>;
  l2Cache?: L2EncryptedSqliteCache;
  resolveProvider: ProviderResolver;
  sanitizer?: SanitizationMiddleware;
  internalDomains?: ReadonlySet<string>;
}

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

export const SCHEMA_DRIFT_DENIED_MESSAGE =
  "SCHEMA_DRIFT_DENIED: Upstream provider tool schema changed since last approval; re-approve in Mapping UI.";

export const PROVIDER_UNAVAILABLE_MESSAGE =
  "PROVIDER_UNAVAILABLE: No upstream adapter is configured for this context source.";

export function registerGatewayTools(server: McpServer, deps: GatewayToolsDeps): void {
  const sanitizer = deps.sanitizer ?? new DeterministicSanitizer();
  const internalDomains = deps.internalDomains ?? new Set<string>();

  const fetchAndSanitizeScope = async (
    workspace: WorkspacePolicy,
    scope: AuthorizedScope,
    limit: number,
    sinceIso?: string
  ): Promise<{ text: string; warnings: string[] }> => {
    const querySuffix = `${limit}:${sinceIso ?? ""}`;
    const l1Key = L1MemoryCache.buildKey(workspace.workspaceId, scope.contextId, querySuffix);
    const l2Key = L2EncryptedSqliteCache.buildCacheKey(
      workspace.workspaceId,
      scope.accountId,
      scope.scopeKind,
      scope.externalId,
      querySuffix
    );

    if (workspace.cacheMode === "memory") {
      const cached = deps.cache.get(l1Key);
      if (cached !== undefined) {
        return { text: cached, warnings: [] };
      }
    } else if (workspace.cacheMode === "encrypted_disk" && deps.l2Cache) {
      const cached = await deps.l2Cache.get(workspace.workspaceId, l2Key);
      if (cached !== undefined) {
        return { text: cached, warnings: [] };
      }
    }

    const adapter = deps.resolveProvider(scope);
    if (!adapter) {
      throw new Error(PROVIDER_UNAVAILABLE_MESSAGE);
    }

    const conversation = await adapter.readScope({
      scope,
      limit,
      sinceIso,
    });

    const sanitizedMessages = conversation.messages.map((m) =>
      sanitizeMessage(m, internalDomains)
    );

    const processed = await sanitizer.process(sanitizedMessages, {
      mode: workspace.sanitizationMode,
      maxResponseChars: workspace.maxResponseChars,
      sourceTitle: `${scope.displayTitle} (${scope.scopeKind})`,
    });

    if (workspace.cacheMode === "memory") {
      deps.cache.set(l1Key, processed.content, workspace.cacheTtlSeconds);
    } else if (workspace.cacheMode === "encrypted_disk" && deps.l2Cache) {
      await deps.l2Cache.set(
        workspace.workspaceId,
        l2Key,
        processed.content,
        workspace.cacheTtlSeconds
      );
    }

    return { text: processed.content, warnings: processed.warnings };
  };

  server.registerTool(
    "list_project_context",
    {
      title: "List Project Context",
      description:
        "List the curated Gmail threads/labels and Microsoft Teams chats/channels explicitly mapped to the active workspace.",
      inputSchema: z.object({}),
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async () => {
      const started = Date.now();
      const result = deps.policyEngine.listAuthorizedScopes(deps.boundWorkspace.canonicalPath);

      if (!result.mapped) {
        const payload = JSON.stringify({
          status: "UNMAPPED_WORKSPACE",
          message: UNMAPPED_WORKSPACE_MESSAGE,
          items: [],
        });
        deps.audit.log({
          mode: "mcp",
          workspaceId: null,
          attemptedPathHash: deps.boundWorkspace.pathHash,
          toolName: "list_project_context",
          decision: "deny_unmapped",
          bytesReturned: Buffer.byteLength(payload, "utf8"),
          latencyMs: Date.now() - started,
        });
        return { content: [{ type: "text" as const, text: payload }] };
      }

      const items: OpaqueContextItem[] = result.scopes.map((s) => ({
        context_id: s.contextId,
        source_type: s.scopeKind,
        title: s.displayTitle,
      }));

      const payload = JSON.stringify({
        status: "OK",
        items,
      });

      deps.audit.log({
        mode: "mcp",
        workspaceId: result.workspace.workspaceId,
        attemptedPathHash: deps.boundWorkspace.pathHash,
        toolName: "list_project_context",
        decision: "allow",
        bytesReturned: Buffer.byteLength(payload, "utf8"),
        latencyMs: Date.now() - started,
      });

      return { content: [{ type: "text" as const, text: payload }] };
    }
  );

  server.registerTool(
    "read_project_context",
    {
      title: "Read Project Context",
      description:
        "Read sanitized, folder-authorized messages for a single mapped context_id returned by list_project_context.",
      inputSchema: z.object({
        context_id: z.string().min(1),
        limit: z.number().int().min(1).max(50).optional(),
        since_iso: z.string().optional(),
      }),
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ context_id, limit, since_iso }) => {
      const started = Date.now();
      const auth = deps.policyEngine.resolveAuthorizedScope(
        deps.boundWorkspace.canonicalPath,
        context_id
      );

      if (!auth.ok) {
        const message =
          auth.reason === "unmapped_workspace"
            ? UNMAPPED_WORKSPACE_MESSAGE
            : RESOURCE_NOT_FOUND_MESSAGE;
        deps.audit.log({
          mode: "mcp",
          workspaceId: auth.workspace?.workspaceId ?? null,
          attemptedPathHash: deps.boundWorkspace.pathHash,
          toolName: "read_project_context",
          scopeRef: auth.reason === "resource_not_found" ? context_id : null,
          decision: auth.reason === "unmapped_workspace" ? "deny_unmapped" : "deny_scope",
          bytesReturned: Buffer.byteLength(message, "utf8"),
          latencyMs: Date.now() - started,
        });
        return {
          isError: true,
          content: [{ type: "text" as const, text: message }],
        };
      }

      const effectiveLimit = Math.min(
        limit ?? auth.workspace.maxMessagesPerScope,
        auth.workspace.maxMessagesPerScope,
        50
      );

      try {
        const { text, warnings } = await fetchAndSanitizeScope(
          auth.workspace,
          auth.scope,
          effectiveLimit,
          since_iso
        );

        const fullOutput =
          warnings.length > 0 ? `[Gateway Notes: ${warnings.join(" | ")}]\n\n${text}` : text;

        deps.audit.log({
          mode: "mcp",
          workspaceId: auth.workspace.workspaceId,
          attemptedPathHash: deps.boundWorkspace.pathHash,
          toolName: "read_project_context",
          accountId: auth.scope.accountId,
          scopeRef: auth.scope.contextId,
          decision: "allow",
          bytesReturned: Buffer.byteLength(fullOutput, "utf8"),
          latencyMs: Date.now() - started,
        });

        return {
          content: [{ type: "text" as const, text: fullOutput }],
        };
      } catch (err) {
        if (err instanceof SchemaDriftError) {
          deps.audit.log({
            mode: "mcp",
            workspaceId: auth.workspace.workspaceId,
            attemptedPathHash: deps.boundWorkspace.pathHash,
            toolName: "read_project_context",
            accountId: auth.scope.accountId,
            scopeRef: auth.scope.contextId,
            decision: "deny_schema_drift",
            bytesReturned: Buffer.byteLength(SCHEMA_DRIFT_DENIED_MESSAGE, "utf8"),
            latencyMs: Date.now() - started,
          });
          return {
            isError: true,
            content: [{ type: "text" as const, text: SCHEMA_DRIFT_DENIED_MESSAGE }],
          };
        }

        const errMsg = err instanceof Error ? err.message : "Context fetch failed";
        deps.audit.log({
          mode: "mcp",
          workspaceId: auth.workspace.workspaceId,
          attemptedPathHash: deps.boundWorkspace.pathHash,
          toolName: "read_project_context",
          accountId: auth.scope.accountId,
          scopeRef: auth.scope.contextId,
          decision: "error",
          bytesReturned: Buffer.byteLength(errMsg, "utf8"),
          latencyMs: Date.now() - started,
        });
        return {
          isError: true,
          content: [{ type: "text" as const, text: errMsg }],
        };
      }
    }
  );

  server.registerTool(
    "get_recent_context_updates",
    {
      title: "Get Recent Context Updates",
      description:
        "Aggregate the latest sanitized messages across all mapped Gmail and Teams sources for the active workspace.",
      inputSchema: z.object({
        since_iso: z.string().optional(),
        max_items: z.number().int().min(1).max(10).optional(),
      }),
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ since_iso, max_items }) => {
      const started = Date.now();
      const auth = deps.policyEngine.listAuthorizedScopes(deps.boundWorkspace.canonicalPath);

      if (!auth.mapped) {
        deps.audit.log({
          mode: "mcp",
          workspaceId: null,
          attemptedPathHash: deps.boundWorkspace.pathHash,
          toolName: "get_recent_context_updates",
          decision: "deny_unmapped",
          bytesReturned: Buffer.byteLength(UNMAPPED_WORKSPACE_MESSAGE, "utf8"),
          latencyMs: Date.now() - started,
        });
        return {
          isError: true,
          content: [{ type: "text" as const, text: UNMAPPED_WORKSPACE_MESSAGE }],
        };
      }

      const defaultSince = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString();
      const effectiveSince = since_iso ?? defaultSince;
      const capItems = Math.min(max_items ?? 5, 10);
      const selectedScopes = auth.scopes.slice(0, capItems);

      const sections: string[] = [];
      let totalChars = 0;

      for (const scope of selectedScopes) {
        if (totalChars >= auth.workspace.maxResponseChars) break;
        try {
          const { text } = await fetchAndSanitizeScope(
            auth.workspace,
            scope,
            Math.min(5, auth.workspace.maxMessagesPerScope),
            effectiveSince
          );
          const remaining = auth.workspace.maxResponseChars - totalChars;
          const chunk = text.length > remaining ? text.slice(0, remaining) : text;
          sections.push(chunk);
          totalChars += chunk.length;
        } catch (err) {
          if (err instanceof SchemaDriftError) {
            deps.audit.log({
              mode: "mcp",
              workspaceId: auth.workspace.workspaceId,
              attemptedPathHash: deps.boundWorkspace.pathHash,
              toolName: "get_recent_context_updates",
              accountId: scope.accountId,
              scopeRef: scope.contextId,
              decision: "deny_schema_drift",
              latencyMs: Date.now() - started,
            });
            return {
              isError: true,
              content: [{ type: "text" as const, text: SCHEMA_DRIFT_DENIED_MESSAGE }],
            };
          }
          throw err;
        }
      }

      const combined =
        sections.length > 0
          ? sections.join("\n\n========================================\n\n")
          : "No recent updates in mapped scopes.";

      deps.audit.log({
        mode: "mcp",
        workspaceId: auth.workspace.workspaceId,
        attemptedPathHash: deps.boundWorkspace.pathHash,
        toolName: "get_recent_context_updates",
        decision: "allow",
        bytesReturned: Buffer.byteLength(combined, "utf8"),
        latencyMs: Date.now() - started,
      });

      return {
        content: [{ type: "text" as const, text: combined }],
      };
    }
  );
}
