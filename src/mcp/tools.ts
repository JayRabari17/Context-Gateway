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
  type SourceTaintLevel,
  type WorkspacePolicy,
} from "../core/policy-engine.js";
import {
  DeterministicSanitizer,
  sanitizeMessage,
  type SanitizationMiddleware,
  type SanitizedMessage,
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

const DRAFT_ANNOTATIONS = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false,
} as const;

const WRITE_GATED_ANNOTATIONS = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false,
} as const;

export const SCHEMA_DRIFT_DENIED_MESSAGE =
  "SCHEMA_DRIFT_DENIED: Upstream provider tool schema changed since last approval; re-approve in Mapping UI.";

export const PROVIDER_UNAVAILABLE_MESSAGE =
  "PROVIDER_UNAVAILABLE: No upstream adapter is configured for this context source.";

const ISO_DATE_SCHEMA = z
  .string()
  .refine((v) => !Number.isNaN(Date.parse(v)), {
    message: "since_iso must be a valid ISO-8601 date-time string",
  })
  .optional();

function sanitizeErrorForAgent(err: unknown): string {
  if (err instanceof SchemaDriftError) return SCHEMA_DRIFT_DENIED_MESSAGE;
  if (err instanceof Error) {
    if (err.message === PROVIDER_UNAVAILABLE_MESSAGE) return PROVIDER_UNAVAILABLE_MESSAGE;
    // Strip URLs and filesystem paths before returning errors to an LLM agent
    const cleaned = err.message
      .replace(/https?:\/\/[^\s)]+/gi, "[redacted-url]")
      .replace(/[A-Za-z]:\\[^\s)]+/g, "[redacted-path]")
      .replace(/\/(?:Users|home|var|tmp|etc|working_dir)[^\s)]+/g, "[redacted-path]");
    return cleaned.slice(0, 240) || "Context operation failed";
  }
  return "Context operation failed";
}

interface CachedSanitizedPayload {
  messages: SanitizedMessage[];
  sourceTitle: string;
}

export function registerGatewayTools(server: McpServer, deps: GatewayToolsDeps): void {
  const sanitizer = deps.sanitizer ?? new DeterministicSanitizer();
  const internalDomains = deps.internalDomains ?? new Set<string>();
  let sessionTaint: SourceTaintLevel = "clean";

  const fetchAndSanitizeScope = async (
    workspace: WorkspacePolicy,
    scope: AuthorizedScope,
    limit: number,
    sinceIso?: string,
    maxCharsOverride?: number
  ): Promise<{ text: string; warnings: string[]; messageCount: number }> => {
    const querySuffix = JSON.stringify([
      limit,
      sinceIso ?? "",
      workspace.sanitizationMode,
      workspace.maxResponseChars,
      scope.pinnedSchemaHash ?? "",
    ]);
    const l1Key = L1MemoryCache.buildKey(workspace.workspaceId, scope.contextId, querySuffix);
    const l2Key = L2EncryptedSqliteCache.buildCacheKey(
      workspace.workspaceId,
      scope.accountId,
      scope.scopeKind,
      scope.externalId,
      querySuffix
    );

    let cachedPayload: CachedSanitizedPayload | null = null;

    if (workspace.cacheMode === "memory") {
      const cachedRaw = deps.cache.get(l1Key);
      if (cachedRaw !== undefined) {
        try {
          cachedPayload = JSON.parse(cachedRaw) as CachedSanitizedPayload;
        } catch {
          cachedPayload = null;
        }
      }
    } else if (workspace.cacheMode === "encrypted_disk" && deps.l2Cache) {
      const cachedRaw = await deps.l2Cache.get(workspace.workspaceId, l2Key);
      if (cachedRaw !== undefined) {
        try {
          cachedPayload = JSON.parse(cachedRaw) as CachedSanitizedPayload;
        } catch {
          cachedPayload = null;
        }
      }
    }

    let sanitizedMessages: SanitizedMessage[];
    let sourceTitle: string;

    if (cachedPayload) {
      sanitizedMessages = cachedPayload.messages;
      sourceTitle = cachedPayload.sourceTitle;
    } else {
      const adapter = deps.resolveProvider(scope);
      if (!adapter) {
        throw new Error(PROVIDER_UNAVAILABLE_MESSAGE);
      }

      const conversation = await adapter.readScope({
        scope,
        limit,
        sinceIso,
      });

      sanitizedMessages = conversation.messages.map((m) =>
        sanitizeMessage(m, internalDomains)
      );
      sourceTitle = `${scope.displayTitle} (${scope.scopeKind})`;

      const toCache = JSON.stringify({
        messages: sanitizedMessages,
        sourceTitle,
      } satisfies CachedSanitizedPayload);

      if (workspace.cacheMode === "memory") {
        deps.cache.set(l1Key, toCache, workspace.cacheTtlSeconds);
      } else if (workspace.cacheMode === "encrypted_disk" && deps.l2Cache) {
        await deps.l2Cache.set(
          workspace.workspaceId,
          l2Key,
          toCache,
          workspace.cacheTtlSeconds
        );
      }
    }

    if (sanitizedMessages.some((m) => m.trustLevel !== "internal_domain")) {
      sessionTaint = "external_context_read";
    }

    // Always re-apply spotlighting with a fresh random fence on every call (even on cache hits)
    const processed = await sanitizer.process(sanitizedMessages, {
      mode: workspace.sanitizationMode,
      maxResponseChars: maxCharsOverride ?? workspace.maxResponseChars,
      sourceTitle,
    });

    return {
      text: processed.content,
      warnings: processed.warnings,
      messageCount: sanitizedMessages.length,
    };
  };

  // --- Read-Only Tool 1: list_project_context ---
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

      const includeAccessMode = result.workspace.maxAccessMode !== "read_only";
      const items = result.scopes.map((s) =>
        includeAccessMode
          ? {
              context_id: s.contextId,
              source_type: s.scopeKind,
              title: s.displayTitle,
              access_mode: s.effectiveAccessMode,
            }
          : {
              context_id: s.contextId,
              source_type: s.scopeKind,
              title: s.displayTitle,
            }
      );

      const payload = JSON.stringify({
        status: "OK",
        workspace_access_ceiling: result.workspace.maxAccessMode,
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

  // --- Read-Only Tool 2: read_project_context ---
  server.registerTool(
    "read_project_context",
    {
      title: "Read Project Context",
      description:
        "Read sanitized, folder-authorized messages for a single mapped context_id returned by list_project_context.",
      inputSchema: z.object({
        context_id: z.string().min(1).max(128),
        limit: z.number().int().min(1).max(50).optional(),
        since_iso: ISO_DATE_SCHEMA,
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

        const errMsg = sanitizeErrorForAgent(err);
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

  // --- Read-Only Tool 3: get_recent_context_updates ---
  server.registerTool(
    "get_recent_context_updates",
    {
      title: "Get Recent Context Updates",
      description:
        "Aggregate the latest sanitized messages across all mapped Gmail and Teams sources for the active workspace.",
      inputSchema: z.object({
        since_iso: ISO_DATE_SCHEMA,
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
        const remaining = auth.workspace.maxResponseChars - totalChars;
        if (remaining < 512) break;
        try {
          const { text, warnings } = await fetchAndSanitizeScope(
            auth.workspace,
            scope,
            Math.min(5, auth.workspace.maxMessagesPerScope),
            effectiveSince,
            remaining
          );
          const section =
            warnings.length > 0 ? `[Gateway Notes: ${warnings.join(" | ")}]\n${text}` : text;
          sections.push(section);
          totalChars += section.length;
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
              bytesReturned: Buffer.byteLength(SCHEMA_DRIFT_DENIED_MESSAGE, "utf8"),
              latencyMs: Date.now() - started,
            });
            return {
              isError: true,
              content: [{ type: "text" as const, text: SCHEMA_DRIFT_DENIED_MESSAGE }],
            };
          }

          const errMsg = sanitizeErrorForAgent(err);
          deps.audit.log({
            mode: "mcp",
            workspaceId: auth.workspace.workspaceId,
            attemptedPathHash: deps.boundWorkspace.pathHash,
            toolName: "get_recent_context_updates",
            accountId: scope.accountId,
            scopeRef: scope.contextId,
            decision: "error",
            bytesReturned: Buffer.byteLength(errMsg, "utf8"),
            latencyMs: Date.now() - started,
          });
          sections.push(`[Scope '${scope.displayTitle}' unavailable: ${errMsg}]`);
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

  // --- Dynamic Conditional Registration for Granular Write / Draft Tools ---
  // Zero extra tools are registered for unmapped or read_only workspaces.
  const initialAuth = deps.policyEngine.listAuthorizedScopes(deps.boundWorkspace.canonicalPath);
  const hasDraftScope =
    initialAuth.mapped &&
    initialAuth.scopes.some(
      (s) => s.effectiveAccessMode === "draft_only" || s.effectiveAccessMode === "write_gated"
    );
  const hasWriteGatedScope =
    initialAuth.mapped &&
    initialAuth.scopes.some((s) => s.effectiveAccessMode === "write_gated");

  if (hasDraftScope) {
    server.registerTool(
      "create_project_draft",
      {
        title: "Create Project Draft",
        description:
          "Create an unsent draft reply inside a mapped context_id that explicitly permits draft_only or write_gated access. Never sends externally.",
        inputSchema: z.object({
          context_id: z.string().min(1).max(128),
          recipients: z.array(z.string().min(3).max(254)).max(20).optional().default([]),
          subject: z.string().max(240).optional().default(""),
          body: z.string().min(1).max(65536),
        }),
        annotations: DRAFT_ANNOTATIONS,
      },
      async ({ context_id, recipients, subject, body }) => {
        const started = Date.now();
        const check = deps.policyEngine.authorizeWriteAction({
          canonicalWorkspacePath: deps.boundWorkspace.canonicalPath,
          contextId: context_id,
          actionKind: "create_draft",
          recipients,
          bodyText: body,
          internalDomains,
        });

        if (!check.ok) {
          const decisionMap = {
            UNMAPPED_WORKSPACE: "deny_unmapped",
            RESOURCE_NOT_FOUND: "deny_scope",
            WRITE_POLICY_DENIED: "deny_write_policy",
            RECIPIENT_DENIED: "deny_recipient",
            BODY_TOO_LARGE: "deny_write_policy",
            RATE_LIMIT_EXCEEDED: "deny_rate_limit",
          } as const;
          deps.audit.log({
            mode: "mcp",
            workspaceId: check.workspace?.workspaceId ?? null,
            attemptedPathHash: deps.boundWorkspace.pathHash,
            toolName: "create_project_draft",
            accountId: check.scope?.accountId ?? null,
            scopeRef: context_id,
            decision: decisionMap[check.code],
            bytesReturned: Buffer.byteLength(check.message, "utf8"),
            latencyMs: Date.now() - started,
          });
          return {
            isError: true,
            content: [{ type: "text" as const, text: check.message }],
          };
        }

        const adapter = deps.resolveProvider(check.scope);
        if (!adapter || !adapter.createDraft) {
          const msg =
            "DRAFT_UNSUPPORTED: This upstream provider adapter does not support draft creation.";
          deps.audit.log({
            mode: "mcp",
            workspaceId: check.workspace.workspaceId,
            attemptedPathHash: deps.boundWorkspace.pathHash,
            toolName: "create_project_draft",
            accountId: check.scope.accountId,
            scopeRef: check.scope.contextId,
            decision: "error",
            bytesReturned: Buffer.byteLength(msg, "utf8"),
            latencyMs: Date.now() - started,
          });
          return { isError: true, content: [{ type: "text" as const, text: msg }] };
        }

        try {
          const created = await adapter.createDraft({
            scope: check.scope,
            recipients: check.normalizedRecipients,
            subject,
            bodyText: body,
          });
          const payload = JSON.stringify({
            status: "DRAFT_CREATED",
            draft_id: created.draftId,
            context_id: check.scope.contextId,
            note: "Draft saved for human review. No message was sent externally.",
          });
          deps.audit.log({
            mode: "mcp",
            workspaceId: check.workspace.workspaceId,
            attemptedPathHash: deps.boundWorkspace.pathHash,
            toolName: "create_project_draft",
            accountId: check.scope.accountId,
            scopeRef: check.scope.contextId,
            decision: "allow_draft",
            bytesReturned: Buffer.byteLength(payload, "utf8"),
            latencyMs: Date.now() - started,
          });
          return { content: [{ type: "text" as const, text: payload }] };
        } catch (err) {
          const errMsg = sanitizeErrorForAgent(err);
          deps.audit.log({
            mode: "mcp",
            workspaceId: check.workspace.workspaceId,
            attemptedPathHash: deps.boundWorkspace.pathHash,
            toolName: "create_project_draft",
            accountId: check.scope.accountId,
            scopeRef: check.scope.contextId,
            decision: err instanceof SchemaDriftError ? "deny_schema_drift" : "error",
            bytesReturned: Buffer.byteLength(errMsg, "utf8"),
            latencyMs: Date.now() - started,
          });
          return { isError: true, content: [{ type: "text" as const, text: errMsg }] };
        }
      }
    );
  }

  if (hasWriteGatedScope) {
    server.registerTool(
      "queue_project_reply",
      {
        title: "Queue Project Reply (Human Approval Required)",
        description:
          "Enqueue an outbound reply or Teams post for a write_gated context_id. Never sends directly; requires explicit out-of-band human approval in the Mapping UI.",
        inputSchema: z.object({
          context_id: z.string().min(1).max(128),
          recipients: z.array(z.string().min(3).max(254)).max(20).optional().default([]),
          subject: z.string().max(240).optional().default(""),
          body: z.string().min(1).max(65536),
        }),
        annotations: WRITE_GATED_ANNOTATIONS,
      },
      async ({ context_id, recipients, subject, body }) => {
        const started = Date.now();
        const resolved = deps.policyEngine.resolveAuthorizedScope(
          deps.boundWorkspace.canonicalPath,
          context_id
        );
        const actionKind =
          resolved.ok &&
          (resolved.scope.scopeKind === "teams_chat" || resolved.scope.scopeKind === "teams_channel")
            ? "post_message"
            : "send_reply";

        const check = deps.policyEngine.authorizeWriteAction({
          canonicalWorkspacePath: deps.boundWorkspace.canonicalPath,
          contextId: context_id,
          actionKind,
          recipients,
          bodyText: body,
          internalDomains,
        });

        if (!check.ok) {
          const decisionMap = {
            UNMAPPED_WORKSPACE: "deny_unmapped",
            RESOURCE_NOT_FOUND: "deny_scope",
            WRITE_POLICY_DENIED: "deny_write_policy",
            RECIPIENT_DENIED: "deny_recipient",
            BODY_TOO_LARGE: "deny_write_policy",
            RATE_LIMIT_EXCEEDED: "deny_rate_limit",
          } as const;
          deps.audit.log({
            mode: "mcp",
            workspaceId: check.workspace?.workspaceId ?? null,
            attemptedPathHash: deps.boundWorkspace.pathHash,
            toolName: "queue_project_reply",
            accountId: check.scope?.accountId ?? null,
            scopeRef: context_id,
            decision: decisionMap[check.code],
            bytesReturned: Buffer.byteLength(check.message, "utf8"),
            latencyMs: Date.now() - started,
          });
          return {
            isError: true,
            content: [{ type: "text" as const, text: check.message }],
          };
        }

        const queued = deps.policyEngine.enqueuePendingWrite({
          workspaceId: check.workspace.workspaceId,
          mappingId: check.scope.contextId,
          accountId: check.scope.accountId,
          actionKind,
          recipients: check.normalizedRecipients,
          subject,
          bodyText: body,
          bodySha256: check.bodySha256,
          bodyBytes: check.bodyBytes,
          sourceTaintLevel: sessionTaint,
        });

        const payload = JSON.stringify({
          status: "AWAITING_HUMAN_APPROVAL",
          action_id: queued.action_id,
          body_sha256: queued.body_sha256,
          source_taint_level: queued.source_taint_level,
          message:
            "Queued for out-of-band human approval in `context-gateway ui`. No message was sent.",
        });

        deps.audit.log({
          mode: "mcp",
          workspaceId: check.workspace.workspaceId,
          attemptedPathHash: deps.boundWorkspace.pathHash,
          toolName: "queue_project_reply",
          accountId: check.scope.accountId,
          scopeRef: check.scope.contextId,
          decision: "queue_write",
          bytesReturned: Buffer.byteLength(payload, "utf8"),
          latencyMs: Date.now() - started,
        });

        return { content: [{ type: "text" as const, text: payload }] };
      }
    );
  }
}
