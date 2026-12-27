import type { AuthorizedScope } from "../../core/policy-engine.js";
import type { RawProviderMessage } from "../../core/sanitizer.js";
import type { SecretStore } from "../../storage/secrets.js";
import {
  PinnedMcpClient,
  type ToolCallResultPayload,
  type UpstreamTransportSpec,
} from "../mcp-client-pool.js";
import { resolveBearerTokenFromVault } from "../oauth.js";
import type {
  NormalizedConversation,
  ProviderAdapter,
  ReadScopeRequest,
} from "../provider.interface.js";

export const GMAIL_MCP_DEFAULT_ENDPOINT = "https://gmailmcp.googleapis.com/mcp/v1self";

/**
 * Strict code-level tool allowlist in `mcp` agent mode:
 * - Zero write/send/reply/forward/trash tools.
 * - `search_threads` is only invoked with a server-constructed `label:<exact>` query.
 */
export const GMAIL_MCP_AGENT_ALLOWLIST = new Set([
  "get_thread",
  "get_message",
  "search_threads",
]);

/**
 * Mapping UI allowlist (never reachable from `mcp` mode or LLMs).
 */
export const GMAIL_MCP_UI_ALLOWLIST = new Set([
  "list_labels",
  "search_threads",
  "get_thread",
  "get_message",
]);

const SAFE_GMAIL_THREAD_ID_RE = /^[A-Za-z0-9_-]+$/;
const SAFE_GMAIL_LABEL_RE = /^[A-Za-z0-9_./-]+$/;

export class GmailScopeValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GmailScopeValidationError";
  }
}

export function buildPinnedGmailLabelQuery(
  labelId: string,
  lookbackDays?: number
): string {
  const trimmed = labelId.trim();
  if (!SAFE_GMAIL_LABEL_RE.test(trimmed)) {
    throw new GmailScopeValidationError(
      "Mapped Gmail label contains disallowed query operators or whitespace"
    );
  }
  const base = `label:${trimmed}`;
  if (lookbackDays && lookbackDays > 0) {
    return `${base} newer_than:${Math.min(Math.floor(lookbackDays), 3650)}d`;
  }
  return base;
}

export function validateGmailThreadId(threadId: string): string {
  const trimmed = threadId.trim();
  if (!SAFE_GMAIL_THREAD_ID_RE.test(trimmed)) {
    throw new GmailScopeValidationError("Invalid Gmail threadId format");
  }
  return trimmed;
}

function decodeBase64Url(data: string): string {
  try {
    const normalized = data.replace(/-/g, "+").replace(/_/g, "/");
    return Buffer.from(normalized, "base64").toString("utf8");
  } catch {
    return "";
  }
}

interface GmailMimePart {
  mimeType?: string;
  filename?: string;
  body?: { data?: string; size?: number; attachmentId?: string };
  parts?: GmailMimePart[];
}

interface GmailRawMessage {
  id?: string;
  internalDate?: string;
  snippet?: string;
  senderName?: string;
  senderAddress?: string;
  timestampIso?: string;
  bodyHtml?: string;
  bodyText?: string;
  payload?: {
    headers?: Array<{ name?: string; value?: string }>;
    mimeType?: string;
    body?: { data?: string; size?: number };
    parts?: GmailMimePart[];
  };
  attachments?: Array<{ filename: string; mimeType?: string; sizeBytes?: number }>;
}

function parseFromHeader(fromVal: string): { name: string; address: string } {
  const angleMatch = /^(.*?)\s*<([^<>]+)>\s*$/.exec(fromVal.trim());
  if (angleMatch?.[2]) {
    const name = (angleMatch[1] ?? "").replace(/^"|"$/g, "").trim() || angleMatch[2].trim();
    return { name, address: angleMatch[2].trim() };
  }
  const bare = fromVal.trim();
  return { name: bare || "Unknown", address: bare };
}

function extractParts(
  part: GmailMimePart | undefined,
  acc: {
    htmlChunks: string[];
    textChunks: string[];
    attachments: Array<{ filename: string; mimeType?: string; sizeBytes?: number }>;
  }
): void {
  if (!part) return;
  if (part.filename && part.filename.trim().length > 0) {
    // Metadata only — never download attachment bytes
    acc.attachments.push({
      filename: part.filename.trim(),
      mimeType: part.mimeType,
      sizeBytes: part.body?.size,
    });
  } else if (part.mimeType === "text/html" && part.body?.data) {
    acc.htmlChunks.push(decodeBase64Url(part.body.data));
  } else if (part.mimeType === "text/plain" && part.body?.data) {
    acc.textChunks.push(decodeBase64Url(part.body.data));
  }

  if (Array.isArray(part.parts)) {
    for (const child of part.parts) {
      extractParts(child, acc);
    }
  }
}

export function normalizeGmailMessage(raw: GmailRawMessage): RawProviderMessage {
  if (typeof raw.bodyHtml === "string" || typeof raw.bodyText === "string") {
    return {
      messageId: raw.id ?? "unknown-msg",
      senderName: raw.senderName ?? "Unknown",
      senderAddress: raw.senderAddress ?? "",
      timestampIso:
        raw.timestampIso ??
        (raw.internalDate ? new Date(Number(raw.internalDate)).toISOString() : new Date(0).toISOString()),
      bodyHtml: raw.bodyHtml,
      bodyText: raw.bodyText,
      attachments: raw.attachments,
    };
  }

  const headers = raw.payload?.headers ?? [];
  const getHeader = (target: string) =>
    headers.find((h) => h.name?.toLowerCase() === target)?.value ?? "";

  const fromParsed = parseFromHeader(getHeader("from"));
  const dateHeader = getHeader("date");
  let timestampIso = new Date(0).toISOString();
  if (raw.internalDate && Number.isFinite(Number(raw.internalDate))) {
    timestampIso = new Date(Number(raw.internalDate)).toISOString();
  } else if (dateHeader) {
    const parsedDate = Date.parse(dateHeader);
    if (Number.isFinite(parsedDate)) {
      timestampIso = new Date(parsedDate).toISOString();
    }
  }

  const acc = {
    htmlChunks: [] as string[],
    textChunks: [] as string[],
    attachments: [] as Array<{ filename: string; mimeType?: string; sizeBytes?: number }>,
  };
  extractParts(raw.payload, acc);

  return {
    messageId: raw.id ?? "unknown-msg",
    senderName: fromParsed.name,
    senderAddress: fromParsed.address,
    timestampIso,
    bodyHtml: acc.htmlChunks.length > 0 ? acc.htmlChunks.join("\n") : undefined,
    bodyText:
      acc.textChunks.length > 0
        ? acc.textChunks.join("\n")
        : acc.htmlChunks.length === 0
          ? raw.snippet ?? ""
          : undefined,
    attachments: acc.attachments,
  };
}

function parsePayloadJson(res: ToolCallResultPayload): Record<string, unknown> {
  if (res.structuredContent) return res.structuredContent;
  const textBlock = res.content?.find((c) => c.type === "text" && typeof c.text === "string");
  if (!textBlock?.text) return {};
  try {
    return JSON.parse(textBlock.text) as Record<string, unknown>;
  } catch {
    return {};
  }
}

export interface GmailAdapterOptions {
  secretStore: SecretStore;
  transportOverride?: (scope: AuthorizedScope) => UpstreamTransportSpec;
  mode?: "mcp" | "ui";
}

export class GoogleGmailMcpAdapter implements ProviderAdapter {
  readonly providerType = "gmail_mcp";
  private readonly clients = new Map<string, PinnedMcpClient>();
  private readonly mode: "mcp" | "ui";

  constructor(private readonly options: GmailAdapterOptions) {
    this.mode = options.mode ?? "mcp";
  }

  private createTransportSpec(scope: AuthorizedScope): UpstreamTransportSpec {
    if (this.options.transportOverride) {
      return this.options.transportOverride(scope);
    }
    if (scope.transportType === "stdio") {
      return {
        type: "stdio",
        command: scope.endpointOrCmd,
        args: scope.args,
      };
    }
    return {
      type: "streamable_http",
      url: scope.endpointOrCmd || GMAIL_MCP_DEFAULT_ENDPOINT,
      getAccessToken: () =>
        resolveBearerTokenFromVault(this.options.secretStore, scope.credentialRef),
    };
  }

  private getClient(scope: AuthorizedScope): PinnedMcpClient {
    const existing = this.clients.get(scope.accountId);
    if (existing) return existing;

    const client = new PinnedMcpClient({
      accountId: scope.accountId,
      transport: this.createTransportSpec(scope),
      pinnedSchemaHash: scope.pinnedSchemaHash,
      allowlistedTools:
        this.mode === "ui" ? GMAIL_MCP_UI_ALLOWLIST : GMAIL_MCP_AGENT_ALLOWLIST,
      mode: this.mode,
    });
    this.clients.set(scope.accountId, client);
    return client;
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const { scope } = req;
    const client = this.getClient(scope);

    if (scope.scopeKind === "gmail_thread") {
      const threadId = validateGmailThreadId(scope.externalId);
      const rawRes = await client.callAllowlistedTool("get_thread", {
        thread_id: threadId,
        threadId,
      });
      if (rawRes.isError) {
        throw new Error("Upstream Gmail MCP returned an error for get_thread");
      }
      const data = parsePayloadJson(rawRes);
      const rawMessages = (data.messages as GmailRawMessage[] | undefined) ?? [];
      return this.finalizeMessages(
        scope.externalId,
        "gmail_thread",
        (data.subject as string | undefined) ?? scope.displayTitle,
        rawMessages,
        req.limit,
        req.sinceIso
      );
    }

    if (scope.scopeKind === "gmail_label") {
      // Quirk: search_threads caps maxResults at 50 and returns at most 5 messages per thread.
      // Use search_threads ONLY to get matching threadIds, then fetch full threads via get_thread.
      const query = buildPinnedGmailLabelQuery(scope.externalId, scope.labelLookbackDays);
      const maxThreads = Math.min(Math.max(scope.labelMaxThreads, 1), 50);
      const searchRes = await client.callAllowlistedTool("search_threads", {
        q: query,
        query,
        maxResults: maxThreads,
        max_results: maxThreads,
      });
      if (searchRes.isError) {
        throw new Error("Upstream Gmail MCP returned an error for search_threads");
      }
      const searchJson = parsePayloadJson(searchRes);
      const threadsList = (searchJson.threads as Array<{ id?: string; threadId?: string }> | undefined) ?? [];
      const threadIds = threadsList
        .map((t) => t.id ?? t.threadId)
        .filter((id): id is string => typeof id === "string" && SAFE_GMAIL_THREAD_ID_RE.test(id))
        .slice(0, maxThreads);

      const allRawMessages: GmailRawMessage[] = [];
      for (const tid of threadIds) {
        const tRes = await client.callAllowlistedTool("get_thread", {
          thread_id: tid,
          threadId: tid,
        });
        if (tRes.isError) continue;
        const tJson = parsePayloadJson(tRes);
        const msgs = (tJson.messages as GmailRawMessage[] | undefined) ?? [];
        allRawMessages.push(...msgs);
      }

      return this.finalizeMessages(
        scope.externalId,
        "gmail_label",
        scope.displayTitle,
        allRawMessages,
        req.limit,
        req.sinceIso
      );
    }

    throw new GmailScopeValidationError(
      `Unsupported scopeKind '${scope.scopeKind}' for gmail_mcp adapter`
    );
  }

  private finalizeMessages(
    externalId: string,
    scopeKind: "gmail_thread" | "gmail_label",
    title: string,
    rawMessages: GmailRawMessage[],
    limit: number,
    sinceIso?: string
  ): NormalizedConversation {
    let msgs = rawMessages.map(normalizeGmailMessage);
    if (sinceIso) {
      const sinceMs = Date.parse(sinceIso);
      if (Number.isFinite(sinceMs)) {
        msgs = msgs.filter((m) => Date.parse(m.timestampIso) >= sinceMs);
      }
    }
    msgs.sort((a, b) => Date.parse(b.timestampIso) - Date.parse(a.timestampIso));
    msgs = msgs.slice(0, limit).reverse();
    return {
      externalId,
      scopeKind,
      title,
      messages: msgs,
    };
  }

  /**
   * UI-only helper to list labels and search threads during interactive folder binding.
   */
  async uiSearchForBinding(
    account: {
      accountId: string;
      transportType: "streamable_http" | "stdio" | "direct_api";
      endpointOrCmd: string;
      args: string[];
      credentialRef: string;
      pinnedSchemaHash: string | null;
    },
    query: string
  ): Promise<{ labels: Array<{ id: string; name: string }>; threads: Array<{ id: string; snippet?: string }> }> {
    if (this.mode !== "ui") {
      throw new Error("uiSearchForBinding is strictly restricted to UI mode");
    }

    const fakeScope: AuthorizedScope = {
      contextId: "ui-probe",
      workspaceId: "ui-probe",
      accountId: account.accountId,
      providerType: "gmail_mcp",
      transportType: account.transportType,
      endpointOrCmd: account.endpointOrCmd,
      args: account.args,
      credentialRef: account.credentialRef,
      pinnedSchemaHash: account.pinnedSchemaHash,
      scopeKind: "gmail_label",
      externalId: "INBOX",
      displayTitle: "UI Probe",
      labelMaxThreads: 10,
      labelLookbackDays: 30,
      accessMode: "read_only",
      effectiveAccessMode: "read_only",
      allowedRecipients: [],
      maxDraftsPerDay: 20,
      maxSendsPerDay: 5,
    };

    const client = this.getClient(fakeScope);
    const labelsRes = parsePayloadJson(await client.callAllowlistedTool("list_labels", {}));
    const labelsRaw = (labelsRes.labels as Array<{ id?: string; name?: string }> | undefined) ?? [];
    const labels = labelsRaw
      .filter((l): l is { id: string; name: string } => typeof l.id === "string" && typeof l.name === "string");

    let threads: Array<{ id: string; snippet?: string }> = [];
    if (query.trim()) {
      const threadsRes = parsePayloadJson(
        await client.callAllowlistedTool("search_threads", {
          q: query.trim(),
          query: query.trim(),
          maxResults: 15,
          max_results: 15,
        })
      );
      const tRaw =
        (threadsRes.threads as Array<{ id?: string; threadId?: string; snippet?: string }> | undefined) ?? [];
      threads = tRaw
        .map((t) => ({ id: t.id ?? t.threadId ?? "", snippet: t.snippet }))
        .filter((t) => t.id.length > 0);
    }

    return { labels, threads };
  }

  async close(): Promise<void> {
    for (const c of this.clients.values()) {
      await c.close();
    }
    this.clients.clear();
  }
}
