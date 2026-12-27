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

export const WORKIQ_MCP_DEFAULT_ENDPOINT = "https://agent365.svc.cloud.microsoft/mcp";

/**
 * Work IQ exposes generic verbs (`fetch`, `create_entity`, `update_entity`,
 * `delete_entity`, `do_action`, `call_function`, `ask`, `retrieve`).
 * Gateway unconditionally blocks all write/search verbs and allows ONLY `fetch`
 * against validated resource paths.
 */
export const WORKIQ_MCP_AGENT_ALLOWLIST = new Set(["fetch"]);
export const WORKIQ_MCP_UI_ALLOWLIST = new Set(["fetch"]);

const SAFE_CHAT_ID_RE = /^[A-Za-z0-9_.:@-]+$/;
const SAFE_TEAM_ID_RE = /^[A-Za-z0-9_-]+$/;
const SAFE_CHANNEL_ID_RE = /^[A-Za-z0-9_.:@-]+$/;

const PINNED_CHAT_PATH_RE = /^\/chats\/([A-Za-z0-9_.:@-]+)\/messages$/;
const PINNED_CHANNEL_PATH_RE =
  /^\/teams\/([A-Za-z0-9_-]+)\/channels\/([A-Za-z0-9_.:@-]+)\/messages$/;
const UI_DISCOVERY_PATH_RE =
  /^\/(?:me\/chats|me\/joinedTeams|teams\/[A-Za-z0-9_-]+\/channels)$/;

export class WorkIqPathViolationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WorkIqPathViolationError";
  }
}

/**
 * Constructs and validates the exact Work IQ `fetch` path for a pinned
 * `teams_chat` or `teams_channel` scope.
 */
export function buildPinnedWorkIqPath(scope: Pick<AuthorizedScope, "scopeKind" | "externalId">): string {
  if (scope.scopeKind === "teams_chat") {
    const chatId = scope.externalId.trim();
    if (!SAFE_CHAT_ID_RE.test(chatId) || chatId.includes("..")) {
      throw new WorkIqPathViolationError("Invalid Teams chatId");
    }
    const candidate = `/chats/${chatId}/messages`;
    if (!PINNED_CHAT_PATH_RE.test(candidate)) {
      throw new WorkIqPathViolationError("Constructed chat path failed allowlist regex");
    }
    return candidate;
  }

  if (scope.scopeKind === "teams_channel") {
    const colon = scope.externalId.indexOf(":");
    if (colon === -1) {
      throw new WorkIqPathViolationError(
        "Teams channel externalId must be formatted as '<teamId>:<channelId>'"
      );
    }
    const teamId = scope.externalId.slice(0, colon).trim();
    const channelId = scope.externalId.slice(colon + 1).trim();
    if (
      !SAFE_TEAM_ID_RE.test(teamId) ||
      !SAFE_CHANNEL_ID_RE.test(channelId) ||
      teamId.includes("..") ||
      channelId.includes("..")
    ) {
      throw new WorkIqPathViolationError("Invalid Teams teamId or channelId");
    }
    const candidate = `/teams/${teamId}/channels/${channelId}/messages`;
    if (!PINNED_CHANNEL_PATH_RE.test(candidate)) {
      throw new WorkIqPathViolationError("Constructed channel path failed allowlist regex");
    }
    return candidate;
  }

  throw new WorkIqPathViolationError(
    `Unsupported scopeKind '${scope.scopeKind}' for workiq_teams_mcp`
  );
}

export function assertValidWorkIqFetchPath(
  path: string,
  mode: "mcp" | "ui",
  expectedScope?: Pick<AuthorizedScope, "scopeKind" | "externalId">
): void {
  if (path.includes("..") || path.includes("?") || path.includes("#")) {
    throw new WorkIqPathViolationError("Path traversal or query injection in Work IQ path");
  }
  if (mode === "ui" && UI_DISCOVERY_PATH_RE.test(path)) {
    return;
  }
  if (!expectedScope) {
    throw new WorkIqPathViolationError(`Path '${path}' is not permitted without pinned scope`);
  }
  const expectedPath = buildPinnedWorkIqPath(expectedScope);
  if (path !== expectedPath) {
    throw new WorkIqPathViolationError(
      `Path '${path}' does not match pinned scope path '${expectedPath}'`
    );
  }
}

interface TeamsRawMessage {
  id?: string;
  createdDateTime?: string;
  timestampIso?: string;
  senderName?: string;
  senderAddress?: string;
  from?: {
    user?: {
      displayName?: string;
      id?: string;
      userPrincipalName?: string;
      email?: string;
    };
  };
  body?: {
    contentType?: string;
    content?: string;
  };
  bodyHtml?: string;
  bodyText?: string;
  attachments?: Array<{
    name?: string;
    filename?: string;
    contentType?: string;
    content?: string;
  }>;
}

function extractAdaptiveCardText(cardJsonStr: string): string {
  try {
    const parsed = JSON.parse(cardJsonStr) as unknown;
    const texts: string[] = [];
    const walk = (node: unknown) => {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        node.forEach(walk);
        return;
      }
      const obj = node as Record<string, unknown>;
      if (typeof obj.text === "string" && obj.text.trim()) {
        texts.push(obj.text.trim());
      }
      if (typeof obj.title === "string" && obj.title.trim()) {
        texts.push(obj.title.trim());
      }
      for (const val of Object.values(obj)) {
        if (val && typeof val === "object") walk(val);
      }
    };
    walk(parsed);
    return texts.join("\n");
  } catch {
    return "";
  }
}

export function normalizeTeamsMessage(raw: TeamsRawMessage): RawProviderMessage {
  const senderName =
    raw.senderName ?? raw.from?.user?.displayName ?? "Unknown User";
  const senderAddress =
    raw.senderAddress ??
    raw.from?.user?.email ??
    raw.from?.user?.userPrincipalName ??
    "";
  const timestampIso =
    raw.timestampIso ?? raw.createdDateTime ?? new Date(0).toISOString();

  let bodyHtml = raw.bodyHtml;
  let bodyText = raw.bodyText;

  if (raw.body?.content !== undefined) {
    if (raw.body.contentType?.toLowerCase() === "html") {
      bodyHtml = raw.body.content;
    } else {
      bodyText = raw.body.content;
    }
  }

  const attachmentMeta: Array<{ filename: string; mimeType?: string }> = [];
  const cardTexts: string[] = [];

  for (const att of raw.attachments ?? []) {
    if (att.contentType === "application/vnd.microsoft.card.adaptive" && att.content) {
      const extracted = extractAdaptiveCardText(att.content);
      if (extracted) cardTexts.push(extracted);
    }
    const fname = att.filename ?? att.name;
    if (fname) {
      attachmentMeta.push({ filename: fname, mimeType: att.contentType });
    }
  }

  if (cardTexts.length > 0) {
    const suffix = `\n[Adaptive Card]:\n${cardTexts.join("\n")}`;
    if (bodyHtml !== undefined) {
      const escaped = cardTexts.join("\n").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
      bodyHtml += `<pre>${escaped}</pre>`;
    } else {
      bodyText = (bodyText ?? "") + suffix;
    }
  }

  return {
    messageId: raw.id ?? "unknown-teams-msg",
    senderName,
    senderAddress,
    timestampIso,
    bodyHtml,
    bodyText,
    attachments: attachmentMeta,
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

export interface WorkIqAdapterOptions {
  secretStore: SecretStore;
  transportOverride?: (scope: AuthorizedScope) => UpstreamTransportSpec;
  mode?: "mcp" | "ui";
}

export class WorkIqTeamsMcpAdapter implements ProviderAdapter {
  readonly providerType = "workiq_teams_mcp";
  private readonly clients = new Map<string, PinnedMcpClient>();
  private readonly mode: "mcp" | "ui";

  constructor(private readonly options: WorkIqAdapterOptions) {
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
      url: scope.endpointOrCmd || WORKIQ_MCP_DEFAULT_ENDPOINT,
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
        this.mode === "ui" ? WORKIQ_MCP_UI_ALLOWLIST : WORKIQ_MCP_AGENT_ALLOWLIST,
      mode: this.mode,
    });
    this.clients.set(scope.accountId, client);
    return client;
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const { scope } = req;
    const pinnedPath = buildPinnedWorkIqPath(scope);
    assertValidWorkIqFetchPath(pinnedPath, this.mode, scope);

    const client = this.getClient(scope);
    const res = await client.callAllowlistedTool("fetch", { path: pinnedPath });
    if (res.isError) {
      throw new Error("Upstream Work IQ Teams MCP returned an error for fetch");
    }
    const json = parsePayloadJson(res);
    const rawList =
      (json.value as TeamsRawMessage[] | undefined) ??
      (json.messages as TeamsRawMessage[] | undefined) ??
      [];

    let msgs = rawList.map(normalizeTeamsMessage);
    if (req.sinceIso) {
      const sinceMs = Date.parse(req.sinceIso);
      if (Number.isFinite(sinceMs)) {
        msgs = msgs.filter((m) => Date.parse(m.timestampIso) >= sinceMs);
      }
    }
    msgs.sort((a, b) => Date.parse(b.timestampIso) - Date.parse(a.timestampIso));
    msgs = msgs.slice(0, req.limit).reverse();

    return {
      externalId: scope.externalId,
      scopeKind: scope.scopeKind,
      title: scope.displayTitle,
      messages: msgs,
    };
  }

  /**
   * UI-only discovery helper for `/me/chats` and `/me/joinedTeams` + channels.
   */
  async uiListChatsAndChannels(account: {
    accountId: string;
    transportType: "streamable_http" | "stdio" | "direct_api";
    endpointOrCmd: string;
    args: string[];
    credentialRef: string;
    pinnedSchemaHash: string | null;
  }): Promise<{
    chats: Array<{ id: string; topic?: string }>;
    channels: Array<{ id: string; teamId: string; displayName: string }>;
  }> {
    if (this.mode !== "ui") {
      throw new Error("uiListChatsAndChannels is strictly restricted to UI mode");
    }

    const fakeScope: AuthorizedScope = {
      contextId: "ui-probe",
      workspaceId: "ui-probe",
      accountId: account.accountId,
      providerType: "workiq_teams_mcp",
      transportType: account.transportType,
      endpointOrCmd: account.endpointOrCmd,
      args: account.args,
      credentialRef: account.credentialRef,
      pinnedSchemaHash: account.pinnedSchemaHash,
      scopeKind: "teams_chat",
      externalId: "ui-probe",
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

    assertValidWorkIqFetchPath("/me/chats", "ui");
    const chatsRes = parsePayloadJson(
      await client.callAllowlistedTool("fetch", { path: "/me/chats" })
    );
    const chatsRaw =
      (chatsRes.value as Array<{ id?: string; topic?: string }> | undefined) ?? [];
    const chats = chatsRaw
      .filter((c): c is { id: string; topic?: string } => typeof c.id === "string");

    assertValidWorkIqFetchPath("/me/joinedTeams", "ui");
    const teamsRes = parsePayloadJson(
      await client.callAllowlistedTool("fetch", { path: "/me/joinedTeams" })
    );
    const teamsRaw =
      (teamsRes.value as Array<{ id?: string; displayName?: string }> | undefined) ?? [];

    const channels: Array<{ id: string; teamId: string; displayName: string }> = [];
    for (const team of teamsRaw.slice(0, 10)) {
      if (!team.id || !SAFE_TEAM_ID_RE.test(team.id)) continue;
      const chPath = `/teams/${team.id}/channels`;
      assertValidWorkIqFetchPath(chPath, "ui");
      const chRes = parsePayloadJson(
        await client.callAllowlistedTool("fetch", { path: chPath })
      );
      const chRaw =
        (chRes.value as Array<{ id?: string; displayName?: string }> | undefined) ?? [];
      for (const ch of chRaw) {
        if (ch.id) {
          channels.push({
            id: `${team.id}:${ch.id}`,
            teamId: team.id,
            displayName: `${team.displayName ?? team.id} / ${ch.displayName ?? ch.id}`,
          });
        }
      }
    }

    return { chats, channels };
  }

  async close(): Promise<void> {
    for (const c of this.clients.values()) {
      await c.close();
    }
    this.clients.clear();
  }
}
