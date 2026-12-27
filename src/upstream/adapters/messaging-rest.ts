import type { SecretStore } from "../../storage/secrets.js";
import type { RawProviderMessage } from "../../core/sanitizer.js";
import {
  getProviderSpec,
  validateScopeForProvider,
  type ScopeKind,
} from "../provider-catalog.js";
import type {
  CreateDraftRequest,
  CreateDraftResult,
  NormalizedConversation,
  ProviderAdapter,
  ReadScopeRequest,
  SendApprovedReplyRequest,
  SendApprovedReplyResult,
} from "../provider.interface.js";
import { safeUpstreamFetch, type SafeFetchOptions } from "../safe-http.js";

export interface RestAdapterOptions {
  secretStore: SecretStore;
  fetchImpl?: typeof fetch;
  skipDnsCheck?: boolean;
}

export interface DiscoveredScopeItem {
  scopeKind: ScopeKind;
  externalId: string;
  displayTitle: string;
  subtitle?: string;
}

export interface DiscoverAccountInput {
  accountId: string;
  endpointOrCmd: string;
  credentialRef: string;
}

function decodeBase64Url(input: string): string {
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4));
  return Buffer.from(b64 + pad, "base64").toString("utf8");
}

function encodeBase64Url(input: string): string {
  return Buffer.from(input, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function extractGmailBody(payload: Record<string, unknown> | undefined): { text?: string; html?: string } {
  if (!payload) return {};
  const mime = typeof payload.mimeType === "string" ? payload.mimeType : "";
  const bodyObj = payload.body as { data?: string } | undefined;
  if (mime === "text/plain" && typeof bodyObj?.data === "string") {
    return { text: decodeBase64Url(bodyObj.data) };
  }
  if (mime === "text/html" && typeof bodyObj?.data === "string") {
    return { html: decodeBase64Url(bodyObj.data) };
  }
  const parts = Array.isArray(payload.parts) ? (payload.parts as Array<Record<string, unknown>>) : [];
  let text: string | undefined;
  let html: string | undefined;
  for (const part of parts) {
    const sub = extractGmailBody(part);
    if (!text && sub.text) text = sub.text;
    if (!html && sub.html) html = sub.html;
  }
  return { text, html };
}

function getGmailHeader(headers: unknown, name: string): string {
  if (!Array.isArray(headers)) return "";
  const lower = name.toLowerCase();
  const found = (headers as Array<{ name?: string; value?: string }>).find(
    (h) => typeof h.name === "string" && h.name.toLowerCase() === lower
  );
  return typeof found?.value === "string" ? found.value : "";
}

function parseSenderField(rawFrom: string): { name?: string; email?: string } {
  const match = /^(.*?)\s*<([^>]+)>$/.exec(rawFrom.trim());
  if (match) {
    return { name: match[1]?.replace(/^"|"$/g, "").trim() || undefined, email: match[2]?.trim() };
  }
  if (rawFrom.includes("@")) return { email: rawFrom.trim() };
  return { name: rawFrom.trim() || undefined };
}

function stripHeaderCrlf(value: string): string {
  return value.replace(/[\r\n]+/g, " ").trim();
}

function fetchOpts(
  providerType: "gmail_direct" | "graph_teams_direct" | "slack_rest" | "discord_rest",
  opts: RestAdapterOptions,
  extra: Omit<SafeFetchOptions, "hostAllowlist" | "maxResponseBytes" | "timeoutMs" | "fetchImpl" | "skipDnsCheck">
): SafeFetchOptions {
  const spec = getProviderSpec(providerType)!;
  return {
    ...extra,
    hostAllowlist: spec.hostAllowlist,
    maxResponseBytes: spec.maxResponseBytes,
    timeoutMs: spec.timeoutMs,
    fetchImpl: opts.fetchImpl,
    skipDnsCheck: opts.skipDnsCheck,
  };
}

/**
 * 1. Direct Gmail REST Adapter (`gmail_direct`)
 * Base: https://gmail.googleapis.com/gmail/v1
 */
export class GmailDirectAdapter implements ProviderAdapter {
  readonly providerType = "gmail_direct";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getToken(credentialRef: string): Promise<string> {
    const token = await this.opts.secretStore.getSecret(credentialRef);
    if (!token) throw new Error(`Missing OAuth token in keychain for '${credentialRef}'`);
    return token.trim();
  }

  async discoverScopes(account: DiscoverAccountInput, query: string): Promise<DiscoveredScopeItem[]> {
    const token = await this.getToken(account.credentialRef);
    const base = (account.endpointOrCmd || "https://gmail.googleapis.com/gmail/v1").replace(/\/+$/, "");
    const items: DiscoveredScopeItem[] = [];

    const labelsRes = await safeUpstreamFetch(
      `${base}/users/me/labels`,
      fetchOpts("gmail_direct", this.opts, { headers: { Authorization: `Bearer ${token}` } })
    );
    if (labelsRes.ok) {
      const data = labelsRes.json<{ labels?: Array<{ id: string; name: string }> }>();
      for (const lbl of (data.labels ?? []).slice(0, 15)) {
        if (!query || lbl.name.toLowerCase().includes(query.toLowerCase())) {
          items.push({
            scopeKind: "gmail_label",
            externalId: lbl.id,
            displayTitle: `Gmail Label: ${lbl.name}`,
          });
        }
      }
    }

    const qParam = query ? `&q=${encodeURIComponent(query)}` : "";
    const threadsRes = await safeUpstreamFetch(
      `${base}/users/me/threads?maxResults=10${qParam}`,
      fetchOpts("gmail_direct", this.opts, { headers: { Authorization: `Bearer ${token}` } })
    );
    if (threadsRes.ok) {
      const data = threadsRes.json<{ threads?: Array<{ id: string; snippet?: string }> }>();
      for (const t of data.threads ?? []) {
        items.push({
          scopeKind: "gmail_thread",
          externalId: t.id,
          displayTitle: (t.snippet || `Thread ${t.id}`).slice(0, 80),
        });
      }
    }
    return items;
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("gmail_direct", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const token = await this.getToken(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://gmail.googleapis.com/gmail/v1").replace(/\/+$/, "");
    const headers = { Authorization: `Bearer ${token}` };

    const threadIds: string[] = [];
    if (req.scope.scopeKind === "gmail_thread") {
      threadIds.push(req.scope.externalId);
    } else {
      const maxT = Math.min(Math.max(1, req.scope.labelMaxThreads || 15), 25);
      const listRes = await safeUpstreamFetch(
        `${base}/users/me/threads?labelIds=${encodeURIComponent(req.scope.externalId)}&maxResults=${maxT}`,
        fetchOpts("gmail_direct", this.opts, { headers })
      );
      if (!listRes.ok) throw new Error(`Gmail REST threads.list failed (${listRes.status})`);
      const data = listRes.json<{ threads?: Array<{ id: string }> }>();
      for (const t of data.threads ?? []) threadIds.push(t.id);
    }

    const messages: RawProviderMessage[] = [];
    for (const tid of threadIds) {
      const tRes = await safeUpstreamFetch(
        `${base}/users/me/threads/${encodeURIComponent(tid)}?format=full`,
        fetchOpts("gmail_direct", this.opts, { headers })
      );
      if (!tRes.ok) throw new Error(`Gmail REST threads.get failed (${tRes.status})`);
      const thread = tRes.json<{
        messages?: Array<{
          id: string;
          internalDate?: string;
          snippet?: string;
          payload?: Record<string, unknown>;
        }>;
      }>();
      for (const msg of thread.messages ?? []) {
        const hdrs = (msg.payload?.headers ?? []) as unknown;
        const from = parseSenderField(getGmailHeader(hdrs, "From"));
        const subject = getGmailHeader(hdrs, "Subject");
        const dateIso = msg.internalDate
          ? new Date(Number(msg.internalDate)).toISOString()
          : getGmailHeader(hdrs, "Date") || new Date().toISOString();
        const body = extractGmailBody(msg.payload);
        messages.push({
          messageId: msg.id,
          senderName: from.name || from.email || "Unknown",
          senderAddress: from.email || "unknown",
          timestampIso: dateIso,
          subject: subject || undefined,
          bodyText: body.text ?? (!body.html ? msg.snippet ?? "" : undefined),
          bodyHtml: body.html,
        });
      }
    }

    return {
      externalId: req.scope.externalId,
      scopeKind: req.scope.scopeKind,
      title: req.scope.displayTitle,
      messages: messages.slice(-Math.max(1, req.limit)),
    };
  }

  async createDraft(req: CreateDraftRequest): Promise<CreateDraftResult> {
    if (req.scope.scopeKind !== "gmail_thread") {
      throw new Error("Gmail drafts require a gmail_thread scope");
    }
    const token = await this.getToken(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://gmail.googleapis.com/gmail/v1").replace(/\/+$/, "");
    const rfc2822 = [
      `To: ${req.recipients.map(stripHeaderCrlf).join(", ")}`,
      `Subject: ${stripHeaderCrlf(req.subject)}`,
      "Content-Type: text/plain; charset=utf-8",
      "",
      req.bodyText,
    ].join("\r\n");

    const res = await safeUpstreamFetch(
      `${base}/users/me/drafts`,
      fetchOpts("gmail_direct", this.opts, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          message: { raw: encodeBase64Url(rfc2822), threadId: req.scope.externalId },
        }),
      })
    );
    if (!res.ok) throw new Error(`Gmail REST drafts.create failed (${res.status})`);
    const created = res.json<{ id?: string }>();
    return {
      draftId: created.id ?? `draft-${Date.now()}`,
      scopeKind: req.scope.scopeKind,
      externalId: req.scope.externalId,
      status: "draft_created",
    };
  }

  async sendApprovedReply(req: SendApprovedReplyRequest): Promise<SendApprovedReplyResult> {
    if (req.scope.scopeKind !== "gmail_thread") {
      throw new Error("Gmail replies require a gmail_thread scope");
    }
    const token = await this.getToken(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://gmail.googleapis.com/gmail/v1").replace(/\/+$/, "");
    const rfc2822 = [
      `To: ${req.recipients.map(stripHeaderCrlf).join(", ")}`,
      `Subject: ${stripHeaderCrlf(req.subject)}`,
      "Content-Type: text/plain; charset=utf-8",
      "",
      req.bodyText,
    ].join("\r\n");

    const res = await safeUpstreamFetch(
      `${base}/users/me/messages/send`,
      fetchOpts("gmail_direct", this.opts, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ raw: encodeBase64Url(rfc2822), threadId: req.scope.externalId }),
      })
    );
    if (!res.ok) throw new Error(`Gmail REST messages.send failed (${res.status})`);
    const sent = res.json<{ id?: string }>();
    return {
      messageId: sent.id ?? `sent-${req.actionId}`,
      scopeKind: req.scope.scopeKind,
      externalId: req.scope.externalId,
      status: "sent",
    };
  }
}

/**
 * 2. Direct Microsoft Graph Teams REST Adapter (`graph_teams_direct`)
 * Base: https://graph.microsoft.com/v1.0
 * Note: Native draft_only is unsupported by Graph Teams v1.0.
 */
export class GraphTeamsDirectAdapter implements ProviderAdapter {
  readonly providerType = "graph_teams_direct";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getToken(credentialRef: string): Promise<string> {
    const token = await this.opts.secretStore.getSecret(credentialRef);
    if (!token) throw new Error(`Missing Entra Bearer token in keychain for '${credentialRef}'`);
    return token.trim();
  }

  private parseChannelId(externalId: string): { teamId: string; channelId: string } {
    const sep = externalId.includes("::") ? "::" : ":";
    const idx = externalId.indexOf(sep);
    if (idx <= 0) throw new Error("Invalid teams_channel externalId (expected teamId::channelId)");
    return { teamId: externalId.slice(0, idx), channelId: externalId.slice(idx + sep.length) };
  }

  async discoverScopes(account: DiscoverAccountInput, query: string): Promise<DiscoveredScopeItem[]> {
    const token = await this.getToken(account.credentialRef);
    const base = (account.endpointOrCmd || "https://graph.microsoft.com/v1.0").replace(/\/+$/, "");
    const headers = { Authorization: `Bearer ${token}` };
    const items: DiscoveredScopeItem[] = [];
    const q = query.toLowerCase();

    const chatsRes = await safeUpstreamFetch(
      `${base}/me/chats?$top=20`,
      fetchOpts("graph_teams_direct", this.opts, { headers })
    );
    if (chatsRes.ok) {
      const data = chatsRes.json<{ value?: Array<{ id: string; topic?: string | null; chatType?: string }> }>();
      for (const c of data.value ?? []) {
        const title = c.topic || `Teams ${c.chatType ?? "chat"} (${c.id.slice(0, 14)})`;
        if (!q || title.toLowerCase().includes(q)) {
          items.push({ scopeKind: "teams_chat", externalId: c.id, displayTitle: title });
        }
      }
    }

    const teamsRes = await safeUpstreamFetch(
      `${base}/me/joinedTeams`,
      fetchOpts("graph_teams_direct", this.opts, { headers })
    );
    if (teamsRes.ok) {
      const teams = teamsRes.json<{ value?: Array<{ id: string; displayName?: string }> }>().value ?? [];
      for (const team of teams.slice(0, 5)) {
        const chRes = await safeUpstreamFetch(
          `${base}/teams/${encodeURIComponent(team.id)}/channels`,
          fetchOpts("graph_teams_direct", this.opts, { headers })
        );
        if (!chRes.ok) continue;
        const channels = chRes.json<{ value?: Array<{ id: string; displayName?: string }> }>().value ?? [];
        for (const ch of channels) {
          const title = `${team.displayName ?? "Team"} / ${ch.displayName ?? ch.id}`;
          if (!q || title.toLowerCase().includes(q)) {
            items.push({
              scopeKind: "teams_channel",
              externalId: `${team.id}::${ch.id}`,
              displayTitle: title,
            });
          }
        }
      }
    }
    return items;
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("graph_teams_direct", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const token = await this.getToken(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://graph.microsoft.com/v1.0").replace(/\/+$/, "");
    const top = Math.min(Math.max(1, req.limit), 50);

    let url: string;
    if (req.scope.scopeKind === "teams_chat") {
      url = `${base}/chats/${encodeURIComponent(req.scope.externalId)}/messages?$top=${top}`;
    } else {
      const { teamId, channelId } = this.parseChannelId(req.scope.externalId);
      url = `${base}/teams/${encodeURIComponent(teamId)}/channels/${encodeURIComponent(channelId)}/messages?$top=${top}`;
    }

    const res = await safeUpstreamFetch(
      url,
      fetchOpts("graph_teams_direct", this.opts, { headers: { Authorization: `Bearer ${token}` } })
    );
    if (!res.ok) throw new Error(`Graph Teams REST read failed (${res.status})`);
    const data = res.json<{
      value?: Array<{
        id: string;
        createdDateTime?: string;
        messageType?: string;
        from?: { user?: { displayName?: string } };
        body?: { contentType?: string; content?: string };
        attachments?: Array<{ contentType?: string; content?: string; name?: string }>;
      }>;
    }>();

    const messages: RawProviderMessage[] = [];
    for (const m of data.value ?? []) {
      if (m.messageType && m.messageType !== "message") continue;
      const isHtml = m.body?.contentType?.toLowerCase() === "html";
      const cardNotes: string[] = [];
      for (const att of m.attachments ?? []) {
        if (att.contentType === "application/vnd.microsoft.card.adaptive" && att.content) {
          try {
            const parsed = JSON.parse(att.content) as { body?: Array<{ text?: string }> };
            const texts = (parsed.body ?? []).map((b) => b.text).filter(Boolean);
            if (texts.length > 0) cardNotes.push(`[Adaptive Card]: ${texts.join(" | ")}`);
          } catch {
            // Ignore malformed adaptive cards
          }
        }
      }
      const extraText = cardNotes.length > 0 ? `\n${cardNotes.join("\n")}` : "";
      messages.push({
        messageId: m.id,
        senderName: m.from?.user?.displayName ?? "Teams User",
        senderAddress: "unknown",
        timestampIso: m.createdDateTime ?? new Date().toISOString(),
        bodyHtml: isHtml ? (m.body?.content ?? "") : undefined,
        bodyText: !isHtml ? `${m.body?.content ?? ""}${extraText}` : extraText || undefined,
      });
    }

    return {
      externalId: req.scope.externalId,
      scopeKind: req.scope.scopeKind,
      title: req.scope.displayTitle,
      messages: messages.reverse(),
    };
  }

  async sendApprovedReply(req: SendApprovedReplyRequest): Promise<SendApprovedReplyResult> {
    const token = await this.getToken(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://graph.microsoft.com/v1.0").replace(/\/+$/, "");
    let url: string;
    if (req.scope.scopeKind === "teams_chat") {
      url = `${base}/chats/${encodeURIComponent(req.scope.externalId)}/messages`;
    } else {
      const { teamId, channelId } = this.parseChannelId(req.scope.externalId);
      url = `${base}/teams/${encodeURIComponent(teamId)}/channels/${encodeURIComponent(channelId)}/messages`;
    }

    const res = await safeUpstreamFetch(
      url,
      fetchOpts("graph_teams_direct", this.opts, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ body: { contentType: "text", content: req.bodyText } }),
      })
    );
    if (!res.ok) throw new Error(`Graph Teams REST post failed (${res.status})`);
    const created = res.json<{ id?: string }>();
    return {
      messageId: created.id ?? `teams-${req.actionId}`,
      scopeKind: req.scope.scopeKind,
      externalId: req.scope.externalId,
      status: "sent",
    };
  }
}

/**
 * 3. Slack Web API Adapter (`slack_rest`)
 * Base: https://slack.com/api
 * Always checks JSON `ok === true` even on HTTP 200.
 */
export class SlackRestAdapter implements ProviderAdapter {
  readonly providerType = "slack_rest";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getToken(credentialRef: string): Promise<string> {
    const token = await this.opts.secretStore.getSecret(credentialRef);
    if (!token) throw new Error(`Missing Slack token in keychain for '${credentialRef}'`);
    return token.trim();
  }

  async discoverScopes(account: DiscoverAccountInput, query: string): Promise<DiscoveredScopeItem[]> {
    const token = await this.getToken(account.credentialRef);
    const base = (account.endpointOrCmd || "https://slack.com/api").replace(/\/+$/, "");
    const res = await safeUpstreamFetch(
      `${base}/conversations.list?types=public_channel,private_channel&limit=100`,
      fetchOpts("slack_rest", this.opts, { headers: { Authorization: `Bearer ${token}` } })
    );
    if (!res.ok) throw new Error(`Slack conversations.list failed (${res.status})`);
    const data = res.json<{
      ok: boolean;
      error?: string;
      channels?: Array<{ id: string; name?: string; topic?: { value?: string } }>;
    }>();
    if (!data.ok) throw new Error(`Slack API error: ${data.error ?? "unknown_error"}`);
    const q = query.toLowerCase();
    return (data.channels ?? [])
      .filter((c) => !q || (c.name ?? "").toLowerCase().includes(q))
      .slice(0, 25)
      .map((c) => ({
        scopeKind: "slack_channel" as const,
        externalId: c.id,
        displayTitle: `#${c.name ?? c.id}`,
        subtitle: c.topic?.value || undefined,
      }));
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("slack_rest", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const token = await this.getToken(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://slack.com/api").replace(/\/+$/, "");
    const limit = Math.min(Math.max(1, req.limit), 200);

    let url: string;
    if (req.scope.scopeKind === "slack_thread") {
      const [channelId, threadTs] = req.scope.externalId.split(":");
      url = `${base}/conversations.replies?channel=${encodeURIComponent(channelId!)}&ts=${encodeURIComponent(threadTs!)}&limit=${limit}`;
    } else {
      url = `${base}/conversations.history?channel=${encodeURIComponent(req.scope.externalId)}&limit=${limit}`;
    }

    const res = await safeUpstreamFetch(
      url,
      fetchOpts("slack_rest", this.opts, { headers: { Authorization: `Bearer ${token}` } })
    );
    if (!res.ok) throw new Error(`Slack read failed (${res.status})`);
    const data = res.json<{
      ok: boolean;
      error?: string;
      messages?: Array<{ ts: string; user?: string; username?: string; bot_id?: string; text?: string }>;
    }>();
    if (!data.ok) throw new Error(`Slack API error: ${data.error ?? "unknown_error"}`);

    const messages: RawProviderMessage[] = (data.messages ?? []).map((m) => {
      const epochMs = Math.floor(Number(m.ts) * 1000);
      return {
        messageId: m.ts,
        senderName: m.username || (m.bot_id ? `bot:${m.bot_id}` : m.user ? `user:${m.user}` : "slack-user"),
        senderAddress: "unknown",
        timestampIso: Number.isFinite(epochMs) ? new Date(epochMs).toISOString() : new Date().toISOString(),
        bodyText: m.text ?? "",
      };
    });

    return {
      externalId: req.scope.externalId,
      scopeKind: req.scope.scopeKind,
      title: req.scope.displayTitle,
      messages: req.scope.scopeKind === "slack_channel" ? messages.reverse() : messages,
    };
  }

  async sendApprovedReply(req: SendApprovedReplyRequest): Promise<SendApprovedReplyResult> {
    const token = await this.getToken(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://slack.com/api").replace(/\/+$/, "");
    const isThread = req.scope.scopeKind === "slack_thread";
    const [channel, threadTs] = isThread ? req.scope.externalId.split(":") : [req.scope.externalId, undefined];

    const res = await safeUpstreamFetch(
      `${base}/chat.postMessage`,
      fetchOpts("slack_rest", this.opts, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          channel,
          text: req.bodyText.slice(0, 4000),
          ...(threadTs ? { thread_ts: threadTs } : {}),
        }),
      })
    );
    if (!res.ok) throw new Error(`Slack chat.postMessage failed (${res.status})`);
    const data = res.json<{ ok: boolean; error?: string; ts?: string }>();
    if (!data.ok) throw new Error(`Slack API error: ${data.error ?? "unknown_error"}`);
    return {
      messageId: data.ts ?? `slack-${req.actionId}`,
      scopeKind: req.scope.scopeKind,
      externalId: req.scope.externalId,
      status: "sent",
    };
  }
}

/**
 * 4. Discord REST API v10 Adapter (`discord_rest`)
 * Base: https://discord.com/api/v10
 * Uses Bot token auth + mandatory DiscordBot User-Agent + `allowed_mentions: { parse: [] }`.
 */
export class DiscordRestAdapter implements ProviderAdapter {
  readonly providerType = "discord_rest";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getToken(credentialRef: string): Promise<string> {
    const token = await this.opts.secretStore.getSecret(credentialRef);
    if (!token) throw new Error(`Missing Discord Bot token in keychain for '${credentialRef}'`);
    return token.trim().replace(/^Bot\s+/i, "");
  }

  private headers(token: string): Record<string, string> {
    return {
      Authorization: `Bot ${token}`,
      "User-Agent": "DiscordBot (https://github.com/jayrabari/context-gateway, 0.3.0)",
    };
  }

  async discoverScopes(account: DiscoverAccountInput, query: string): Promise<DiscoveredScopeItem[]> {
    const token = await this.getToken(account.credentialRef);
    const base = (account.endpointOrCmd || "https://discord.com/api/v10").replace(/\/+$/, "");
    const q = query.toLowerCase();
    const items: DiscoveredScopeItem[] = [];

    const guildsRes = await safeUpstreamFetch(
      `${base}/users/@me/guilds`,
      fetchOpts("discord_rest", this.opts, { headers: this.headers(token) })
    );
    if (!guildsRes.ok) throw new Error(`Discord guilds list failed (${guildsRes.status})`);
    const guilds = guildsRes.json<Array<{ id: string; name: string }>>();

    for (const g of guilds.slice(0, 5)) {
      const chRes = await safeUpstreamFetch(
        `${base}/guilds/${encodeURIComponent(g.id)}/channels`,
        fetchOpts("discord_rest", this.opts, { headers: this.headers(token) })
      );
      if (!chRes.ok) continue;
      const channels = chRes.json<Array<{ id: string; name?: string; type?: number }>>();
      for (const ch of channels) {
        if (ch.type !== 0 && ch.type !== 5 && ch.type !== 11 && ch.type !== 12) continue;
        const title = `${g.name} / #${ch.name ?? ch.id}`;
        if (!q || title.toLowerCase().includes(q)) {
          items.push({
            scopeKind: ch.type === 11 || ch.type === 12 ? "discord_thread" : "discord_channel",
            externalId: ch.id,
            displayTitle: title,
          });
        }
      }
    }
    return items.slice(0, 25);
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("discord_rest", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const token = await this.getToken(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://discord.com/api/v10").replace(/\/+$/, "");
    const limit = Math.min(Math.max(1, req.limit), 100);

    const res = await safeUpstreamFetch(
      `${base}/channels/${encodeURIComponent(req.scope.externalId)}/messages?limit=${limit}`,
      fetchOpts("discord_rest", this.opts, { headers: this.headers(token) })
    );
    if (!res.ok) throw new Error(`Discord messages fetch failed (${res.status})`);
    const rows = res.json<
      Array<{
        id: string;
        timestamp: string;
        content: string;
        webhook_id?: string;
        author?: { username?: string; bot?: boolean };
        embeds?: Array<{ title?: string; description?: string }>;
      }>
    >();

    const messages: RawProviderMessage[] = rows
      .map((m) => {
        const embedText = (m.embeds ?? [])
          .map((e) => [e.title, e.description].filter(Boolean).join(": "))
          .filter(Boolean)
          .join("\n");
        const body = [m.content, embedText ? `[Embed]\n${embedText}` : ""].filter(Boolean).join("\n");
        return {
          messageId: m.id,
          senderName: m.webhook_id
            ? `webhook:${m.author?.username ?? "unknown"}`
            : m.author?.username ?? "discord-user",
          senderAddress: m.author?.username ? `${m.author.username}@discord` : "unknown@discord",
          timestampIso: m.timestamp,
          bodyText: body,
        };
      })
      .reverse();

    return {
      externalId: req.scope.externalId,
      scopeKind: req.scope.scopeKind,
      title: req.scope.displayTitle,
      messages,
    };
  }

  async sendApprovedReply(req: SendApprovedReplyRequest): Promise<SendApprovedReplyResult> {
    const token = await this.getToken(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://discord.com/api/v10").replace(/\/+$/, "");
    const res = await safeUpstreamFetch(
      `${base}/channels/${encodeURIComponent(req.scope.externalId)}/messages`,
      fetchOpts("discord_rest", this.opts, {
        method: "POST",
        headers: { ...this.headers(token), "Content-Type": "application/json" },
        body: JSON.stringify({
          content: req.bodyText.slice(0, 2000),
          allowed_mentions: { parse: [] },
        }),
      })
    );
    if (!res.ok) throw new Error(`Discord post message failed (${res.status})`);
    const created = res.json<{ id?: string }>();
    return {
      messageId: created.id ?? `discord-${req.actionId}`,
      scopeKind: req.scope.scopeKind,
      externalId: req.scope.externalId,
      status: "sent",
    };
  }
}
