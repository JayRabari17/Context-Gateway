import type { RawProviderMessage } from "../../core/sanitizer.js";
import { getProviderSpec, validateScopeForProvider } from "../provider-catalog.js";
import type {
  NormalizedConversation,
  ProviderAdapter,
  ReadScopeRequest,
  SendApprovedReplyRequest,
  SendApprovedReplyResult,
} from "../provider.interface.js";
import { buildBasicOrBearerAuth, safeUpstreamFetch, type SafeFetchOptions } from "../safe-http.js";
import type { DiscoverAccountInput, DiscoveredScopeItem, RestAdapterOptions } from "./messaging-rest.js";

function fetchOpts(
  providerType: "notion_rest" | "confluence_rest" | "google_drive_rest",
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

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function normalizeNotionUuid(id: string): string {
  const clean = id.replace(/-/g, "").toLowerCase();
  if (clean.length === 32) {
    return `${clean.slice(0, 8)}-${clean.slice(8, 12)}-${clean.slice(12, 16)}-${clean.slice(16, 20)}-${clean.slice(20)}`;
  }
  return id.toLowerCase();
}

function extractNotionRichText(arr: unknown): string {
  if (!Array.isArray(arr)) return "";
  return (arr as Array<{ plain_text?: string; text?: { content?: string } }>)
    .map((t) => t.plain_text ?? t.text?.content ?? "")
    .join("");
}

/**
 * 1. Notion API Adapter (`notion_rest`)
 * Targets Notion-Version: 2026-12-01 (uses /markdown + /data_sources/{id}/query).
 */
export class NotionRestAdapter implements ProviderAdapter {
  readonly providerType = "notion_rest";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getHeaders(credentialRef: string): Promise<Record<string, string>> {
    const token = (await this.opts.secretStore.getSecret(credentialRef))?.trim();
    if (!token) throw new Error(`Missing Notion token in keychain for '${credentialRef}'`);
    return {
      Authorization: `Bearer ${token}`,
      "Notion-Version": "2026-12-01",
      "Content-Type": "application/json",
      Accept: "application/json",
    };
  }

  async discoverScopes(account: DiscoverAccountInput, queryText: string): Promise<DiscoveredScopeItem[]> {
    const headers = await this.getHeaders(account.credentialRef);
    const base = (account.endpointOrCmd || "https://api.notion.com/v1").replace(/\/+$/, "");
    const res = await safeUpstreamFetch(
      `${base}/search`,
      fetchOpts("notion_rest", this.opts, {
        method: "POST",
        headers,
        body: JSON.stringify({ query: queryText || "", page_size: 20 }),
      })
    );
    if (!res.ok) throw new Error(`Notion search failed (${res.status})`);
    const data = res.json<{
      results?: Array<{
        id: string;
        object: string;
        title?: unknown;
        properties?: Record<string, { type?: string; title?: unknown }>;
      }>;
    }>();

    const items: DiscoveredScopeItem[] = [];
    for (const r of data.results ?? []) {
      let title = r.id;
      if (r.object === "database" || r.object === "data_source") {
        title = extractNotionRichText(r.title) || `Notion Database (${r.id.slice(0, 8)})`;
        items.push({ scopeKind: "notion_database", externalId: r.id, displayTitle: title });
      } else if (r.object === "page") {
        const titleProp = Object.values(r.properties ?? {}).find((p) => p.type === "title");
        title = extractNotionRichText(titleProp?.title) || `Notion Page (${r.id.slice(0, 8)})`;
        items.push({ scopeKind: "notion_page", externalId: r.id, displayTitle: title });
      }
    }
    return items;
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("notion_rest", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const headers = await this.getHeaders(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://api.notion.com/v1").replace(/\/+$/, "");
    const id = encodeURIComponent(normalizeNotionUuid(req.scope.externalId));
    const messages: RawProviderMessage[] = [];

    if (req.scope.scopeKind === "notion_database") {
      const dbRes = await safeUpstreamFetch(
        `${base}/databases/${id}`,
        fetchOpts("notion_rest", this.opts, { headers })
      );
      if (!dbRes.ok) throw new Error(`Notion database fetch failed (${dbRes.status})`);
      const db = dbRes.json<{ data_sources?: Array<{ id: string }>; title?: unknown }>();
      const dataSourceId = db.data_sources?.[0]?.id ?? normalizeNotionUuid(req.scope.externalId);

      const qRes = await safeUpstreamFetch(
        `${base}/data_sources/${encodeURIComponent(dataSourceId)}/query`,
        fetchOpts("notion_rest", this.opts, {
          method: "POST",
          headers,
          body: JSON.stringify({ page_size: Math.min(Math.max(1, req.limit), 25) }),
        })
      );
      if (!qRes.ok) throw new Error(`Notion data_source query failed (${qRes.status})`);
      const rows = qRes.json<{
        results?: Array<{ id: string; last_edited_time?: string; properties?: Record<string, { type?: string; title?: unknown }> }>;
      }>();
      for (const row of rows.results ?? []) {
        const titleProp = Object.values(row.properties ?? {}).find((p) => p.type === "title");
        messages.push({
          messageId: row.id,
          senderName: "Notion Database",
          senderAddress: "unknown",
          timestampIso: row.last_edited_time ?? new Date().toISOString(),
          subject: extractNotionRichText(titleProp?.title) || row.id,
          bodyText: `Page ID: ${row.id}`,
        });
      }
    } else {
      const mdRes = await safeUpstreamFetch(
        `${base}/pages/${id}/markdown`,
        fetchOpts("notion_rest", this.opts, { headers })
      );
      if (mdRes.ok) {
        const md = mdRes.json<{ markdown?: string; last_edited_time?: string }>();
        messages.push({
          messageId: req.scope.externalId,
          senderName: "Notion Page",
          senderAddress: "unknown",
          timestampIso: md.last_edited_time ?? new Date().toISOString(),
          subject: req.scope.displayTitle,
          bodyText: md.markdown ?? "",
        });
      } else {
        // Fallback to capped block children (depth 1, max 100 blocks)
        const blkRes = await safeUpstreamFetch(
          `${base}/blocks/${id}/children?page_size=100`,
          fetchOpts("notion_rest", this.opts, { headers })
        );
        if (!blkRes.ok) throw new Error(`Notion page read failed (${blkRes.status})`);
        const blks = blkRes.json<{ results?: Array<Record<string, unknown>> }>();
        const lines: string[] = [];
        for (const b of blks.results ?? []) {
          const t = typeof b.type === "string" ? b.type : "";
          const blockBody = b[t] as { rich_text?: unknown } | undefined;
          const txt = extractNotionRichText(blockBody?.rich_text);
          if (txt) lines.push(txt);
        }
        messages.push({
          messageId: req.scope.externalId,
          senderName: "Notion Page",
          senderAddress: "unknown",
          timestampIso: new Date().toISOString(),
          subject: req.scope.displayTitle,
          bodyText: lines.join("\n"),
        });
      }

      const commRes = await safeUpstreamFetch(
        `${base}/comments?block_id=${id}&page_size=50`,
        fetchOpts("notion_rest", this.opts, { headers })
      );
      if (commRes.ok) {
        const comms = commRes.json<{
          results?: Array<{ id: string; created_time?: string; rich_text?: unknown }>;
        }>();
        for (const c of comms.results ?? []) {
          messages.push({
            messageId: c.id,
            senderName: "Notion Comment",
          senderAddress: "unknown",
            timestampIso: c.created_time ?? new Date().toISOString(),
            bodyText: extractNotionRichText(c.rich_text),
          });
        }
      }
    }

    return {
      externalId: req.scope.externalId,
      scopeKind: req.scope.scopeKind,
      title: req.scope.displayTitle,
      messages,
    };
  }

  async sendApprovedReply(req: SendApprovedReplyRequest): Promise<SendApprovedReplyResult> {
    if (req.scope.scopeKind !== "notion_page") {
      throw new Error("Notion comments require a notion_page scope");
    }
    const headers = await this.getHeaders(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://api.notion.com/v1").replace(/\/+$/, "");
    const res = await safeUpstreamFetch(
      `${base}/comments`,
      fetchOpts("notion_rest", this.opts, {
        method: "POST",
        headers,
        body: JSON.stringify({
          parent: { page_id: normalizeNotionUuid(req.scope.externalId) },
          rich_text: [{ text: { content: req.bodyText } }],
        }),
      })
    );
    if (!res.ok) throw new Error(`Notion comment post failed (${res.status})`);
    const created = res.json<{ id?: string }>();
    return {
      messageId: created.id ?? `notion-${req.actionId}`,
      scopeKind: req.scope.scopeKind,
      externalId: req.scope.externalId,
      status: "sent",
    };
  }
}

/**
 * 2. Confluence Cloud REST v2 Adapter (`confluence_rest`)
 * Passes storage XHTML into bodyHtml so our htmlparser2 sanitizer strips macros/hidden CSS safely.
 */
export class ConfluenceRestAdapter implements ProviderAdapter {
  readonly providerType = "confluence_rest";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getHeaders(credentialRef: string): Promise<Record<string, string>> {
    const token = await this.opts.secretStore.getSecret(credentialRef);
    if (!token) throw new Error(`Missing Confluence token in keychain for '${credentialRef}'`);
    return {
      Authorization: buildBasicOrBearerAuth(token),
      Accept: "application/json",
      "Content-Type": "application/json",
    };
  }

  async discoverScopes(account: DiscoverAccountInput, queryText: string): Promise<DiscoveredScopeItem[]> {
    const headers = await this.getHeaders(account.credentialRef);
    const base = account.endpointOrCmd.replace(/\/+$/, "");
    const res = await safeUpstreamFetch(
      `${base}/api/v2/spaces?limit=20`,
      fetchOpts("confluence_rest", this.opts, { headers })
    );
    if (!res.ok) throw new Error(`Confluence spaces list failed (${res.status})`);
    const data = res.json<{ results?: Array<{ id: string; key: string; name: string }> }>();
    const q = queryText.toLowerCase();
    return (data.results ?? [])
      .filter((s) => !q || s.name.toLowerCase().includes(q) || s.key.toLowerCase().includes(q))
      .map((s) => ({
        scopeKind: "confluence_space" as const,
        externalId: s.id,
        displayTitle: `Confluence: ${s.name} (${s.key})`,
      }));
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("confluence_rest", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const headers = await this.getHeaders(req.scope.credentialRef);
    const base = req.scope.endpointOrCmd.replace(/\/+$/, "");
    const messages: RawProviderMessage[] = [];

    if (req.scope.scopeKind === "confluence_space") {
      let spaceId = req.scope.externalId;
      if (!/^[1-9][0-9]{0,19}$/.test(spaceId)) {
        const lookup = await safeUpstreamFetch(
          `${base}/api/v2/spaces?keys=${encodeURIComponent(spaceId)}&limit=1`,
          fetchOpts("confluence_rest", this.opts, { headers })
        );
        if (!lookup.ok) throw new Error(`Confluence space lookup failed (${lookup.status})`);
        const resolved = lookup.json<{ results?: Array<{ id: string }> }>().results?.[0]?.id;
        if (!resolved) throw new Error(`Confluence space '${spaceId}' not found`);
        spaceId = resolved;
      }
      const pagesRes = await safeUpstreamFetch(
        `${base}/api/v2/spaces/${encodeURIComponent(spaceId)}/pages?limit=${Math.min(Math.max(1, req.limit), 25)}&status=current&sort=-modified-date`,
        fetchOpts("confluence_rest", this.opts, { headers })
      );
      if (!pagesRes.ok) throw new Error(`Confluence space pages failed (${pagesRes.status})`);
      const pages = pagesRes.json<{ results?: Array<{ id: string; title: string; version?: { createdAt?: string } }> }>();
      for (const p of pages.results ?? []) {
        messages.push({
          messageId: p.id,
          senderName: "Confluence Space",
          senderAddress: "unknown",
          timestampIso: p.version?.createdAt ?? new Date().toISOString(),
          subject: p.title,
          bodyText: `Page ID: ${p.id}`,
        });
      }
    } else {
      const pid = encodeURIComponent(req.scope.externalId);
      const pageRes = await safeUpstreamFetch(
        `${base}/api/v2/pages/${pid}?body-format=storage`,
        fetchOpts("confluence_rest", this.opts, { headers })
      );
      if (!pageRes.ok) throw new Error(`Confluence page fetch failed (${pageRes.status})`);
      const page = pageRes.json<{ id: string; title: string; version?: { createdAt?: string }; body?: { storage?: { value?: string } } }>();
      messages.push({
        messageId: page.id,
        senderName: "Confluence Page",
          senderAddress: "unknown",
        timestampIso: page.version?.createdAt ?? new Date().toISOString(),
        subject: page.title,
        bodyHtml: page.body?.storage?.value ?? "",
      });

      const commRes = await safeUpstreamFetch(
        `${base}/api/v2/pages/${pid}/footer-comments?body-format=storage&limit=50`,
        fetchOpts("confluence_rest", this.opts, { headers })
      );
      if (commRes.ok) {
        const comms = commRes.json<{ results?: Array<{ id: string; version?: { createdAt?: string }; body?: { storage?: { value?: string } } }> }>();
        for (const c of comms.results ?? []) {
          messages.push({
            messageId: c.id,
            senderName: "Confluence Comment",
          senderAddress: "unknown",
            timestampIso: c.version?.createdAt ?? new Date().toISOString(),
            bodyHtml: c.body?.storage?.value ?? "",
          });
        }
      }
    }

    return {
      externalId: req.scope.externalId,
      scopeKind: req.scope.scopeKind,
      title: req.scope.displayTitle,
      messages,
    };
  }

  async sendApprovedReply(req: SendApprovedReplyRequest): Promise<SendApprovedReplyResult> {
    if (req.scope.scopeKind !== "confluence_page") {
      throw new Error("Confluence comments require a confluence_page scope");
    }
    const headers = await this.getHeaders(req.scope.credentialRef);
    const base = req.scope.endpointOrCmd.replace(/\/+$/, "");
    const safeStorage = `<p>${escapeHtml(req.bodyText)}</p>`;
    const res = await safeUpstreamFetch(
      `${base}/api/v2/footer-comments`,
      fetchOpts("confluence_rest", this.opts, {
        method: "POST",
        headers,
        body: JSON.stringify({
          pageId: req.scope.externalId,
          body: { representation: "storage", value: safeStorage },
        }),
      })
    );
    if (!res.ok) throw new Error(`Confluence comment post failed (${res.status})`);
    const created = res.json<{ id?: string }>();
    return {
      messageId: created.id ?? `confluence-${req.actionId}`,
      scopeKind: req.scope.scopeKind,
      externalId: req.scope.externalId,
      status: "sent",
    };
  }
}

/**
 * 3. Google Drive & Docs REST Adapter (`google_drive_rest`)
 * Strictly checks metadata first and refuses inline binary dumps.
 */
const ALLOWED_TEXT_MIMES = new Set(["text/plain", "text/markdown", "application/json"]);

export class GoogleDriveRestAdapter implements ProviderAdapter {
  readonly providerType = "google_drive_rest";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getToken(credentialRef: string): Promise<string> {
    const token = (await this.opts.secretStore.getSecret(credentialRef))?.trim();
    if (!token) throw new Error(`Missing Google Drive token in keychain for '${credentialRef}'`);
    return token;
  }

  async discoverScopes(account: DiscoverAccountInput, queryText: string): Promise<DiscoveredScopeItem[]> {
    const token = await this.getToken(account.credentialRef);
    const base = (account.endpointOrCmd || "https://www.googleapis.com/drive/v3").replace(/\/+$/, "");
    const escaped = queryText.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
    const q = escaped ? `name contains '${escaped}' and trashed = false` : "trashed = false";
    const res = await safeUpstreamFetch(
      `${base}/files?q=${encodeURIComponent(q)}&fields=files(id,name,mimeType)&pageSize=20&supportsAllDrives=true&includeItemsFromAllDrives=true`,
      fetchOpts("google_drive_rest", this.opts, { headers: { Authorization: `Bearer ${token}` } })
    );
    if (!res.ok) throw new Error(`Google Drive search failed (${res.status})`);
    const data = res.json<{ files?: Array<{ id: string; name: string; mimeType: string }> }>();
    return (data.files ?? []).map((f) => ({
      scopeKind: f.mimeType === "application/vnd.google-apps.folder" ? ("gdrive_folder" as const) : ("gdrive_doc" as const),
      externalId: f.id,
      displayTitle: f.name,
      subtitle: f.mimeType,
    }));
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("google_drive_rest", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const token = await this.getToken(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://www.googleapis.com/drive/v3").replace(/\/+$/, "");
    const headers = { Authorization: `Bearer ${token}` };
    const messages: RawProviderMessage[] = [];

    if (req.scope.scopeKind === "gdrive_folder") {
      const q = `'${req.scope.externalId}' in parents and trashed = false`;
      const res = await safeUpstreamFetch(
        `${base}/files?q=${encodeURIComponent(q)}&fields=files(id,name,mimeType,modifiedTime,size)&pageSize=${Math.min(Math.max(1, req.limit), 50)}&supportsAllDrives=true&includeItemsFromAllDrives=true`,
        fetchOpts("google_drive_rest", this.opts, { headers })
      );
      if (!res.ok) throw new Error(`Google Drive folder list failed (${res.status})`);
      const data = res.json<{ files?: Array<{ id: string; name: string; mimeType: string; modifiedTime?: string; size?: string }> }>();
      for (const f of data.files ?? []) {
        messages.push({
          messageId: f.id,
          senderName: "Google Drive",
          senderAddress: "unknown",
          timestampIso: f.modifiedTime ?? new Date().toISOString(),
          subject: f.name,
          bodyText: `File ID: ${f.id} | MIME: ${f.mimeType}${f.size ? ` | Size: ${f.size}B` : ""}`,
        });
      }
    } else {
      const fid = encodeURIComponent(req.scope.externalId);
      const metaRes = await safeUpstreamFetch(
        `${base}/files/${fid}?fields=id,name,mimeType,modifiedTime,size,trashed&supportsAllDrives=true`,
        fetchOpts("google_drive_rest", this.opts, { headers })
      );
      if (!metaRes.ok) throw new Error(`Google Drive file metadata failed (${metaRes.status})`);
      const meta = metaRes.json<{ id: string; name: string; mimeType: string; modifiedTime?: string; size?: string; trashed?: boolean }>();
      if (meta.trashed) throw new Error("Target Google Drive file is in Trash");

      let bodyText = "";
      if (meta.mimeType === "application/vnd.google-apps.document") {
        const expRes = await safeUpstreamFetch(
          `${base}/files/${fid}/export?mimeType=text%2Fplain`,
          fetchOpts("google_drive_rest", this.opts, { headers })
        );
        if (!expRes.ok) throw new Error(`Google Doc export failed (${expRes.status})`);
        bodyText = expRes.text.replace(/^\uFEFF/, "");
      } else if (ALLOWED_TEXT_MIMES.has(meta.mimeType)) {
        const mediaRes = await safeUpstreamFetch(
          `${base}/files/${fid}?alt=media`,
          fetchOpts("google_drive_rest", this.opts, { headers: { ...headers, Range: "bytes=0-524287" } })
        );
        if (!mediaRes.ok) throw new Error(`Google Drive text read failed (${mediaRes.status})`);
        bodyText = mediaRes.text.replace(/^\uFEFF/, "");
      } else {
        bodyText = `[Binary file omitted for safety: ${meta.name} (${meta.mimeType}, ${meta.size ?? "unknown"} bytes)]`;
      }

      messages.push({
        messageId: meta.id,
        senderName: "Google Drive",
          senderAddress: "unknown",
        timestampIso: meta.modifiedTime ?? new Date().toISOString(),
        subject: meta.name,
        bodyText,
      });

      const commRes = await safeUpstreamFetch(
        `${base}/files/${fid}/comments?fields=comments(id,content,author(displayName),createdTime,resolved)&pageSize=50`,
        fetchOpts("google_drive_rest", this.opts, { headers })
      );
      if (commRes.ok) {
        const comms = commRes.json<{ comments?: Array<{ id: string; content?: string; author?: { displayName?: string }; createdTime?: string }> }>();
        for (const c of comms.comments ?? []) {
          messages.push({
            messageId: c.id,
            senderName: c.author?.displayName ?? "Drive Commenter",
          senderAddress: "unknown",
            timestampIso: c.createdTime ?? new Date().toISOString(),
            bodyText: c.content ?? "",
          });
        }
      }
    }

    return {
      externalId: req.scope.externalId,
      scopeKind: req.scope.scopeKind,
      title: req.scope.displayTitle,
      messages,
    };
  }

  async sendApprovedReply(req: SendApprovedReplyRequest): Promise<SendApprovedReplyResult> {
    if (req.scope.scopeKind !== "gdrive_doc") {
      throw new Error("Google Drive comments require a gdrive_doc scope");
    }
    const token = await this.getToken(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://www.googleapis.com/drive/v3").replace(/\/+$/, "");
    const res = await safeUpstreamFetch(
      `${base}/files/${encodeURIComponent(req.scope.externalId)}/comments?fields=id,content,createdTime`,
      fetchOpts("google_drive_rest", this.opts, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ content: req.bodyText }),
      })
    );
    if (!res.ok) throw new Error(`Google Drive comment post failed (${res.status})`);
    const created = res.json<{ id?: string }>();
    return {
      messageId: created.id ?? `gdrive-${req.actionId}`,
      scopeKind: req.scope.scopeKind,
      externalId: req.scope.externalId,
      status: "sent",
    };
  }
}
