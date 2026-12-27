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
  providerType: "google_calendar_rest" | "sentry_rest" | "pagerduty_rest" | "zendesk_rest",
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

function stripAnsi(text: string): string {
  return text.replace(/\u001b\[[0-9;]*[a-zA-Z]/g, "");
}

function escapeZendeskLiquid(text: string): string {
  return text.replace(/\{\{/g, "{ {").replace(/\{%/g, "{ %");
}

/**
 * 1. Google Calendar REST v3 Adapter (`google_calendar_rest`)
 * Strictly read-only by default so agents never fire surprise calendar invites.
 */
export class GoogleCalendarRestAdapter implements ProviderAdapter {
  readonly providerType = "google_calendar_rest";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getToken(credentialRef: string): Promise<string> {
    const token = (await this.opts.secretStore.getSecret(credentialRef))?.trim();
    if (!token) throw new Error(`Missing Google Calendar token in keychain for '${credentialRef}'`);
    return token;
  }

  async discoverScopes(account: DiscoverAccountInput, queryText: string): Promise<DiscoveredScopeItem[]> {
    const token = await this.getToken(account.credentialRef);
    const base = (account.endpointOrCmd || "https://www.googleapis.com/calendar/v3").replace(/\/+$/, "");
    const res = await safeUpstreamFetch(
      `${base}/users/me/calendarList?maxResults=25`,
      fetchOpts("google_calendar_rest", this.opts, { headers: { Authorization: `Bearer ${token}` } })
    );
    if (!res.ok) throw new Error(`Google Calendar list failed (${res.status})`);
    const data = res.json<{ items?: Array<{ id: string; summary?: string; primary?: boolean }> }>();
    const q = queryText.toLowerCase();
    return (data.items ?? [])
      .filter((c) => !q || (c.summary ?? c.id).toLowerCase().includes(q))
      .map((c) => ({
        scopeKind: "gcal_calendar" as const,
        externalId: c.primary ? "primary" : c.id,
        displayTitle: c.summary ?? c.id,
      }));
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("google_calendar_rest", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const token = await this.getToken(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://www.googleapis.com/calendar/v3").replace(/\/+$/, "");
    const headers = { Authorization: `Bearer ${token}` };

    let url: string;
    if (req.scope.scopeKind === "gcal_event_series") {
      const [calId, eventId] = req.scope.externalId.split("::");
      url = `${base}/calendars/${encodeURIComponent(calId!)}/events/${encodeURIComponent(eventId!)}/instances?maxResults=${Math.min(Math.max(1, req.limit), 25)}`;
    } else {
      const timeMin = req.sinceIso ?? new Date(Date.now() - 14 * 86_400_000).toISOString();
      url = `${base}/calendars/${encodeURIComponent(req.scope.externalId)}/events?singleEvents=true&orderBy=startTime&timeMin=${encodeURIComponent(timeMin)}&maxResults=${Math.min(Math.max(1, req.limit), 30)}`;
    }

    const res = await safeUpstreamFetch(url, fetchOpts("google_calendar_rest", this.opts, { headers }));
    if (!res.ok) throw new Error(`Google Calendar events fetch failed (${res.status})`);
    const data = res.json<{
      items?: Array<{
        id: string;
        status?: string;
        summary?: string;
        description?: string;
        location?: string;
        organizer?: { email?: string; displayName?: string };
        start?: { dateTime?: string; date?: string };
        end?: { dateTime?: string; date?: string };
      }>;
    }>();

    const messages: RawProviderMessage[] = (data.items ?? [])
      .filter((e) => e.status !== "cancelled")
      .map((e) => {
        const isAllDay = Boolean(e.start?.date && !e.start?.dateTime);
        const startIso = e.start?.dateTime ?? (e.start?.date ? `${e.start.date}T00:00:00Z` : new Date().toISOString());
        const endIso = e.end?.dateTime ?? (e.end?.date ? `${e.end.date}T00:00:00Z` : "");
        const headerLine = isAllDay
          ? `All-day: ${e.start?.date} to ${e.end?.date ?? ""}`
          : `When: ${startIso} -> ${endIso}`;
        const desc = e.description ?? "";
        const isHtml = /<[a-z][\s\S]*>/i.test(desc);
        return {
          messageId: e.id,
          senderName: e.organizer?.displayName ?? "Calendar Event",
          senderAddress: e.organizer?.email || "unknown",
          timestampIso: startIso,
          subject: e.summary ?? "(No title)",
          bodyHtml: isHtml ? desc : undefined,
          bodyText: `${headerLine}${e.location ? ` | Location: ${e.location}` : ""}${!isHtml && desc ? `\n${desc}` : ""}`,
        };
      });

    return {
      externalId: req.scope.externalId,
      scopeKind: req.scope.scopeKind,
      title: req.scope.displayTitle,
      messages,
    };
  }
}

/**
 * 2. Sentry REST Adapter (`sentry_rest`)
 * Strictly read-only. Strips ANSI escape sequences and redacts secrets from request telemetry.
 */
export class SentryRestAdapter implements ProviderAdapter {
  readonly providerType = "sentry_rest";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getToken(credentialRef: string): Promise<string> {
    const token = (await this.opts.secretStore.getSecret(credentialRef))?.trim();
    if (!token) throw new Error(`Missing Sentry Auth Token in keychain for '${credentialRef}'`);
    return token;
  }

  async discoverScopes(account: DiscoverAccountInput, queryText: string): Promise<DiscoveredScopeItem[]> {
    const token = await this.getToken(account.credentialRef);
    const base = (account.endpointOrCmd || "https://us.sentry.io/api/0").replace(/\/+$/, "");
    const res = await safeUpstreamFetch(
      `${base}/projects/`,
      fetchOpts("sentry_rest", this.opts, { headers: { Authorization: `Bearer ${token}` } })
    );
    if (!res.ok) throw new Error(`Sentry projects list failed (${res.status})`);
    const projects = res.json<Array<{ slug: string; name: string; organization?: { slug?: string } }>>();
    const q = queryText.toLowerCase();
    return projects
      .filter((p) => p.organization?.slug && (!q || p.name.toLowerCase().includes(q) || p.slug.toLowerCase().includes(q)))
      .slice(0, 20)
      .map((p) => ({
        scopeKind: "sentry_project" as const,
        externalId: `${p.organization!.slug}/${p.slug}`,
        displayTitle: `Sentry: ${p.organization!.slug}/${p.slug}`,
      }));
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("sentry_rest", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const token = await this.getToken(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://us.sentry.io/api/0").replace(/\/+$/, "");
    const headers = { Authorization: `Bearer ${token}` };
    const [orgSlug, target] = req.scope.externalId.split("/");
    const messages: RawProviderMessage[] = [];

    if (req.scope.scopeKind === "sentry_project") {
      const res = await safeUpstreamFetch(
        `${base}/organizations/${encodeURIComponent(orgSlug!)}/issues/?project=${encodeURIComponent(target!)}&query=is%3Aunresolved&limit=${Math.min(Math.max(1, req.limit), 25)}`,
        fetchOpts("sentry_rest", this.opts, { headers })
      );
      if (!res.ok) throw new Error(`Sentry project issues failed (${res.status})`);
      const issues = res.json<Array<{ id: string; shortId?: string; title?: string; culprit?: string; count?: string | number; lastSeen?: string }>>();
      for (const issue of issues) {
        messages.push({
          messageId: issue.id,
          senderName: "Sentry Telemetry",
          senderAddress: "unknown",
          timestampIso: issue.lastSeen ?? new Date().toISOString(),
          subject: `${issue.shortId ?? issue.id}: ${stripAnsi(issue.title ?? "")}`,
          bodyText: `Culprit: ${stripAnsi(issue.culprit ?? "unknown")} | Events: ${String(issue.count ?? 0)}`,
        });
      }
    } else {
      const issueRes = await safeUpstreamFetch(
        `${base}/organizations/${encodeURIComponent(orgSlug!)}/issues/${encodeURIComponent(target!)}/`,
        fetchOpts("sentry_rest", this.opts, { headers })
      );
      if (!issueRes.ok) throw new Error(`Sentry issue fetch failed (${issueRes.status})`);
      const issue = issueRes.json<{ id: string; shortId?: string; title?: string; culprit?: string; count?: string | number; lastSeen?: string }>();
      messages.push({
        messageId: issue.id,
        senderName: "Sentry Issue",
        senderAddress: "unknown",
        timestampIso: issue.lastSeen ?? new Date().toISOString(),
        subject: `${issue.shortId ?? issue.id}: ${stripAnsi(issue.title ?? "")}`,
        bodyText: `Culprit: ${stripAnsi(issue.culprit ?? "unknown")} | Count: ${String(issue.count ?? 0)}`,
      });

      const evRes = await safeUpstreamFetch(
        `${base}/organizations/${encodeURIComponent(orgSlug!)}/issues/${encodeURIComponent(target!)}/events/?full=true`,
        fetchOpts("sentry_rest", this.opts, { headers })
      );
      if (evRes.ok) {
        const events = evRes.json<
          Array<{
            eventID: string;
            dateCreated?: string;
            message?: string;
            entries?: Array<{
              type?: string;
              data?: {
                values?: Array<{
                  type?: string;
                  value?: string;
                  stacktrace?: { frames?: Array<{ filename?: string; lineNo?: number; function?: string }> };
                }>;
              };
            }>;
          }>
        >();
        for (const ev of events.slice(0, 3)) {
          const exEntry = ev.entries?.find((e) => e.type === "exception");
          const frames: string[] = [];
          for (const val of exEntry?.data?.values ?? []) {
            frames.push(`${stripAnsi(val.type ?? "Error")}: ${stripAnsi((val.value ?? "").slice(0, 400))}`);
            for (const f of (val.stacktrace?.frames ?? []).slice(-8)) {
              frames.push(`  at ${f.function ?? "?"} (${f.filename ?? "?"}:${f.lineNo ?? 0})`);
            }
          }
          messages.push({
            messageId: ev.eventID,
            senderName: "Sentry Event (Untrusted Telemetry)",
          senderAddress: "unknown",
            timestampIso: ev.dateCreated ?? new Date().toISOString(),
            bodyText: frames.length > 0 ? frames.join("\n") : stripAnsi(ev.message ?? ""),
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
}

/**
 * 3. PagerDuty REST v2 Adapter (`pagerduty_rest`)
 * Supports read + write_gated incident notes (`POST /incidents/{id}/notes`) ONLY.
 * Explicitly blocks triggering, acknowledging, or resolving incidents.
 */
export class PagerDutyRestAdapter implements ProviderAdapter {
  readonly providerType = "pagerduty_rest";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getCredentials(credentialRef: string): Promise<{ apiKey: string; fromEmail?: string }> {
    const raw = (await this.opts.secretStore.getSecret(credentialRef))?.trim();
    if (!raw) throw new Error(`Missing PagerDuty API key in keychain for '${credentialRef}'`);
    if (raw.includes("::")) {
      const [fromEmail, apiKey] = raw.split("::");
      return { apiKey: apiKey!.trim(), fromEmail: fromEmail!.trim() };
    }
    return { apiKey: raw };
  }

  private headers(apiKey: string, fromEmail?: string): Record<string, string> {
    return {
      Authorization: `Token token=${apiKey}`,
      Accept: "application/vnd.pagerduty+json;version=2",
      "Content-Type": "application/json",
      ...(fromEmail ? { From: fromEmail } : {}),
    };
  }

  async discoverScopes(account: DiscoverAccountInput, queryText: string): Promise<DiscoveredScopeItem[]> {
    const { apiKey } = await this.getCredentials(account.credentialRef);
    const base = (account.endpointOrCmd || "https://api.pagerduty.com").replace(/\/+$/, "");
    const res = await safeUpstreamFetch(
      `${base}/services?query=${encodeURIComponent(queryText)}&limit=20`,
      fetchOpts("pagerduty_rest", this.opts, { headers: this.headers(apiKey) })
    );
    if (!res.ok) throw new Error(`PagerDuty services list failed (${res.status})`);
    const data = res.json<{ services?: Array<{ id: string; name: string; status?: string }> }>();
    return (data.services ?? []).map((s) => ({
      scopeKind: "pagerduty_service" as const,
      externalId: s.id,
      displayTitle: `PagerDuty: ${s.name}`,
      subtitle: s.status,
    }));
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("pagerduty_rest", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const { apiKey } = await this.getCredentials(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://api.pagerduty.com").replace(/\/+$/, "");
    const headers = this.headers(apiKey);
    const messages: RawProviderMessage[] = [];

    if (req.scope.scopeKind === "pagerduty_service") {
      const res = await safeUpstreamFetch(
        `${base}/incidents?service_ids[]=${encodeURIComponent(req.scope.externalId)}&statuses[]=triggered&statuses[]=acknowledged&sort_by=created_at:desc&limit=${Math.min(Math.max(1, req.limit), 25)}`,
        fetchOpts("pagerduty_rest", this.opts, { headers })
      );
      if (!res.ok) throw new Error(`PagerDuty incidents list failed (${res.status})`);
      const data = res.json<{ incidents?: Array<{ id: string; title: string; status: string; urgency?: string; created_at: string }> }>();
      for (const inc of data.incidents ?? []) {
        messages.push({
          messageId: inc.id,
          senderName: "PagerDuty Incident",
          senderAddress: "unknown",
          timestampIso: inc.created_at,
          subject: `${inc.id}: ${inc.title} [${inc.status}]`,
          bodyText: `Urgency: ${inc.urgency ?? "unknown"}`,
        });
      }
    } else {
      const id = encodeURIComponent(req.scope.externalId);
      const incRes = await safeUpstreamFetch(
        `${base}/incidents/${id}`,
        fetchOpts("pagerduty_rest", this.opts, { headers })
      );
      if (!incRes.ok) throw new Error(`PagerDuty incident fetch failed (${incRes.status})`);
      const inc = incRes.json<{ incident?: { id: string; title: string; status: string; created_at: string; description?: string } }>().incident;
      if (inc) {
        messages.push({
          messageId: inc.id,
          senderName: "PagerDuty Incident",
          senderAddress: "unknown",
          timestampIso: inc.created_at,
          subject: `${inc.id}: ${inc.title} [${inc.status}]`,
          bodyText: inc.description ?? "",
        });
      }
      const notesRes = await safeUpstreamFetch(
        `${base}/incidents/${id}/notes`,
        fetchOpts("pagerduty_rest", this.opts, { headers })
      );
      if (notesRes.ok) {
        const notes = notesRes.json<{ notes?: Array<{ id: string; content: string; created_at: string; user?: { summary?: string } }> }>();
        for (const n of notes.notes ?? []) {
          messages.push({
            messageId: n.id,
            senderName: n.user?.summary ?? "Responder",
          senderAddress: "unknown",
            timestampIso: n.created_at,
            bodyText: n.content,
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
    if (req.scope.scopeKind !== "pagerduty_incident") {
      throw new Error("PagerDuty notes require a pagerduty_incident scope");
    }
    const { apiKey, fromEmail } = await this.getCredentials(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://api.pagerduty.com").replace(/\/+$/, "");
    const res = await safeUpstreamFetch(
      `${base}/incidents/${encodeURIComponent(req.scope.externalId)}/notes`,
      fetchOpts("pagerduty_rest", this.opts, {
        method: "POST",
        headers: this.headers(apiKey, fromEmail),
        body: JSON.stringify({ note: { content: req.bodyText.slice(0, 2000) } }),
      })
    );
    if (!res.ok) throw new Error(`PagerDuty note post failed (${res.status})`);
    const created = res.json<{ note?: { id?: string } }>();
    return {
      messageId: created.note?.id ?? `pd-${req.actionId}`,
      scopeKind: req.scope.scopeKind,
      externalId: req.scope.externalId,
      status: "sent",
    };
  }
}

/**
 * 4. Zendesk Support REST v2 Adapter (`zendesk_rest`)
 * HARD INVARIANT: Approved writes ALWAYS lock `public: false` (internal note only)
 * and escape Liquid `{{` / `{%` templates so agents can NEVER email customers.
 */
export class ZendeskRestAdapter implements ProviderAdapter {
  readonly providerType = "zendesk_rest";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getHeaders(credentialRef: string): Promise<Record<string, string>> {
    const token = await this.opts.secretStore.getSecret(credentialRef);
    if (!token) throw new Error(`Missing Zendesk token in keychain for '${credentialRef}'`);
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
      `${base}/views`,
      fetchOpts("zendesk_rest", this.opts, { headers })
    );
    if (!res.ok) throw new Error(`Zendesk views list failed (${res.status})`);
    const data = res.json<{ views?: Array<{ id: number; title: string; active?: boolean }> }>();
    const q = queryText.toLowerCase();
    return (data.views ?? [])
      .filter((v) => v.active !== false && (!q || v.title.toLowerCase().includes(q)))
      .slice(0, 20)
      .map((v) => ({
        scopeKind: "zendesk_view" as const,
        externalId: String(v.id),
        displayTitle: `Zendesk View: ${v.title}`,
      }));
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("zendesk_rest", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const headers = await this.getHeaders(req.scope.credentialRef);
    const base = req.scope.endpointOrCmd.replace(/\/+$/, "");
    const messages: RawProviderMessage[] = [];

    if (req.scope.scopeKind === "zendesk_view") {
      const res = await safeUpstreamFetch(
        `${base}/views/${encodeURIComponent(req.scope.externalId)}/tickets?page[size]=${Math.min(Math.max(1, req.limit), 25)}`,
        fetchOpts("zendesk_rest", this.opts, { headers })
      );
      if (!res.ok) throw new Error(`Zendesk view tickets failed (${res.status})`);
      const data = res.json<{ tickets?: Array<{ id: number; subject?: string; status?: string; updated_at?: string; description?: string }> }>();
      for (const t of data.tickets ?? []) {
        messages.push({
          messageId: String(t.id),
          senderName: "Zendesk Customer Ticket",
          senderAddress: "unknown",
          timestampIso: t.updated_at ?? new Date().toISOString(),
          subject: `#${t.id}: ${t.subject ?? ""} [${t.status ?? ""}]`,
          bodyText: t.description ?? "",
        });
      }
    } else {
      const tid = encodeURIComponent(req.scope.externalId);
      const res = await safeUpstreamFetch(
        `${base}/tickets/${tid}/comments?page[size]=${Math.min(Math.max(1, req.limit), 50)}`,
        fetchOpts("zendesk_rest", this.opts, { headers })
      );
      if (!res.ok) throw new Error(`Zendesk ticket comments failed (${res.status})`);
      const data = res.json<{
        comments?: Array<{
          id: number;
          plain_body?: string;
          body?: string;
          public?: boolean;
          author_id?: number;
          created_at?: string;
          metadata?: { flags?: number[] };
        }>;
      }>();
      for (const c of data.comments ?? []) {
        const flags = c.metadata?.flags ?? [];
        const flagTag = flags.length > 0 ? ` [flags:${flags.join(",")}]` : "";
        messages.push({
          messageId: String(c.id),
          senderName: `${c.public ? "Public Customer/Agent" : "Internal Note"} (author:${c.author_id ?? "?"})${flagTag}`,
          senderAddress: "unknown",
          timestampIso: c.created_at ?? new Date().toISOString(),
          bodyText: c.plain_body ?? c.body ?? "",
        });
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
    if (req.scope.scopeKind !== "zendesk_ticket") {
      throw new Error("Zendesk internal notes require a zendesk_ticket scope");
    }
    const headers = await this.getHeaders(req.scope.credentialRef);
    const base = req.scope.endpointOrCmd.replace(/\/+$/, "");
    // Hard invariant: ALWAYS public: false (internal note only) + Liquid escaping
    const res = await safeUpstreamFetch(
      `${base}/tickets/${encodeURIComponent(req.scope.externalId)}`,
      fetchOpts("zendesk_rest", this.opts, {
        method: "PUT",
        headers,
        body: JSON.stringify({
          ticket: {
            comment: {
              body: escapeZendeskLiquid(req.bodyText),
              public: false,
            },
          },
        }),
      })
    );
    if (!res.ok) throw new Error(`Zendesk internal note update failed (${res.status})`);
    return {
      messageId: `zd-note-${req.actionId}`,
      scopeKind: req.scope.scopeKind,
      externalId: req.scope.externalId,
      status: "sent",
    };
  }
}
