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
  providerType: "linear_graphql" | "github_rest" | "jira_rest",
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
 * Recursive, depth-capped Atlassian Document Format (ADF) JSON -> plain text extractor.
 */
export function extractAdfText(node: unknown, depth = 0): string {
  if (!node || depth > 16) return "";
  if (typeof node === "string") return node;
  if (typeof node !== "object") return "";
  const obj = node as { type?: string; text?: string; attrs?: { text?: string; url?: string }; content?: unknown[] };
  if (obj.type === "text" && typeof obj.text === "string") return obj.text;
  if (obj.type === "hardBreak") return "\n";
  if (obj.type === "mention" && typeof obj.attrs?.text === "string") return obj.attrs.text;
  if (obj.type === "inlineCard" && typeof obj.attrs?.url === "string") return `[link: ${obj.attrs.url}]`;
  const children = Array.isArray(obj.content)
    ? obj.content.map((c) => extractAdfText(c, depth + 1)).filter(Boolean)
    : [];
  const joined = children.join(obj.type === "paragraph" || obj.type === "heading" ? "" : "\n");
  return joined;
}

/**
 * 1. Linear GraphQL Adapter (`linear_graphql`)
 * Base: https://api.linear.app/graphql
 * Always uses GraphQL variables (zero string interpolation).
 */
export class LinearGraphqlAdapter implements ProviderAdapter {
  readonly providerType = "linear_graphql";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getAuthHeader(credentialRef: string): Promise<string> {
    const token = (await this.opts.secretStore.getSecret(credentialRef))?.trim();
    if (!token) throw new Error(`Missing Linear token in keychain for '${credentialRef}'`);
    if (token.startsWith("lin_api_") || token.startsWith("Bearer ")) return token;
    return `Bearer ${token}`;
  }

  private async query<T>(endpoint: string, authHeader: string, query: string, variables: Record<string, unknown>): Promise<T> {
    const res = await safeUpstreamFetch(
      endpoint || "https://api.linear.app/graphql",
      fetchOpts("linear_graphql", this.opts, {
        method: "POST",
        headers: {
          Authorization: authHeader,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({ query, variables }),
      })
    );
    if (!res.ok) throw new Error(`Linear GraphQL failed (${res.status})`);
    const parsed = res.json<{ data?: T; errors?: Array<{ message?: string }> }>();
    if (parsed.errors && parsed.errors.length > 0) {
      throw new Error(`Linear GraphQL error: ${parsed.errors[0]?.message ?? "unknown"}`);
    }
    if (!parsed.data) throw new Error("Linear GraphQL returned empty data");
    return parsed.data;
  }

  async discoverScopes(account: DiscoverAccountInput, queryText: string): Promise<DiscoveredScopeItem[]> {
    const auth = await this.getAuthHeader(account.credentialRef);
    const data = await this.query<{
      projects?: { nodes?: Array<{ id: string; name: string; state?: string }> };
      issues?: { nodes?: Array<{ identifier: string; title: string; state?: { name?: string } }> };
    }>(
      account.endpointOrCmd,
      auth,
      `query Discover($q: String) {
        projects(first: 10, filter: { name: { containsIgnoreCase: $q } }) { nodes { id name state } }
        issues(first: 15, filter: { title: { containsIgnoreCase: $q } }) { nodes { identifier title state { name } } }
      }`,
      { q: queryText || "" }
    );
    const items: DiscoveredScopeItem[] = [];
    for (const p of data.projects?.nodes ?? []) {
      items.push({ scopeKind: "linear_project", externalId: p.id, displayTitle: `Linear Project: ${p.name}`, subtitle: p.state });
    }
    for (const i of data.issues?.nodes ?? []) {
      items.push({ scopeKind: "linear_issue", externalId: i.identifier, displayTitle: `${i.identifier}: ${i.title}`, subtitle: i.state?.name });
    }
    return items;
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("linear_graphql", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const auth = await this.getAuthHeader(req.scope.credentialRef);
    const messages: RawProviderMessage[] = [];

    if (req.scope.scopeKind === "linear_project") {
      const data = await this.query<{
        project?: {
          id: string;
          name: string;
          description?: string;
          updatedAt?: string;
          issues?: { nodes?: Array<{ identifier: string; title: string; state?: { name?: string }; assignee?: { name?: string }; updatedAt?: string }> };
        };
      }>(
        req.scope.endpointOrCmd,
        auth,
        `query ReadProject($id: String!, $first: Int!) {
          project(id: $id) {
            id name description updatedAt
            issues(first: $first) { nodes { identifier title state { name } assignee { name } updatedAt } }
          }
        }`,
        { id: req.scope.externalId, first: Math.min(Math.max(1, req.limit), 25) }
      );
      if (data.project?.description) {
        messages.push({
          messageId: data.project.id,
          senderName: "Linear Project",
          senderAddress: "unknown",
          timestampIso: data.project.updatedAt ?? new Date().toISOString(),
          subject: data.project.name,
          bodyText: data.project.description,
        });
      }
      for (const issue of data.project?.issues?.nodes ?? []) {
        messages.push({
          messageId: issue.identifier,
          senderName: issue.assignee?.name ?? "Unassigned",
          senderAddress: "unknown",
          timestampIso: issue.updatedAt ?? new Date().toISOString(),
          subject: `${issue.identifier}: ${issue.title} [${issue.state?.name ?? "Unknown"}]`,
          bodyText: `Status: ${issue.state?.name ?? "Unknown"}`,
        });
      }
    } else {
      const data = await this.query<{
        issue?: {
          id: string;
          identifier: string;
          title: string;
          description?: string;
          updatedAt?: string;
          state?: { name?: string };
          assignee?: { name?: string };
          comments?: { nodes?: Array<{ id: string; body: string; createdAt: string; user?: { name?: string } }> };
        };
      }>(
        req.scope.endpointOrCmd,
        auth,
        `query ReadIssue($id: String!, $first: Int!) {
          issue(id: $id) {
            id identifier title description updatedAt state { name } assignee { name }
            comments(first: $first) { nodes { id body createdAt user { name } } }
          }
        }`,
        { id: req.scope.externalId, first: Math.min(Math.max(1, req.limit), 50) }
      );
      if (data.issue) {
        messages.push({
          messageId: data.issue.identifier,
          senderName: data.issue.assignee?.name ?? "Linear Issue",
          senderAddress: "unknown",
          timestampIso: data.issue.updatedAt ?? new Date().toISOString(),
          subject: `${data.issue.identifier}: ${data.issue.title} [${data.issue.state?.name ?? ""}]`,
          bodyText: data.issue.description ?? "",
        });
        for (const c of data.issue.comments?.nodes ?? []) {
          messages.push({
            messageId: c.id,
            senderName: c.user?.name ?? "Linear User",
          senderAddress: "unknown",
            timestampIso: c.createdAt,
            bodyText: c.body,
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
    if (req.scope.scopeKind !== "linear_issue") {
      throw new Error("Linear comments require a linear_issue scope");
    }
    const auth = await this.getAuthHeader(req.scope.credentialRef);
    const data = await this.query<{
      commentCreate?: { success: boolean; comment?: { id: string } };
    }>(
      req.scope.endpointOrCmd,
      auth,
      `mutation CommentCreate($issueId: String!, $body: String!) {
        commentCreate(input: { issueId: $issueId, body: $body }) { success comment { id } }
      }`,
      { issueId: req.scope.externalId, body: req.bodyText }
    );
    if (!data.commentCreate?.success) throw new Error("Linear commentCreate returned success=false");
    return {
      messageId: data.commentCreate.comment?.id ?? `linear-${req.actionId}`,
      scopeKind: req.scope.scopeKind,
      externalId: req.scope.externalId,
      status: "sent",
    };
  }
}

/**
 * 2. GitHub Issues & PRs REST Adapter (`github_rest`)
 * Base: https://api.github.com
 */
export class GitHubRestAdapter implements ProviderAdapter {
  readonly providerType = "github_rest";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getHeaders(credentialRef: string): Promise<Record<string, string>> {
    const token = (await this.opts.secretStore.getSecret(credentialRef))?.trim();
    if (!token) throw new Error(`Missing GitHub PAT in keychain for '${credentialRef}'`);
    return {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
    };
  }

  private parseRepoRef(externalId: string): { owner: string; repo: string; number?: string } {
    const [repoPart, num] = externalId.split("#");
    const [owner, repo] = (repoPart ?? "").split("/");
    if (!owner || !repo) throw new Error("Invalid GitHub externalId");
    return { owner, repo, number: num };
  }

  async discoverScopes(account: DiscoverAccountInput, queryText: string): Promise<DiscoveredScopeItem[]> {
    const headers = await this.getHeaders(account.credentialRef);
    const base = (account.endpointOrCmd || "https://api.github.com").replace(/\/+$/, "");
    const q = queryText.toLowerCase();
    const res = await safeUpstreamFetch(
      `${base}/user/repos?per_page=25&sort=updated`,
      fetchOpts("github_rest", this.opts, { headers })
    );
    if (!res.ok) throw new Error(`GitHub repos list failed (${res.status})`);
    const repos = res.json<Array<{ full_name: string; description?: string | null }>>();
    return repos
      .filter((r) => !q || r.full_name.toLowerCase().includes(q))
      .slice(0, 20)
      .map((r) => ({
        scopeKind: "github_repo_issues" as const,
        externalId: r.full_name,
        displayTitle: `GitHub: ${r.full_name}`,
        subtitle: r.description ?? undefined,
      }));
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("github_rest", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const headers = await this.getHeaders(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://api.github.com").replace(/\/+$/, "");
    const { owner, repo, number } = this.parseRepoRef(req.scope.externalId);
    const o = encodeURIComponent(owner);
    const r = encodeURIComponent(repo);
    const messages: RawProviderMessage[] = [];

    if (req.scope.scopeKind === "github_repo_issues") {
      const perPage = Math.min(Math.max(1, req.limit), 30);
      const res = await safeUpstreamFetch(
        `${base}/repos/${o}/${r}/issues?state=open&per_page=${perPage}`,
        fetchOpts("github_rest", this.opts, { headers })
      );
      if (!res.ok) throw new Error(`GitHub issues list failed (${res.status})`);
      const rows = res.json<
        Array<{ number: number; title: string; body?: string | null; updated_at: string; pull_request?: unknown; user?: { login?: string; type?: string } }>
      >();
      for (const item of rows) {
        if (item.pull_request) continue;
        messages.push({
          messageId: `#${item.number}`,
          senderName: `${item.user?.login ?? "unknown"}${item.user?.type === "Bot" ? " [Bot]" : ""}`,
          senderAddress: "unknown",
          timestampIso: item.updated_at,
          subject: `#${item.number}: ${item.title}`,
          bodyText: item.body ?? "",
        });
      }
    } else {
      const num = encodeURIComponent(number!);
      const itemPath = req.scope.scopeKind === "github_pr" ? `pulls/${num}` : `issues/${num}`;
      const mainRes = await safeUpstreamFetch(
        `${base}/repos/${o}/${r}/${itemPath}`,
        fetchOpts("github_rest", this.opts, { headers })
      );
      if (!mainRes.ok) throw new Error(`GitHub ${itemPath} fetch failed (${mainRes.status})`);
      const main = mainRes.json<{ number: number; title: string; body?: string | null; updated_at: string; state?: string; user?: { login?: string; type?: string } }>();
      messages.push({
        messageId: `#${main.number}`,
        senderName: `${main.user?.login ?? "unknown"}${main.user?.type === "Bot" ? " [Bot]" : ""}`,
        senderAddress: "unknown",
        timestampIso: main.updated_at,
        subject: `#${main.number}: ${main.title} [${main.state ?? ""}]`,
        bodyText: main.body ?? "",
      });

      const commentsRes = await safeUpstreamFetch(
        `${base}/repos/${o}/${r}/issues/${num}/comments?per_page=${Math.min(Math.max(1, req.limit), 50)}`,
        fetchOpts("github_rest", this.opts, { headers })
      );
      if (commentsRes.ok) {
        const comments = commentsRes.json<Array<{ id: number; body?: string; created_at: string; user?: { login?: string; type?: string } }>>();
        for (const c of comments) {
          messages.push({
            messageId: String(c.id),
            senderName: `${c.user?.login ?? "unknown"}${c.user?.type === "Bot" ? " [Bot]" : ""}`,
            senderAddress: "unknown",
            timestampIso: c.created_at,
            bodyText: c.body ?? "",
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
    if (req.scope.scopeKind !== "github_issue" && req.scope.scopeKind !== "github_pr") {
      throw new Error("GitHub comments require github_issue or github_pr scope");
    }
    const headers = await this.getHeaders(req.scope.credentialRef);
    const base = (req.scope.endpointOrCmd || "https://api.github.com").replace(/\/+$/, "");
    const { owner, repo, number } = this.parseRepoRef(req.scope.externalId);
    const res = await safeUpstreamFetch(
      `${base}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/${encodeURIComponent(number!)}/comments`,
      fetchOpts("github_rest", this.opts, {
        method: "POST",
        headers: { ...headers, "Content-Type": "application/json" },
        body: JSON.stringify({ body: req.bodyText }),
      })
    );
    if (!res.ok) throw new Error(`GitHub comment post failed (${res.status})`);
    const created = res.json<{ id?: number }>();
    return {
      messageId: String(created.id ?? `gh-${req.actionId}`),
      scopeKind: req.scope.scopeKind,
      externalId: req.scope.externalId,
      status: "sent",
    };
  }
}

/**
 * 3. Jira Cloud REST v3 Adapter (`jira_rest`)
 * Uses Enhanced JQL `POST /search/jql` (not deprecated `/search`) and ADF v1 walker.
 */
export class JiraRestAdapter implements ProviderAdapter {
  readonly providerType = "jira_rest";
  constructor(private readonly opts: RestAdapterOptions) {}

  private async getHeaders(credentialRef: string): Promise<Record<string, string>> {
    const token = await this.opts.secretStore.getSecret(credentialRef);
    if (!token) throw new Error(`Missing Jira token in keychain for '${credentialRef}'`);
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
      `${base}/project/search?query=${encodeURIComponent(queryText)}&maxResults=20`,
      fetchOpts("jira_rest", this.opts, { headers })
    );
    if (!res.ok) throw new Error(`Jira project search failed (${res.status})`);
    const data = res.json<{ values?: Array<{ key: string; name: string }> }>();
    return (data.values ?? []).map((p) => ({
      scopeKind: "jira_project" as const,
      externalId: p.key,
      displayTitle: `Jira Project: ${p.name} (${p.key})`,
    }));
  }

  async readScope(req: ReadScopeRequest): Promise<NormalizedConversation> {
    const check = validateScopeForProvider("jira_rest", req.scope.scopeKind, req.scope.externalId);
    if (!check.valid) throw new Error(check.reason);

    const headers = await this.getHeaders(req.scope.credentialRef);
    const base = req.scope.endpointOrCmd.replace(/\/+$/, "");
    const messages: RawProviderMessage[] = [];

    if (req.scope.scopeKind === "jira_project") {
      const res = await safeUpstreamFetch(
        `${base}/search/jql`,
        fetchOpts("jira_rest", this.opts, {
          method: "POST",
          headers,
          body: JSON.stringify({
            jql: `project = "${req.scope.externalId}" ORDER BY updated DESC`,
            fields: ["summary", "status", "assignee", "updated", "description"],
            maxResults: Math.min(Math.max(1, req.limit), 25),
          }),
        })
      );
      if (!res.ok) throw new Error(`Jira /search/jql failed (${res.status})`);
      const data = res.json<{
        issues?: Array<{
          key: string;
          fields?: { summary?: string; status?: { name?: string }; assignee?: { displayName?: string }; updated?: string; description?: unknown };
        }>;
      }>();
      for (const issue of data.issues ?? []) {
        messages.push({
          messageId: issue.key,
          senderName: issue.fields?.assignee?.displayName ?? "Unassigned",
          senderAddress: "unknown",
          timestampIso: issue.fields?.updated ?? new Date().toISOString(),
          subject: `${issue.key}: ${issue.fields?.summary ?? ""} [${issue.fields?.status?.name ?? ""}]`,
          bodyText: extractAdfText(issue.fields?.description),
        });
      }
    } else {
      const key = encodeURIComponent(req.scope.externalId);
      const issueRes = await safeUpstreamFetch(
        `${base}/issue/${key}?fields=summary,description,status,assignee,updated`,
        fetchOpts("jira_rest", this.opts, { headers })
      );
      if (!issueRes.ok) throw new Error(`Jira issue fetch failed (${issueRes.status})`);
      const issue = issueRes.json<{
        key: string;
        fields?: { summary?: string; description?: unknown; status?: { name?: string }; assignee?: { displayName?: string }; updated?: string };
      }>();
      messages.push({
        messageId: issue.key,
        senderName: issue.fields?.assignee?.displayName ?? "Jira",
        senderAddress: "unknown",
        timestampIso: issue.fields?.updated ?? new Date().toISOString(),
        subject: `${issue.key}: ${issue.fields?.summary ?? ""} [${issue.fields?.status?.name ?? ""}]`,
        bodyText: extractAdfText(issue.fields?.description),
      });

      const commentsRes = await safeUpstreamFetch(
        `${base}/issue/${key}/comment?maxResults=${Math.min(Math.max(1, req.limit), 50)}`,
        fetchOpts("jira_rest", this.opts, { headers })
      );
      if (commentsRes.ok) {
        const data = commentsRes.json<{
          comments?: Array<{ id: string; author?: { displayName?: string }; created?: string; body?: unknown }>;
        }>();
        for (const c of data.comments ?? []) {
          messages.push({
            messageId: c.id,
            senderName: c.author?.displayName ?? "Jira User",
          senderAddress: "unknown",
            timestampIso: c.created ?? new Date().toISOString(),
            bodyText: extractAdfText(c.body),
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
    if (req.scope.scopeKind !== "jira_issue") {
      throw new Error("Jira comments require a jira_issue scope");
    }
    const headers = await this.getHeaders(req.scope.credentialRef);
    const base = req.scope.endpointOrCmd.replace(/\/+$/, "");
    const res = await safeUpstreamFetch(
      `${base}/issue/${encodeURIComponent(req.scope.externalId)}/comment`,
      fetchOpts("jira_rest", this.opts, {
        method: "POST",
        headers,
        body: JSON.stringify({
          body: {
            type: "doc",
            version: 1,
            content: [{ type: "paragraph", content: [{ type: "text", text: req.bodyText }] }],
          },
        }),
      })
    );
    if (!res.ok) throw new Error(`Jira comment post failed (${res.status})`);
    const created = res.json<{ id?: string }>();
    return {
      messageId: created.id ?? `jira-${req.actionId}`,
      scopeKind: req.scope.scopeKind,
      externalId: req.scope.externalId,
      status: "sent",
    };
  }
}
