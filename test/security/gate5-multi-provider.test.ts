import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { openGatewayDatabase } from "../../src/storage/db.js";
import { MemorySecretStore } from "../../src/storage/secrets.js";
import {
  PROVIDER_CATALOG,
  ALL_PROVIDER_TYPES,
  ALL_SCOPE_KINDS,
  getProviderSpec,
  validateScopeForProvider,
  type ProviderType,
  type ScopeKind,
} from "../../src/upstream/provider-catalog.js";
import {
  assertSafeUpstreamUrl,
  isBlockedIpAddress,
  safeUpstreamFetch,
  UpstreamSecurityError,
} from "../../src/upstream/safe-http.js";
import {
  GmailDirectAdapter,
  GraphTeamsDirectAdapter,
  SlackRestAdapter,
  DiscordRestAdapter,
} from "../../src/upstream/adapters/messaging-rest.js";
import {
  LinearGraphqlAdapter,
  GitHubRestAdapter,
  JiraRestAdapter,
  extractAdfText,
} from "../../src/upstream/adapters/trackers-rest.js";
import {
  NotionRestAdapter,
  ConfluenceRestAdapter,
  GoogleDriveRestAdapter,
} from "../../src/upstream/adapters/docs-rest.js";
import {
  GoogleCalendarRestAdapter,
  SentryRestAdapter,
  PagerDutyRestAdapter,
  ZendeskRestAdapter,
} from "../../src/upstream/adapters/incidents-rest.js";
import { MockUpstreamMcpServer } from "../../src/upstream/adapters/mock-mcp.js";
import { PolicyEngine, type AuthorizedScope } from "../../src/core/policy-engine.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ctx-gw-gate5-"));
  tempDirs.push(dir);
  return dir;
}

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function makeScope(
  providerType: ProviderType,
  endpointOrCmd: string,
  scopeKind: ScopeKind,
  externalId: string,
  credentialRef = "cred_test"
): AuthorizedScope {
  return {
    contextId: `ctx_${providerType}_${scopeKind}`,
    workspaceId: "ws_test",
    accountId: `acc_${providerType}`,
    providerType,
    transportType: "direct_api",
    endpointOrCmd,
    args: [],
    credentialRef,
    pinnedSchemaHash: null,
    scopeKind,
    externalId,
    displayTitle: `Test ${scopeKind}`,
    labelMaxThreads: 10,
    labelLookbackDays: 30,
    accessMode: "write_gated",
    effectiveAccessMode: "write_gated",
    allowedRecipients: [],
    maxDraftsPerDay: 20,
    maxSendsPerDay: 5,
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Gate 5: Multi-Provider Catalog, SSRF Hardening, and All 14 REST/GraphQL Adapters", () => {
  it("registers all 17 providers and 29 scope kinds with strict endpoint and externalId validation", async () => {
    expect(ALL_PROVIDER_TYPES.length).toBe(17);
    expect(ALL_SCOPE_KINDS.length).toBe(29);
    expect(PROVIDER_CATALOG.length).toBe(17);

    // Reject path traversal and injection characters in externalId
    expect(validateScopeForProvider("github_rest", "github_pr", "org/repo#123").valid).toBe(true);
    expect(validateScopeForProvider("github_rest", "github_pr", "../../etc/passwd").valid).toBe(false);
    expect(validateScopeForProvider("jira_rest", "jira_issue", "ENG-42").valid).toBe(true);
    expect(validateScopeForProvider("jira_rest", "jira_issue", "../ENG-42?x=1").valid).toBe(false);
    expect(validateScopeForProvider("slack_rest", "slack_channel", "C0123456789").valid).toBe(true);
    expect(validateScopeForProvider("slack_rest", "slack_channel", "C123;DROP TABLE").valid).toBe(false);
    expect(
      validateScopeForProvider("notion_rest", "notion_page", "12345678-1234-1234-1234-1234567890ab").valid
    ).toBe(true);
    expect(validateScopeForProvider("notion_rest", "notion_page", "not-a-valid-id!").valid).toBe(false);

    // Reject untrusted hosts on endpoints via hostAllowlist
    const jiraSpec = getProviderSpec("jira_rest")!;
    expect(assertSafeUpstreamUrl("https://acme.atlassian.net", jiraSpec.hostAllowlist)).toBeInstanceOf(URL);
    expect(() => assertSafeUpstreamUrl("https://evil.example.com", jiraSpec.hostAllowlist)).toThrow(
      UpstreamSecurityError
    );

    const zdSpec = getProviderSpec("zendesk_rest")!;
    expect(assertSafeUpstreamUrl("https://acme.zendesk.com", zdSpec.hostAllowlist)).toBeInstanceOf(URL);
    expect(() => assertSafeUpstreamUrl("http://acme.zendesk.com", zdSpec.hostAllowlist)).toThrow(
      UpstreamSecurityError
    );
  });

  it("enforces safeUpstreamFetch SSRF defenses (HTTP, creds, non-443, private/metadata IPs, redirects, byte cap)", async () => {
    for (const ip of [
      "127.0.0.1",
      "10.0.0.1",
      "172.16.0.5",
      "192.168.1.10",
      "169.254.169.254",
      "100.64.0.1",
      "::1",
      "fe80::1",
      "fc00::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
    ]) {
      expect(isBlockedIpAddress(ip), `expected ${ip} to be blocked`).toBe(true);
    }
    expect(isBlockedIpAddress("140.82.121.6")).toBe(false);

    const allowGithub = [/^api\.github\.com$/i];

    await expect(
      safeUpstreamFetch("http://api.github.com/repos/a/b", {
        hostAllowlist: allowGithub,
        skipDnsCheck: true,
      })
    ).rejects.toThrow(UpstreamSecurityError);

    await expect(
      safeUpstreamFetch("https://user:pass@api.github.com/repos/a/b", {
        hostAllowlist: allowGithub,
        skipDnsCheck: true,
      })
    ).rejects.toThrow(UpstreamSecurityError);

    await expect(
      safeUpstreamFetch("https://api.github.com:8443/repos/a/b", {
        hostAllowlist: allowGithub,
        skipDnsCheck: true,
      })
    ).rejects.toThrow(UpstreamSecurityError);

    await expect(
      safeUpstreamFetch("https://evil.example.com/api.github.com", {
        hostAllowlist: allowGithub,
        skipDnsCheck: true,
      })
    ).rejects.toThrow(UpstreamSecurityError);

    await expect(
      safeUpstreamFetch("https://api.github.com/repos/a/b", {
        hostAllowlist: allowGithub,
        skipDnsCheck: true,
        fetchImpl: async () =>
          new Response("", { status: 302, headers: { location: "https://169.254.169.254/latest" } }),
      })
    ).rejects.toThrow(UpstreamSecurityError);

    await expect(
      safeUpstreamFetch("https://api.github.com/repos/a/b", {
        hostAllowlist: allowGithub,
        skipDnsCheck: true,
        maxResponseBytes: 64,
        fetchImpl: async () => new Response("A".repeat(256), { status: 200 }),
      })
    ).rejects.toThrow(UpstreamSecurityError);
  });

  it("enforces provider capability matrix in PolicyEngine and persists all 17 providers + 29 scope kinds in SQLite Migration v3", async () => {
    const dir = makeTempDir();
    const gwDb = await openGatewayDatabase({ storageDir: dir });
    const db = gwDb.db;
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO workspaces (
         workspace_id, canonical_path, label, max_access_mode, allow_external_recipients, created_at, updated_at
       ) VALUES ('ws_1', ?, 'Test WS', 'write_gated', 1, ?, ?)`
    ).run(dir, now, now);

    for (const providerType of ALL_PROVIDER_TYPES) {
      const spec = getProviderSpec(providerType)!;
      db.prepare(
        `INSERT INTO accounts (account_id, provider_type, display_name, transport_type, endpoint_or_cmd, args_json, credential_ref, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, '[]', 'cred_1', 'active', ?, ?)`
      ).run(
        `acc_${providerType}`,
        providerType,
        spec.displayName,
        spec.transportDefault,
        spec.endpointTemplate,
        now,
        now
      );

      for (const scopeDef of spec.scopes) {
        db.prepare(
          `INSERT INTO scope_mappings (mapping_id, workspace_id, account_id, scope_kind, external_id, display_title, access_mode, created_at)
           VALUES (?, 'ws_1', ?, ?, ?, ?, 'write_gated', ?)`
        ).run(
          `map_${providerType}_${scopeDef.kind}`,
          `acc_${providerType}`,
          scopeDef.kind,
          `ext_${scopeDef.kind}`,
          `Title ${scopeDef.kind}`,
          now
        );
      }
    }

    const accountCount = (db.prepare("SELECT COUNT(*) AS c FROM accounts").get() as { c: number }).c;
    const mappingCount = (db.prepare("SELECT COUNT(*) AS c FROM scope_mappings").get() as { c: number }).c;
    expect(accountCount).toBe(17);
    expect(mappingCount).toBeGreaterThanOrEqual(29);

    const policy = new PolicyEngine(db);

    // Draft is denied on Slack (provider does not support drafts)
    const slackDraft = policy.authorizeWriteAction({
      canonicalWorkspacePath: dir,
      contextId: "map_slack_rest_slack_channel",
      actionKind: "create_draft",
      recipients: [],
      bodyText: "hello",
    });
    expect(slackDraft.ok).toBe(false);

    // Send/post is denied on read-only providers (Sentry, Google Calendar)
    for (const mappingId of ["map_sentry_rest_sentry_issue", "map_google_calendar_rest_gcal_calendar"]) {
      const roRes = policy.authorizeWriteAction({
        canonicalWorkspacePath: dir,
        contextId: mappingId,
        actionKind: "post_message",
        recipients: [],
        bodyText: "should be denied",
      });
      expect(roRes.ok, `expected write denied for ${mappingId}`).toBe(false);
    }

    gwDb.close();
  });

  it("verifies Messaging REST adapters (Gmail Direct, Graph Teams, Slack, Discord)", async () => {
    const secrets = new MemorySecretStore();
    await secrets.setSecret("cred_test", "tok_test_secret");

    // 1. Gmail Direct
    const gmailScope = makeScope("gmail_direct", "https://gmail.googleapis.com", "gmail_thread", "th_123");
    const gmail = new GmailDirectAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async (url, init) => {
        const u = String(url);
        if (u.includes("/threads/th_123")) {
          const encoded = Buffer.from("Hello from Gmail Direct", "utf8").toString("base64url");
          return jsonResponse({
            id: "th_123",
            messages: [
              {
                id: "m1",
                internalDate: String(Date.parse("2026-12-24T10:00:00Z")),
                payload: {
                  headers: [
                    { name: "From", value: "Alice <alice@example.com>" },
                    { name: "Subject", value: "Budget" },
                  ],
                  mimeType: "text/plain",
                  body: { data: encoded },
                },
              },
            ],
          });
        }
        if (u.includes("/drafts") && init?.method === "POST") {
          return jsonResponse({ id: "draft_99", message: { id: "m99" } });
        }
        return jsonResponse({}, 404);
      },
    });
    const gConv = await gmail.readScope({ scope: gmailScope, limit: 25 });
    expect(gConv.messages[0]?.bodyText).toContain("Hello from Gmail Direct");
    const gDraft = await gmail.createDraft({
      scope: gmailScope,
      subject: "Re: Budget",
      bodyText: "Looks good",
      recipients: ["alice@example.com"],
    });
    expect(gDraft.draftId).toBe("draft_99");

    // 2. Graph Teams Direct
    const teamsScope = makeScope(
      "graph_teams_direct",
      "https://graph.microsoft.com",
      "teams_channel",
      "11111111-1111-1111-1111-111111111111::19:chan1@thread.tacv2"
    );
    const teams = new GraphTeamsDirectAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async (_url, init) => {
        if (init?.method === "POST") return jsonResponse({ id: "tm_sent_1" });
        return jsonResponse({
          value: [
            {
              id: "tm_1",
              createdDateTime: "2026-12-24T11:00:00Z",
              from: { user: { displayName: "Bob", id: "u1" } },
              body: { contentType: "text", content: "Deploy is green" },
            },
          ],
        });
      },
    });
    const tConv = await teams.readScope({ scope: teamsScope, limit: 25 });
    expect(tConv.messages[0]?.bodyText).toContain("Deploy is green");

    // 3. Slack REST (HTTP 200 ok:false handling)
    const slack = new SlackRestAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async (url) => {
        if (String(url).includes("C9999999999")) {
          return jsonResponse({ ok: false, error: "channel_not_found" });
        }
        return jsonResponse({
          ok: true,
          messages: [{ ts: "1735038000.000100", user: "U123", text: "Slack alert resolved" }],
        });
      },
    });
    const sConv = await slack.readScope({
      scope: makeScope("slack_rest", "https://slack.com/api", "slack_channel", "C0123456789"),
      limit: 25,
    });
    expect(sConv.messages[0]?.bodyText).toContain("Slack alert resolved");
    await expect(
      slack.readScope({
        scope: makeScope("slack_rest", "https://slack.com/api", "slack_channel", "C9999999999"),
        limit: 25,
      })
    ).rejects.toThrow(/channel_not_found/);

    // 4. Discord REST (Bot header + allowed_mentions: { parse: [] })
    let discordAuthHeader = "";
    let discordSentPayload: Record<string, unknown> = {};
    const discordScope = makeScope(
      "discord_rest",
      "https://discord.com/api/v10",
      "discord_channel",
      "123456789012345678"
    );
    const discord = new DiscordRestAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async (_url, init) => {
        const hdrs = new Headers(init?.headers);
        discordAuthHeader = hdrs.get("authorization") ?? "";
        if (init?.method === "POST") {
          discordSentPayload = JSON.parse(String(init.body ?? "{}")) as Record<string, unknown>;
          return jsonResponse({ id: "d_sent_1" });
        }
        return jsonResponse([
          { id: "d_1", timestamp: "2026-12-24T12:00:00Z", content: "Discord ping", author: { username: "dev1" } },
        ]);
      },
    });
    const dConv = await discord.readScope({ scope: discordScope, limit: 25 });
    expect(discordAuthHeader).toBe("Bot tok_test_secret");
    expect(dConv.messages[0]?.bodyText).toContain("Discord ping");
    await discord.sendApprovedReply({
      scope: discordScope,
      recipients: [],
      subject: "",
      bodyText: "Hello @everyone",
      actionId: "act_1",
    });
    expect(discordSentPayload.allowed_mentions).toEqual({ parse: [] });
  });

  it("verifies Trackers & Docs REST/GraphQL adapters (Linear, GitHub, Jira ADF, Notion, Confluence, Google Drive)", async () => {
    const secrets = new MemorySecretStore();
    await secrets.setSecret("cred_test", "user@acme.com:tok_test");

    // 5. Linear GraphQL
    const linear = new LinearGraphqlAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async () =>
        jsonResponse({
          data: {
            issue: {
              id: "lin_uuid_1",
              identifier: "ENG-42",
              title: "Fix gateway timeout",
              description: "Timeout occurs at 15s",
              createdAt: "2026-12-24T09:00:00Z",
              creator: { name: "Jay", email: "jay@acme.com" },
              comments: { nodes: [] },
            },
          },
        }),
    });
    const lConv = await linear.readScope({
      scope: makeScope("linear_graphql", "https://api.linear.app/graphql", "linear_issue", "ENG-42"),
      limit: 25,
    });
    expect(lConv.messages[0]?.bodyText).toContain("Timeout occurs at 15s");

    // 6. GitHub REST
    let ghApiVersion = "";
    const github = new GitHubRestAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async (url, init) => {
        ghApiVersion = new Headers(init?.headers).get("x-github-api-version") ?? "";
        if (String(url).includes("/comments")) {
          return jsonResponse([
            { id: 2, body: "LGTM", created_at: "2026-12-24T10:00:00Z", user: { login: "reviewer" } },
          ]);
        }
        return jsonResponse({
          number: 101,
          title: "Add 14 providers",
          body: "Zero-dep adapters",
          created_at: "2026-12-24T09:30:00Z",
          user: { login: "author" },
        });
      },
    });
    const ghConv = await github.readScope({
      scope: makeScope("github_rest", "https://api.github.com", "github_pr", "acme/gateway#101"),
      limit: 25,
    });
    expect(ghApiVersion).toBe("2022-11-28");
    expect(ghConv.messages.length).toBe(2);

    // 7. Jira REST (ADF extraction + /search/jql discovery)
    const adfText = extractAdfText({
      type: "doc",
      content: [{ type: "paragraph", content: [{ type: "text", text: "Migrate to /search/jql" }] }],
    });
    expect(adfText).toContain("Migrate to /search/jql");

    let jiraSearchUrl = "";
    const jira = new JiraRestAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async (url) => {
        jiraSearchUrl = String(url);
        return jsonResponse({
          issues: [{ key: "OPS-7", fields: { summary: "Rotate keys", status: { name: "Open" } } }],
        });
      },
    });
    const jiraProjConv = await jira.readScope({
      scope: makeScope("jira_rest", "https://acme.atlassian.net/rest/api/3", "jira_project", "OPS"),
      limit: 10,
    });
    expect(jiraSearchUrl).toContain("/rest/api/3/search/jql");
    expect(jiraProjConv.messages[0]?.subject).toContain("Rotate keys");

    // 8. Notion REST (Notion-Version: 2026-12-01 + /markdown)
    let notionVersion = "";
    const notion = new NotionRestAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async (url, init) => {
        notionVersion = new Headers(init?.headers).get("notion-version") ?? "";
        if (String(url).includes("/markdown")) {
          return jsonResponse({ markdown: "# Architecture\nZero-dep REST" });
        }
        return jsonResponse({
          id: "12345678-1234-1234-1234-1234567890ab",
          last_edited_time: "2026-12-24T08:00:00Z",
          properties: { title: { title: [{ plain_text: "Design Doc" }] } },
        });
      },
    });
    const nConv = await notion.readScope({
      scope: makeScope(
        "notion_rest",
        "https://api.notion.com",
        "notion_page",
        "12345678-1234-1234-1234-1234567890ab"
      ),
      limit: 25,
    });
    expect(notionVersion).toBe("2026-12-01");
    expect(nConv.messages[0]?.bodyText).toContain("Zero-dep REST");

    // 9. Confluence REST (XHTML escaping on comment write)
    let confluencePostedBody = "";
    const confScope = makeScope("confluence_rest", "https://acme.atlassian.net/wiki", "confluence_page", "98765");
    const confluence = new ConfluenceRestAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async (_url, init) => {
        if (init?.method === "POST") {
          confluencePostedBody = String(init.body ?? "");
          return jsonResponse({ id: "c_comment_1" });
        }
        return jsonResponse({
          id: "98765",
          title: "Runbook",
          body: { storage: { value: "<p>Restart service safely</p>" } },
          version: { createdAt: "2026-12-24T07:00:00Z" },
        });
      },
    });
    const confConv = await confluence.readScope({ scope: confScope, limit: 25 });
    expect(confConv.messages[0]?.bodyHtml).toContain("Restart service safely");
    await confluence.sendApprovedReply({
      scope: confScope,
      recipients: [],
      subject: "",
      bodyText: "<script>alert(1)</script>",
      actionId: "act_conf",
    });
    expect(confluencePostedBody).toContain("&lt;script&gt;");

    // 10. Google Drive REST (exports Google Doc as text/plain, refuses binary MIME dumps)
    const drive = new GoogleDriveRestAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async (url) => {
        const u = String(url);
        if (u.includes("file_bin_1")) {
          return jsonResponse({
            id: "file_bin_1",
            name: "secret.pdf",
            mimeType: "application/pdf",
            modifiedTime: "2026-12-24T06:00:00Z",
          });
        }
        if (u.includes("/export")) {
          return new Response("Exported Google Doc content", { status: 200 });
        }
        return jsonResponse({
          id: "file_doc_1",
          name: "Spec",
          mimeType: "application/vnd.google-apps.document",
          modifiedTime: "2026-12-24T06:00:00Z",
        });
      },
    });
    const docConv = await drive.readScope({
      scope: makeScope("google_drive_rest", "https://www.googleapis.com", "gdrive_doc", "file_doc_1"),
      limit: 25,
    });
    expect(docConv.messages[0]?.bodyText).toContain("Exported Google Doc content");
    const binConv = await drive.readScope({
      scope: makeScope("google_drive_rest", "https://www.googleapis.com", "gdrive_doc", "file_bin_1"),
      limit: 25,
    });
    expect(binConv.messages[0]?.bodyText).toContain("Binary file");
  });

  it("verifies Calendar & Incidents adapters (Google Calendar, Sentry, PagerDuty, Zendesk internal-note lock)", async () => {
    const secrets = new MemorySecretStore();
    await secrets.setSecret("cred_test", "ops@acme.com/token:tok_secret");

    // 11. Google Calendar REST (all-day date normalization + strictly read-only)
    const gcal = new GoogleCalendarRestAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async () =>
        jsonResponse({
          items: [
            {
              id: "ev_1",
              summary: "Release Freeze",
              start: { date: "2026-12-25" },
              end: { date: "2026-12-26" },
              organizer: { displayName: "PM", email: "pm@acme.com" },
            },
          ],
        }),
    });
    const calConv = await gcal.readScope({
      scope: makeScope("google_calendar_rest", "https://www.googleapis.com", "gcal_calendar", "primary"),
      limit: 25,
    });
    expect(calConv.messages[0]?.subject).toContain("Release Freeze");
    expect(calConv.messages[0]?.bodyText).toContain("All-day: 2026-12-25");
    expect("sendApprovedReply" in gcal).toBe(false);

    // 12. Sentry REST (read-only + issue details)
    const sentry = new SentryRestAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async (url) => {
        if (String(url).includes("/events/")) {
          return jsonResponse([
            {
              eventID: "evt_1",
              dateCreated: "2026-12-24T10:00:00Z",
              message: "TypeError: cannot read property 'id'",
            },
          ]);
        }
        return jsonResponse({
          id: "998877",
          shortId: "API-404",
          title: "TypeError in handler",
          level: "error",
          count: "42",
          lastSeen: "2026-12-24T10:00:00Z",
        });
      },
    });
    const sentryConv = await sentry.readScope({
      scope: makeScope("sentry_rest", "https://sentry.io/api/0", "sentry_issue", "acme-org/998877"),
      limit: 25,
    });
    expect(sentryConv.messages[0]?.subject).toContain("API-404");
    expect(sentryConv.messages[0]?.bodyText).toContain("Count: 42");
    expect("sendApprovedReply" in sentry).toBe(false);

    // 13. PagerDuty REST (note-only write)
    let pdPostedUrl = "";
    const pdScope = makeScope("pagerduty_rest", "https://api.pagerduty.com", "pagerduty_incident", "P123456");
    const pd = new PagerDutyRestAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async (url, init) => {
        if (init?.method === "POST") {
          pdPostedUrl = String(url);
          return jsonResponse({ note: { id: "pd_note_1" } });
        }
        if (String(url).endsWith("/notes")) {
          return jsonResponse({ notes: [] });
        }
        return jsonResponse({
          incident: {
            id: "P123456",
            title: "DB latency spike",
            status: "triggered",
            urgency: "high",
            created_at: "2026-12-24T11:00:00Z",
          },
        });
      },
    });
    const pdConv = await pd.readScope({ scope: pdScope, limit: 25 });
    expect(pdConv.messages[0]?.subject).toContain("DB latency spike");
    await pd.sendApprovedReply({
      scope: pdScope,
      recipients: [],
      subject: "",
      bodyText: "Investigating replica lag",
      actionId: "act_pd",
    });
    expect(pdPostedUrl).toContain("/incidents/P123456/notes");

    // 14. Zendesk REST (hardcoded public: false + Liquid {{ escaping)
    let zdPayload: { ticket?: { comment?: { body?: string; public?: boolean } } } = {};
    const zdScope = makeScope("zendesk_rest", "https://acme.zendesk.com", "zendesk_ticket", "5001");
    const zendesk = new ZendeskRestAdapter({
      secretStore: secrets,
      skipDnsCheck: true,
      fetchImpl: async (_url, init) => {
        if (init?.method === "PUT") {
          zdPayload = JSON.parse(String(init.body ?? "{}")) as typeof zdPayload;
          return jsonResponse({ ticket: { id: 5001 } });
        }
        return jsonResponse({
          comments: [
            { id: 1, author_id: 99, public: true, created_at: "2026-12-24T10:00:00Z", plain_body: "Billing question" },
          ],
        });
      },
    });
    const zdConv = await zendesk.readScope({ scope: zdScope, limit: 25 });
    expect(zdConv.messages[0]?.bodyText).toContain("Billing question");
    await zendesk.sendApprovedReply({
      scope: zdScope,
      recipients: [],
      subject: "",
      bodyText: "Internal note {{ ticket.requester.email }}",
      actionId: "act_zd",
    });
    expect(zdPayload.ticket?.comment?.public).toBe(false);
    expect(zdPayload.ticket?.comment?.body).not.toContain("{{");
  });

  it("serves multi-provider Demo Sandbox scopes and lists all 17 providers via CLI", () => {
    const mock = new MockUpstreamMcpServer();
    const scopes = mock.listDiscoverableScopes("");
    const kinds = new Set(scopes.map((s) => s.scopeKind));
    expect(kinds.has("slack_channel")).toBe(true);
    expect(kinds.has("linear_issue")).toBe(true);
    expect(kinds.has("github_pr")).toBe(true);
    expect(kinds.has("notion_page")).toBe(true);
    expect(kinds.has("sentry_issue")).toBe(true);
    expect(kinds.has("zendesk_ticket")).toBe(true);

    const cliOut = execFileSync(process.execPath, [path.resolve("dist/cli.js"), "providers", "--pretty"], {
      encoding: "utf8",
    });
    expect(cliOut).toContain("gmail_direct");
    expect(cliOut).toContain("slack_rest");
    expect(cliOut).toContain("linear_graphql");
    expect(cliOut).toContain("zendesk_rest");
  });
});
