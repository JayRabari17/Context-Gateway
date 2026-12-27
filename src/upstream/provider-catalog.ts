/**
 * Single-source-of-truth Provider Catalog for Context Gateway v0.3.0.
 * Shared across SQLite schema validation, policy engine, SSRF host allowlisting,
 * CLI `providers` output, and the pure-black Ephemeral Mapping UI.
 */

export type ProviderCategory =
  | "email_chat"
  | "trackers_code"
  | "docs_wikis"
  | "calendar_incidents"
  | "sandbox";

export type ProviderType =
  | "gmail_mcp"
  | "workiq_teams_mcp"
  | "gmail_direct"
  | "graph_teams_direct"
  | "slack_rest"
  | "discord_rest"
  | "linear_graphql"
  | "github_rest"
  | "jira_rest"
  | "notion_rest"
  | "confluence_rest"
  | "google_drive_rest"
  | "google_calendar_rest"
  | "sentry_rest"
  | "pagerduty_rest"
  | "zendesk_rest"
  | "mock_mcp";

export type ScopeKind =
  | "gmail_thread"
  | "gmail_label"
  | "teams_chat"
  | "teams_channel"
  | "slack_channel"
  | "slack_thread"
  | "discord_channel"
  | "discord_thread"
  | "linear_project"
  | "linear_issue"
  | "github_repo_issues"
  | "github_issue"
  | "github_pr"
  | "jira_project"
  | "jira_issue"
  | "notion_page"
  | "notion_database"
  | "confluence_space"
  | "confluence_page"
  | "gdrive_folder"
  | "gdrive_doc"
  | "gcal_calendar"
  | "gcal_event_series"
  | "sentry_project"
  | "sentry_issue"
  | "pagerduty_service"
  | "pagerduty_incident"
  | "zendesk_view"
  | "zendesk_ticket";

export interface ScopeDefinition {
  kind: ScopeKind;
  label: string;
  externalIdRegex: RegExp;
  placeholder: string;
  supportsWriteGated?: boolean;
  supportsDraft?: boolean;
}

export interface ProviderCatalogEntry {
  providerType: ProviderType;
  displayName: string;
  category: ProviderCategory;
  categoryLabel: string;
  transportDefault: "streamable_http" | "stdio";
  endpointTemplate: string;
  hostAllowlist: ReadonlyArray<RegExp>;
  authScheme: "bearer" | "bot" | "pd_token" | "basic_or_bearer" | "linear" | "none";
  authHint: string;
  minimalScopes: string;
  capabilities: {
    read: true;
    draft: boolean;
    writeGated: boolean;
  };
  requiresSchemaPin: boolean;
  maxResponseBytes: number;
  timeoutMs: number;
  scopes: ReadonlyArray<ScopeDefinition>;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const PROVIDER_CATALOG: ReadonlyArray<ProviderCatalogEntry> = [
  // === 1. EMAIL & CHAT ===
  {
    providerType: "gmail_mcp",
    displayName: "Google Gmail MCP",
    category: "email_chat",
    categoryLabel: "Email & Chat",
    transportDefault: "streamable_http",
    endpointTemplate: "https://gmailmcp.googleapis.com/mcp/v1self",
    hostAllowlist: [/^gmailmcp\.googleapis\.com$/i],
    authScheme: "bearer",
    authHint: "Google AI-Agent OAuth Bearer token",
    minimalScopes: "gmail.readonly (+ gmail.compose for drafts)",
    capabilities: { read: true, draft: true, writeGated: true },
    requiresSchemaPin: true,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "gmail_thread", label: "Gmail Thread", externalIdRegex: /^[A-Za-z0-9_-]{1,64}$/, placeholder: "thread-id-hex", supportsDraft: true, supportsWriteGated: true },
      { kind: "gmail_label", label: "Gmail Label", externalIdRegex: /^[A-Za-z0-9_./-]{1,80}$/, placeholder: "client/acme or Label_123" },
    ],
  },
  {
    providerType: "workiq_teams_mcp",
    displayName: "Microsoft Work IQ / Teams MCP",
    category: "email_chat",
    categoryLabel: "Email & Chat",
    transportDefault: "streamable_http",
    endpointTemplate: "https://agent365.svc.cloud.microsoft/mcp/teams",
    hostAllowlist: [/^agent365\.svc\.cloud\.microsoft$/i],
    authScheme: "bearer",
    authHint: "Entra ID OAuth Bearer token (M365 Copilot)",
    minimalScopes: "Chat.Read, ChannelMessage.Read.All",
    capabilities: { read: true, draft: false, writeGated: true },
    requiresSchemaPin: true,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "teams_chat", label: "Teams Chat", externalIdRegex: /^[A-Za-z0-9:._@-]{1,256}$/, placeholder: "19:...@thread.v2", supportsWriteGated: true },
      { kind: "teams_channel", label: "Teams Channel", externalIdRegex: /^[A-Za-z0-9_-]{4,64}:[A-Za-z0-9:._@-]{1,256}$/, placeholder: "teamId:channelId", supportsWriteGated: true },
    ],
  },
  {
    providerType: "gmail_direct",
    displayName: "Gmail Direct REST",
    category: "email_chat",
    categoryLabel: "Email & Chat",
    transportDefault: "streamable_http",
    endpointTemplate: "https://gmail.googleapis.com/gmail/v1",
    hostAllowlist: [/^gmail\.googleapis\.com$/i],
    authScheme: "bearer",
    authHint: "Google OAuth Bearer token (gmail.readonly)",
    minimalScopes: "gmail.readonly (+ gmail.compose for drafts)",
    capabilities: { read: true, draft: true, writeGated: true },
    requiresSchemaPin: false,
    maxResponseBytes: 2_097_152,
    timeoutMs: 15_000,
    scopes: [
      { kind: "gmail_thread", label: "Gmail Thread", externalIdRegex: /^[A-Za-z0-9_-]{1,64}$/, placeholder: "18f1a2b3c4d5e6f7", supportsDraft: true, supportsWriteGated: true },
      { kind: "gmail_label", label: "Gmail Label", externalIdRegex: /^(?:[A-Z_]{2,32}|Label_[0-9]{1,20}|[A-Za-z0-9_./-]{1,64})$/, placeholder: "Label_123456 or INBOX" },
    ],
  },
  {
    providerType: "graph_teams_direct",
    displayName: "Microsoft Graph Teams REST",
    category: "email_chat",
    categoryLabel: "Email & Chat",
    transportDefault: "streamable_http",
    endpointTemplate: "https://graph.microsoft.com/v1.0",
    hostAllowlist: [/^graph\.microsoft\.com$/i],
    authScheme: "bearer",
    authHint: "Entra ID Delegated Bearer token (no Copilot license needed)",
    minimalScopes: "Chat.Read, Team.ReadBasic.All, ChannelMessage.Read.All",
    capabilities: { read: true, draft: false, writeGated: true },
    requiresSchemaPin: false,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "teams_chat", label: "Teams Chat", externalIdRegex: /^[A-Za-z0-9:._@-]{1,256}$/, placeholder: "19:...@thread.v2", supportsWriteGated: true },
      { kind: "teams_channel", label: "Teams Channel", externalIdRegex: /^[A-Za-z0-9_-]{4,64}::?[A-Za-z0-9:._@-]{1,256}$/, placeholder: "teamUuid::19:...@thread.tacv2", supportsWriteGated: true },
    ],
  },
  {
    providerType: "slack_rest",
    displayName: "Slack Web API",
    category: "email_chat",
    categoryLabel: "Email & Chat",
    transportDefault: "streamable_http",
    endpointTemplate: "https://slack.com/api",
    hostAllowlist: [/^slack\.com$/i],
    authScheme: "bearer",
    authHint: "Slack Bot/User token (xoxb-... or xoxp-...)",
    minimalScopes: "channels:read, channels:history (+ chat:write for approved replies)",
    capabilities: { read: true, draft: false, writeGated: true },
    requiresSchemaPin: false,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "slack_channel", label: "Slack Channel", externalIdRegex: /^[CGD][A-Z0-9]{8,12}$/, placeholder: "C0123456789", supportsWriteGated: true },
      { kind: "slack_thread", label: "Slack Thread", externalIdRegex: /^[CGD][A-Z0-9]{8,12}:\d{9,11}\.\d{6}$/, placeholder: "C0123456789:1735000000.000100", supportsWriteGated: true },
    ],
  },
  {
    providerType: "discord_rest",
    displayName: "Discord REST API v10",
    category: "email_chat",
    categoryLabel: "Email & Chat",
    transportDefault: "streamable_http",
    endpointTemplate: "https://discord.com/api/v10",
    hostAllowlist: [/^discord\.com$/i],
    authScheme: "bot",
    authHint: "Discord Bot Token (never user token; MESSAGE_CONTENT intent)",
    minimalScopes: "VIEW_CHANNEL, READ_MESSAGE_HISTORY (+ SEND_MESSAGES)",
    capabilities: { read: true, draft: false, writeGated: true },
    requiresSchemaPin: false,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "discord_channel", label: "Discord Channel", externalIdRegex: /^\d{17,20}$/, placeholder: "123456789012345678", supportsWriteGated: true },
      { kind: "discord_thread", label: "Discord Thread", externalIdRegex: /^\d{17,20}$/, placeholder: "123456789012345679", supportsWriteGated: true },
    ],
  },

  // === 2. TRACKERS & CODE ===
  {
    providerType: "linear_graphql",
    displayName: "Linear GraphQL",
    category: "trackers_code",
    categoryLabel: "Trackers & Code",
    transportDefault: "streamable_http",
    endpointTemplate: "https://api.linear.app/graphql",
    hostAllowlist: [/^api\.linear\.app$/i],
    authScheme: "linear",
    authHint: "Linear API key (lin_api_...) or OAuth Bearer token",
    minimalScopes: "read (+ comments:create for approved replies)",
    capabilities: { read: true, draft: false, writeGated: true },
    requiresSchemaPin: false,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "linear_project", label: "Linear Project", externalIdRegex: UUID_RE, placeholder: "project-uuid" },
      { kind: "linear_issue", label: "Linear Issue", externalIdRegex: /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Z][A-Z0-9]{0,9}-[1-9][0-9]{0,8})$/i, placeholder: "ENG-123 or issue-uuid", supportsWriteGated: true },
    ],
  },
  {
    providerType: "github_rest",
    displayName: "GitHub Issues & PRs",
    category: "trackers_code",
    categoryLabel: "Trackers & Code",
    transportDefault: "streamable_http",
    endpointTemplate: "https://api.github.com",
    hostAllowlist: [/^api\.github\.com$/i],
    authScheme: "bearer",
    authHint: "Fine-grained GitHub PAT (Issues: Read, PRs: Read)",
    minimalScopes: "Issues: Read, Pull requests: Read (+ Write for approved comments)",
    capabilities: { read: true, draft: false, writeGated: true },
    requiresSchemaPin: false,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "github_repo_issues", label: "GitHub Repo Issues", externalIdRegex: /^(?!\.\.?\/)[A-Za-z0-9_.-]{1,39}\/(?!\.\.?$)[A-Za-z0-9_.-]{1,100}$/, placeholder: "owner/repo" },
      { kind: "github_issue", label: "GitHub Issue", externalIdRegex: /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}#[1-9][0-9]{0,7}$/, placeholder: "owner/repo#42", supportsWriteGated: true },
      { kind: "github_pr", label: "GitHub Pull Request", externalIdRegex: /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}#[1-9][0-9]{0,7}$/, placeholder: "owner/repo#108", supportsWriteGated: true },
    ],
  },
  {
    providerType: "jira_rest",
    displayName: "Jira Cloud REST v3",
    category: "trackers_code",
    categoryLabel: "Trackers & Code",
    transportDefault: "streamable_http",
    endpointTemplate: "https://your-site.atlassian.net/rest/api/3",
    hostAllowlist: [
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.atlassian\.net$/i,
      /^api\.atlassian\.com$/i,
    ],
    authScheme: "basic_or_bearer",
    authHint: "email:api_token (Basic) or OAuth Bearer token",
    minimalScopes: "read:jira-work (+ write:jira-work for approved comments)",
    capabilities: { read: true, draft: false, writeGated: true },
    requiresSchemaPin: false,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "jira_project", label: "Jira Project", externalIdRegex: /^[A-Z][A-Z0-9_]{1,15}$/, placeholder: "ACME" },
      { kind: "jira_issue", label: "Jira Issue", externalIdRegex: /^[A-Z][A-Z0-9_]{1,15}-[1-9][0-9]{0,7}$/, placeholder: "ACME-401", supportsWriteGated: true },
    ],
  },

  // === 3. DOCS & WIKIS ===
  {
    providerType: "notion_rest",
    displayName: "Notion API (2026-12-01)",
    category: "docs_wikis",
    categoryLabel: "Docs & Wikis",
    transportDefault: "streamable_http",
    endpointTemplate: "https://api.notion.com/v1",
    hostAllowlist: [/^api\.notion\.com$/i],
    authScheme: "bearer",
    authHint: "Notion Integration Token (ntn_... or secret_...)",
    minimalScopes: "Read content, Read comments (+ Insert comments)",
    capabilities: { read: true, draft: false, writeGated: true },
    requiresSchemaPin: false,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "notion_page", label: "Notion Page", externalIdRegex: /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})$/i, placeholder: "page-uuid-or-32-hex", supportsWriteGated: true },
      { kind: "notion_database", label: "Notion Database", externalIdRegex: /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})$/i, placeholder: "database-uuid-or-32-hex" },
    ],
  },
  {
    providerType: "confluence_rest",
    displayName: "Confluence Cloud REST v2",
    category: "docs_wikis",
    categoryLabel: "Docs & Wikis",
    transportDefault: "streamable_http",
    endpointTemplate: "https://your-site.atlassian.net/wiki",
    hostAllowlist: [
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.atlassian\.net$/i,
      /^api\.atlassian\.com$/i,
    ],
    authScheme: "basic_or_bearer",
    authHint: "email:api_token (Basic) or OAuth Bearer token",
    minimalScopes: "read:page:confluence, read:space:confluence, read:comment:confluence",
    capabilities: { read: true, draft: false, writeGated: true },
    requiresSchemaPin: false,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "confluence_space", label: "Confluence Space", externalIdRegex: /^[~A-Za-z0-9_-]{1,255}$/, placeholder: "ENG or 123456" },
      { kind: "confluence_page", label: "Confluence Page", externalIdRegex: /^[1-9][0-9]{0,19}$/, placeholder: "987654321", supportsWriteGated: true },
    ],
  },
  {
    providerType: "google_drive_rest",
    displayName: "Google Drive & Docs REST",
    category: "docs_wikis",
    categoryLabel: "Docs & Wikis",
    transportDefault: "streamable_http",
    endpointTemplate: "https://www.googleapis.com/drive/v3",
    hostAllowlist: [/^www\.googleapis\.com$/i],
    authScheme: "bearer",
    authHint: "Google OAuth Bearer token (drive.readonly or drive.file)",
    minimalScopes: "drive.readonly (or drive.file for comments)",
    capabilities: { read: true, draft: false, writeGated: true },
    requiresSchemaPin: false,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "gdrive_folder", label: "Google Drive Folder", externalIdRegex: /^[A-Za-z0-9_-]{10,128}$/, placeholder: "1XV2j3z_vEHZ..." },
      { kind: "gdrive_doc", label: "Google Doc / Text File", externalIdRegex: /^[A-Za-z0-9_-]{10,128}$/, placeholder: "1DXHcVYnhK3X...", supportsWriteGated: true },
    ],
  },

  // === 4. CALENDAR & INCIDENTS ===
  {
    providerType: "google_calendar_rest",
    displayName: "Google Calendar REST v3",
    category: "calendar_incidents",
    categoryLabel: "Calendar & Incidents",
    transportDefault: "streamable_http",
    endpointTemplate: "https://www.googleapis.com/calendar/v3",
    hostAllowlist: [/^www\.googleapis\.com$/i],
    authScheme: "bearer",
    authHint: "Google OAuth Bearer token (calendar.readonly)",
    minimalScopes: "calendar.calendarlist.readonly, calendar.events.readonly",
    capabilities: { read: true, draft: false, writeGated: false },
    requiresSchemaPin: false,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "gcal_calendar", label: "Google Calendar", externalIdRegex: /^(?:primary|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})$/, placeholder: "primary or team@group.calendar.google.com" },
      { kind: "gcal_event_series", label: "Calendar Event Series", externalIdRegex: /^(?:primary|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})::[A-Za-z0-9_-]{5,256}$/, placeholder: "primary::eventSeriesId123" },
    ],
  },
  {
    providerType: "sentry_rest",
    displayName: "Sentry Issues & Telemetry",
    category: "calendar_incidents",
    categoryLabel: "Calendar & Incidents",
    transportDefault: "streamable_http",
    endpointTemplate: "https://us.sentry.io/api/0",
    hostAllowlist: [/^(?:us\.|de\.)?sentry\.io$/i],
    authScheme: "bearer",
    authHint: "Sentry Auth Token (org:read, project:read, event:read)",
    minimalScopes: "org:read, project:read, event:read (Read-Only)",
    capabilities: { read: true, draft: false, writeGated: false },
    requiresSchemaPin: false,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "sentry_project", label: "Sentry Project", externalIdRegex: /^[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?\/[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?$/, placeholder: "org-slug/project-slug" },
      { kind: "sentry_issue", label: "Sentry Issue", externalIdRegex: /^[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?\/[0-9]{1,20}$/, placeholder: "org-slug/5123456789" },
    ],
  },
  {
    providerType: "pagerduty_rest",
    displayName: "PagerDuty Incidents REST v2",
    category: "calendar_incidents",
    categoryLabel: "Calendar & Incidents",
    transportDefault: "streamable_http",
    endpointTemplate: "https://api.pagerduty.com",
    hostAllowlist: [/^api(?:\.eu)?\.pagerduty\.com$/i],
    authScheme: "pd_token",
    authHint: "PagerDuty REST API Key (or user_email::api_key for approved notes)",
    minimalScopes: "services.read, incidents.read (+ incidents.write for notes only)",
    capabilities: { read: true, draft: false, writeGated: true },
    requiresSchemaPin: false,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "pagerduty_service", label: "PagerDuty Service", externalIdRegex: /^[A-Z0-9]{4,32}$/, placeholder: "PIJ90N7" },
      { kind: "pagerduty_incident", label: "PagerDuty Incident", externalIdRegex: /^[A-Z0-9]{4,32}$/, placeholder: "PT4KHLK", supportsWriteGated: true },
    ],
  },
  {
    providerType: "zendesk_rest",
    displayName: "Zendesk Support (Internal Notes Only)",
    category: "calendar_incidents",
    categoryLabel: "Calendar & Incidents",
    transportDefault: "streamable_http",
    endpointTemplate: "https://your-subdomain.zendesk.com/api/v2",
    hostAllowlist: [/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.zendesk\.com$/i],
    authScheme: "basic_or_bearer",
    authHint: "agent@co.com/token:api_token (Basic) or OAuth Bearer token",
    minimalScopes: "tickets:read (+ tickets:write locked to public=false internal notes)",
    capabilities: { read: true, draft: false, writeGated: true },
    requiresSchemaPin: false,
    maxResponseBytes: 1_048_576,
    timeoutMs: 15_000,
    scopes: [
      { kind: "zendesk_view", label: "Zendesk View", externalIdRegex: /^[1-9][0-9]{0,18}$/, placeholder: "360012345678" },
      { kind: "zendesk_ticket", label: "Zendesk Ticket", externalIdRegex: /^[1-9][0-9]{0,18}$/, placeholder: "48219", supportsWriteGated: true },
    ],
  },

  // === 5. LOCAL SANDBOX ===
  {
    providerType: "mock_mcp",
    displayName: "Offline Multi-Provider Sandbox",
    category: "sandbox",
    categoryLabel: "Local Sandbox",
    transportDefault: "stdio",
    endpointTemplate: "mock-in-memory",
    hostAllowlist: [],
    authScheme: "none",
    authHint: "No token needed (offline deterministic sandbox)",
    minimalScopes: "Offline mock data across Gmail, Teams, Slack, Linear, GitHub, Notion, Sentry, Zendesk",
    capabilities: { read: true, draft: true, writeGated: true },
    requiresSchemaPin: true,
    maxResponseBytes: 1_048_576,
    timeoutMs: 5_000,
    scopes: [
      { kind: "gmail_thread", label: "Gmail Thread", externalIdRegex: /^[A-Za-z0-9_.:/#-]{1,128}$/, placeholder: "thread-acme-101", supportsDraft: true, supportsWriteGated: true },
      { kind: "gmail_label", label: "Gmail Label", externalIdRegex: /^[A-Za-z0-9_.:/#-]{1,128}$/, placeholder: "client/acme" },
      { kind: "teams_chat", label: "Teams Chat", externalIdRegex: /^[A-Za-z0-9_.:/#@-]{1,128}$/, placeholder: "teams-chat-55", supportsWriteGated: true },
      { kind: "teams_channel", label: "Teams Channel", externalIdRegex: /^[A-Za-z0-9_.:/#@-]{1,128}$/, placeholder: "team-eng-01:chan-api-design", supportsWriteGated: true },
      { kind: "slack_channel", label: "Slack Channel", externalIdRegex: /^[A-Za-z0-9_.:/#-]{1,128}$/, placeholder: "C01ACMEPAY", supportsWriteGated: true },
      { kind: "linear_issue", label: "Linear Issue", externalIdRegex: /^[A-Za-z0-9_.:/#-]{1,128}$/, placeholder: "PAY-412", supportsWriteGated: true },
      { kind: "github_pr", label: "GitHub Pull Request", externalIdRegex: /^[A-Za-z0-9_.:/#-]{1,128}$/, placeholder: "acme/payments-api#184", supportsWriteGated: true },
      { kind: "notion_page", label: "Notion Page", externalIdRegex: /^[A-Za-z0-9_.:/#-]{1,128}$/, placeholder: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", supportsWriteGated: true },
      { kind: "sentry_issue", label: "Sentry Issue", externalIdRegex: /^[A-Za-z0-9_.:/#-]{1,128}$/, placeholder: "acme/510928374" },
      { kind: "zendesk_ticket", label: "Zendesk Ticket", externalIdRegex: /^[A-Za-z0-9_.:/#-]{1,128}$/, placeholder: "90421", supportsWriteGated: true },
    ],
  },
];

export const PROVIDER_CATALOG_MAP = new Map<ProviderType, ProviderCatalogEntry>(
  PROVIDER_CATALOG.map((entry) => [entry.providerType, entry])
);

export const ALL_PROVIDER_TYPES: ReadonlyArray<ProviderType> = PROVIDER_CATALOG.map(
  (p) => p.providerType
);

export const ALL_SCOPE_KINDS: ReadonlyArray<ScopeKind> = Array.from(
  new Set(PROVIDER_CATALOG.flatMap((p) => p.scopes.map((s) => s.kind)))
);

export function getProviderSpec(providerType: string): ProviderCatalogEntry | undefined {
  return PROVIDER_CATALOG_MAP.get(providerType as ProviderType);
}

export function validateScopeForProvider(
  providerType: ProviderType,
  scopeKind: ScopeKind,
  externalId: string
): { valid: boolean; reason?: string } {
  const spec = PROVIDER_CATALOG_MAP.get(providerType);
  if (!spec) return { valid: false, reason: `Unknown provider type '${providerType}'` };
  const scopeSpec = spec.scopes.find((s) => s.kind === scopeKind);
  if (!scopeSpec) {
    return {
      valid: false,
      reason: `Scope kind '${scopeKind}' is not supported by provider '${providerType}'`,
    };
  }
  const trimmed = externalId.trim();
  if (!trimmed || trimmed.includes("..") || trimmed.includes("\\") || trimmed.includes("?") || trimmed.includes("\0")) {
    return { valid: false, reason: "External ID contains forbidden path or query characters" };
  }
  if (!scopeSpec.externalIdRegex.test(trimmed)) {
    return {
      valid: false,
      reason: `External ID '${trimmed}' does not match expected format for ${scopeSpec.label} (e.g. ${scopeSpec.placeholder})`,
    };
  }
  return { valid: true };
}

export function serializeCatalogForUi(): Array<{
  providerType: ProviderType;
  displayName: string;
  category: ProviderCategory;
  categoryLabel: string;
  transportDefault: "streamable_http" | "stdio";
  endpointTemplate: string;
  authHint: string;
  minimalScopes: string;
  capabilities: { read: true; draft: boolean; writeGated: boolean };
  requiresSchemaPin: boolean;
  scopes: Array<{ kind: ScopeKind; label: string; placeholder: string }>;
}> {
  return PROVIDER_CATALOG.map((p) => ({
    providerType: p.providerType,
    displayName: p.displayName,
    category: p.category,
    categoryLabel: p.categoryLabel,
    transportDefault: p.transportDefault,
    endpointTemplate: p.endpointTemplate,
    authHint: p.authHint,
    minimalScopes: p.minimalScopes,
    capabilities: p.capabilities,
    requiresSchemaPin: p.requiresSchemaPin,
    scopes: p.scopes.map((s) => ({
      kind: s.kind,
      label: s.label,
      placeholder: s.placeholder,
    })),
  }));
}
