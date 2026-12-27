import type { AuthorizedScope, ProviderType } from "../core/policy-engine.js";
import type { SecretStore } from "../storage/secrets.js";
import { ConfluenceRestAdapter, GoogleDriveRestAdapter, NotionRestAdapter } from "./adapters/docs-rest.js";
import { GoogleGmailMcpAdapter } from "./adapters/google-gmail-mcp.js";
import {
  GoogleCalendarRestAdapter,
  PagerDutyRestAdapter,
  SentryRestAdapter,
  ZendeskRestAdapter,
} from "./adapters/incidents-rest.js";
import {
  DiscordRestAdapter,
  GmailDirectAdapter,
  GraphTeamsDirectAdapter,
  SlackRestAdapter,
  type DiscoverAccountInput,
  type DiscoveredScopeItem,
  type RestAdapterOptions,
} from "./adapters/messaging-rest.js";
import { MockMcpProviderAdapter, MockUpstreamMcpServer } from "./adapters/mock-mcp.js";
import { GitHubRestAdapter, JiraRestAdapter, LinearGraphqlAdapter } from "./adapters/trackers-rest.js";
import { WorkIqTeamsMcpAdapter } from "./adapters/workiq-teams-mcp.js";
import type { ProviderAdapter } from "./provider.interface.js";

export interface DiscoverableRestAdapter extends ProviderAdapter {
  discoverScopes(account: DiscoverAccountInput, query: string): Promise<DiscoveredScopeItem[]>;
}

export class GatewayProviderRegistry {
  private readonly gmailAdapter: GoogleGmailMcpAdapter;
  private readonly workIqAdapter: WorkIqTeamsMcpAdapter;
  private readonly mockServer: MockUpstreamMcpServer;
  private readonly mockAdapter: MockMcpProviderAdapter;
  private readonly restAdapters: Map<ProviderType, DiscoverableRestAdapter>;

  constructor(
    secretStore: SecretStore,
    mode: "mcp" | "ui" = "mcp",
    restOverrides: Partial<Omit<RestAdapterOptions, "secretStore">> = {}
  ) {
    const restOpts: RestAdapterOptions = { secretStore, ...restOverrides };
    this.gmailAdapter = new GoogleGmailMcpAdapter({ secretStore, mode });
    this.workIqAdapter = new WorkIqTeamsMcpAdapter({ secretStore, mode });
    this.mockServer = new MockUpstreamMcpServer();
    this.mockAdapter = new MockMcpProviderAdapter(this.mockServer);

    this.restAdapters = new Map<ProviderType, DiscoverableRestAdapter>([
      ["gmail_direct", new GmailDirectAdapter(restOpts)],
      ["graph_teams_direct", new GraphTeamsDirectAdapter(restOpts)],
      ["slack_rest", new SlackRestAdapter(restOpts)],
      ["discord_rest", new DiscordRestAdapter(restOpts)],
      ["linear_graphql", new LinearGraphqlAdapter(restOpts)],
      ["github_rest", new GitHubRestAdapter(restOpts)],
      ["jira_rest", new JiraRestAdapter(restOpts)],
      ["notion_rest", new NotionRestAdapter(restOpts)],
      ["confluence_rest", new ConfluenceRestAdapter(restOpts)],
      ["google_drive_rest", new GoogleDriveRestAdapter(restOpts)],
      ["google_calendar_rest", new GoogleCalendarRestAdapter(restOpts)],
      ["sentry_rest", new SentryRestAdapter(restOpts)],
      ["pagerduty_rest", new PagerDutyRestAdapter(restOpts)],
      ["zendesk_rest", new ZendeskRestAdapter(restOpts)],
    ]);
  }

  getMockServer(): MockUpstreamMcpServer {
    return this.mockServer;
  }

  resolveRestAdapter(providerType: ProviderType): DiscoverableRestAdapter | undefined {
    return this.restAdapters.get(providerType);
  }

  resolve(scope: AuthorizedScope): ProviderAdapter | null {
    switch (scope.providerType) {
      case "gmail_mcp":
        return this.gmailAdapter;
      case "workiq_teams_mcp":
        return this.workIqAdapter;
      case "mock_mcp":
        return this.mockAdapter;
      default:
        return this.restAdapters.get(scope.providerType) ?? null;
    }
  }

  async close(): Promise<void> {
    await this.gmailAdapter.close();
    await this.workIqAdapter.close();
    await this.mockAdapter.close();
    await this.mockServer.close();
  }
}
