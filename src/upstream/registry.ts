import type { AuthorizedScope } from "../core/policy-engine.js";
import type { SecretStore } from "../storage/secrets.js";
import { GoogleGmailMcpAdapter } from "./adapters/google-gmail-mcp.js";
import { WorkIqTeamsMcpAdapter } from "./adapters/workiq-teams-mcp.js";
import type { ProviderAdapter } from "./provider.interface.js";

export class GatewayProviderRegistry {
  private readonly gmailAdapter: GoogleGmailMcpAdapter;
  private readonly workIqAdapter: WorkIqTeamsMcpAdapter;

  constructor(secretStore: SecretStore, mode: "mcp" | "ui" = "mcp") {
    this.gmailAdapter = new GoogleGmailMcpAdapter({ secretStore, mode });
    this.workIqAdapter = new WorkIqTeamsMcpAdapter({ secretStore, mode });
  }

  resolve(scope: AuthorizedScope): ProviderAdapter | null {
    switch (scope.providerType) {
      case "gmail_mcp":
        return this.gmailAdapter;
      case "workiq_teams_mcp":
        return this.workIqAdapter;
      default:
        return null;
    }
  }

  async close(): Promise<void> {
    await this.gmailAdapter.close();
    await this.workIqAdapter.close();
  }
}
