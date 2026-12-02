import { McpServer } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { AuditLogger } from "../core/audit.js";
import { L1MemoryCache, L2EncryptedSqliteCache } from "../core/cache.js";
import { PolicyEngine } from "../core/policy-engine.js";
import type { ResolvedWorkspaceInput } from "../core/workspace-resolver.js";
import type { GatewayDatabase } from "../storage/db.js";
import type { SecretStore } from "../storage/secrets.js";
import { registerGatewayTools, type ProviderResolver } from "./tools.js";

export interface GatewayMcpServerOptions {
  boundWorkspace: ResolvedWorkspaceInput;
  gatewayDb: GatewayDatabase;
  secretStore?: SecretStore;
  resolveProvider?: ProviderResolver;
  internalDomains?: ReadonlySet<string>;
}

/**
 * Creates a read-only downstream McpServer immutably bound to a single canonical workspace.
 * Never imports UI or HTTP server modules.
 */
export function createGatewayMcpServer(options: GatewayMcpServerOptions): McpServer {
  const server = new McpServer(
    {
      name: "@jayrabari/context-gateway",
      version: "0.1.0",
    },
    {
      capabilities: {
        tools: {},
      },
    }
  );

  const policyEngine = new PolicyEngine(options.gatewayDb.db);
  const audit = new AuditLogger(options.gatewayDb.db);
  const cache = new L1MemoryCache<string>(256);
  const l2Cache = options.secretStore
    ? new L2EncryptedSqliteCache(options.gatewayDb.db, options.secretStore)
    : undefined;

  const defaultResolveProvider: ProviderResolver = () => null;

  registerGatewayTools(server, {
    boundWorkspace: options.boundWorkspace,
    policyEngine,
    audit,
    cache,
    l2Cache,
    resolveProvider: options.resolveProvider ?? defaultResolveProvider,
    internalDomains: options.internalDomains,
  });

  return server;
}

export function serveGatewayStdio(options: GatewayMcpServerOptions) {
  return serveStdio(() => createGatewayMcpServer(options), {
    onerror: (err) => {
      process.stderr.write(`[context-gateway] MCP stdio error: ${err.message}\n`);
    },
  });
}
