import {
  Client,
  InMemoryTransport,
  StreamableHTTPClientTransport,
  type Transport,
} from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { z } from "zod";
import {
  computeToolSchemaHash,
  SchemaDriftError,
  UpstreamToolNotAllowedError,
  type ToolSchemaDefinition,
} from "./provider.interface.js";

const SAFE_INHERITED_ENV_KEYS = new Set([
  "PATH",
  "Path",
  "PATHEXT",
  "SYSTEMROOT",
  "SystemRoot",
  "COMSPEC",
  "ComSpec",
  "TEMP",
  "TMP",
  "HOME",
  "USERPROFILE",
  "HOMEDRIVE",
  "HOMEPATH",
  "LANG",
  "LC_ALL",
  "NODE_ENV",
]);

/**
 * Strips unrelated host secrets (AWS_*, SSH_*, NPM_TOKEN, OPENAI_API_KEY, etc.)
 * when spawning upstream stdio MCP servers.
 */
export function scrubChildEnvironment(
  hostEnv: NodeJS.ProcessEnv = process.env,
  explicitAllowedEnv: Record<string, string> = {}
): Record<string, string> {
  const scrubbed: Record<string, string> = {};
  for (const [key, val] of Object.entries(hostEnv)) {
    if (val === undefined) continue;
    if (SAFE_INHERITED_ENV_KEYS.has(key)) {
      scrubbed[key] = val;
    }
  }
  for (const [key, val] of Object.entries(explicitAllowedEnv)) {
    scrubbed[key] = val;
  }
  return scrubbed;
}

export type UpstreamTransportSpec =
  | { type: "in_memory"; clientTransport: Transport }
  | { type: "stdio"; command: string; args: string[]; env?: Record<string, string> }
  | {
      type: "streamable_http";
      url: string;
      getAccessToken?: () => Promise<string | undefined>;
    };

export interface UpstreamConnectionSpec {
  accountId: string;
  transport: UpstreamTransportSpec;
  pinnedSchemaHash: string | null;
  allowlistedTools: ReadonlySet<string>;
  mode: "mcp" | "ui";
}

const ToolCallResultSchema = z.object({
  content: z
    .array(
      z.object({
        type: z.string(),
        text: z.string().optional(),
      })
    )
    .optional(),
  structuredContent: z.record(z.string(), z.unknown()).optional(),
  isError: z.boolean().optional(),
});

export type ToolCallResultPayload = z.infer<typeof ToolCallResultSchema>;

function buildTransport(spec: UpstreamTransportSpec): Transport {
  if (spec.type === "in_memory") {
    return spec.clientTransport;
  }
  if (spec.type === "stdio") {
    // Never invoke shell wrappers; pass command + args array + scrubbed env only.
    const transport = new StdioClientTransport({
      command: spec.command,
      args: spec.args,
      env: scrubChildEnvironment(process.env, spec.env),
      stderr: "pipe",
    });
    // Drain stderr pipe so noisy upstream children never block on a full 64KB buffer
    transport.stderr?.on("data", () => {
      // Intentionally drained to prevent pipe deadlock while keeping stdout pure JSON-RPC
    });
    return transport;
  }

  return new StreamableHTTPClientTransport(new URL(spec.url), {
    authProvider: spec.getAccessToken
      ? {
          token: async () => (await spec.getAccessToken?.()) ?? "",
        }
      : undefined,
  });
}

/**
 * Connects once in setup/UI mode to inspect upstream tools and compute their
 * SHA-256 schema hash for explicit user approval.
 */
export async function probeAndComputeSchemaHash(
  transportSpec: UpstreamTransportSpec,
  allowlistedTools?: ReadonlySet<string>
): Promise<{ schemaHash: string; tools: ToolSchemaDefinition[] }> {
  const client = new Client({
    name: "@jayrabari/context-gateway-schema-probe",
    version: "0.2.0",
  });
  const transport = buildTransport(transportSpec);
  try {
    await client.connect(transport);
    const listResult = await client.listTools(undefined, { cacheMode: "bypass" });
    const tools: ToolSchemaDefinition[] = listResult.tools.map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema,
    }));
    return {
      schemaHash: computeToolSchemaHash(tools, allowlistedTools),
      tools,
    };
  } finally {
    try {
      await client.close();
    } catch {
      await transport.close?.();
    }
  }
}

export class PinnedMcpClient {
  private client: Client | null = null;
  private transport: Transport | null = null;

  constructor(private readonly spec: UpstreamConnectionSpec) {}

  private async ensureConnected(): Promise<Client> {
    if (this.client) return this.client;

    const client = new Client({
      name: "@jayrabari/context-gateway-upstream-client",
      version: "0.2.0",
    });

    const transport = buildTransport(this.spec.transport);
    try {
      await client.connect(transport);
    } catch (err) {
      await transport.close?.().catch(() => {});
      throw err;
    }
    this.transport = transport;
    this.client = client;
    return client;
  }

  /**
   * Queries `tools/list` (bypassing client cache) and verifies the SHA-256 hash
   * of allowlisted tool definitions against `pinnedSchemaHash`.
   */
  async verifySchemaPin(): Promise<string> {
    const client = await this.ensureConnected();
    const listResult = await client.listTools(undefined, { cacheMode: "bypass" });
    const tools: ToolSchemaDefinition[] = listResult.tools.map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema,
    }));

    const actualHash = computeToolSchemaHash(tools, this.spec.allowlistedTools);

    if (!this.spec.pinnedSchemaHash || actualHash !== this.spec.pinnedSchemaHash) {
      throw new SchemaDriftError(
        `Upstream schema pin mismatch for account '${this.spec.accountId}' (fail closed)`,
        this.spec.accountId,
        this.spec.pinnedSchemaHash,
        actualHash
      );
    }

    return actualHash;
  }

  async callAllowlistedTool(
    toolName: string,
    args: Record<string, unknown>
  ): Promise<ToolCallResultPayload> {
    if (!this.spec.allowlistedTools.has(toolName)) {
      throw new UpstreamToolNotAllowedError(toolName, this.spec.mode);
    }

    if (this.spec.mode === "mcp" || this.spec.pinnedSchemaHash !== null) {
      await this.verifySchemaPin();
    }

    const client = await this.ensureConnected();
    const raw = await client.callTool({ name: toolName, arguments: args });
    return ToolCallResultSchema.parse(raw);
  }

  async close(): Promise<void> {
    if (this.client) {
      await this.client.close();
      this.client = null;
      this.transport = null;
    } else if (this.transport) {
      await this.transport.close?.();
      this.transport = null;
    }
  }
}

export { InMemoryTransport };
