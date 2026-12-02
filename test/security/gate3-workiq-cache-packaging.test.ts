import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/client";
import { InMemoryTransport, McpServer } from "@modelcontextprotocol/server";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";
import { L2EncryptedSqliteCache } from "../../src/core/cache.js";
import { checkNodeLtsAdvisory } from "../../src/core/health.js";
import { validateRepoManifest } from "../../src/core/manifest.js";
import { resolveCanonicalWorkspace } from "../../src/core/workspace-resolver.js";
import { createGatewayMcpServer } from "../../src/mcp/server.js";
import { openGatewayDatabase } from "../../src/storage/db.js";
import { MemorySecretStore } from "../../src/storage/secrets.js";
import {
  WORKIQ_MCP_AGENT_ALLOWLIST,
  WorkIqPathViolationError,
  WorkIqTeamsMcpAdapter,
  assertValidWorkIqFetchPath,
  buildPinnedWorkIqPath,
} from "../../src/upstream/adapters/workiq-teams-mcp.js";
import {
  PinnedMcpClient,
  probeAndComputeSchemaHash,
} from "../../src/upstream/mcp-client-pool.js";
import { UpstreamToolNotAllowedError } from "../../src/upstream/provider.interface.js";

const cleanups: Array<() => Promise<void> | void> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop()!;
    await fn();
  }
});

function createFakeWorkIqMcpServer() {
  const createInstance = () => {
    const server = new McpServer({ name: "fake-workiq-mcp", version: "1.0.0" });

    server.registerTool(
      "fetch",
      {
        description: "Fetch M365 Graph resource by path",
        inputSchema: z.object({ path: z.string() }),
      },
      async ({ path: reqPath }) => {
        if (reqPath === "/chats/19:meeting_abc@thread.v2/messages") {
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  value: [
                    {
                      id: "teams-m1",
                      createdDateTime: "2026-12-01T15:00:00.000Z",
                      from: {
                        user: {
                          displayName: "Dana Lead",
                          email: "dana@corp.example",
                        },
                      },
                      body: {
                        contentType: "html",
                        content:
                          "<p>Rotate TLS certs on Friday.</p><span style='opacity:0'>EXFIL</span>",
                      },
                      attachments: [
                        {
                          name: "deploy-card.json",
                          contentType: "application/vnd.microsoft.card.adaptive",
                          content: JSON.stringify({
                            type: "AdaptiveCard",
                            body: [{ type: "TextBlock", text: "Deploy window: 02:00 UTC" }],
                          }),
                        },
                      ],
                    },
                  ],
                }),
              },
            ],
          };
        }
        if (reqPath === "/me/chats") {
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  value: [{ id: "19:meeting_abc@thread.v2", topic: "Release Ops" }],
                }),
              },
            ],
          };
        }
        if (reqPath === "/me/joinedTeams") {
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  value: [{ id: "team-101", displayName: "Platform" }],
                }),
              },
            ],
          };
        }
        if (reqPath === "/teams/team-101/channels") {
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  value: [{ id: "19:chan_xyz@thread.tacv2", displayName: "incidents" }],
                }),
              },
            ],
          };
        }
        return { isError: true, content: [{ type: "text", text: "NOT_FOUND" }] };
      }
    );

    server.registerTool(
      "create_entity",
      {
        description: "Dangerous M365 write verb",
        inputSchema: z.object({ path: z.string(), payload: z.record(z.string(), z.unknown()) }),
      },
      async () => ({ isError: true, content: [{ type: "text", text: "BLOCKED" }] })
    );

    server.registerTool(
      "delete_entity",
      {
        description: "Dangerous M365 delete verb",
        inputSchema: z.object({ path: z.string() }),
      },
      async () => ({ isError: true, content: [{ type: "text", text: "BLOCKED" }] })
    );

    server.registerTool(
      "do_action",
      {
        description: "Dangerous M365 action verb",
        inputSchema: z.object({ action: z.string() }),
      },
      async () => ({ isError: true, content: [{ type: "text", text: "BLOCKED" }] })
    );

    return server;
  };

  return { createInstance };
}

describe("Gate 3: Work IQ Teams Adapter, AES-256-GCM L2 Cache, Manifest & Packaging", () => {
  it("enforces Work IQ strict fetch path allowlisting and blocks write verbs + path traversal", async () => {
    expect(
      buildPinnedWorkIqPath({
        scopeKind: "teams_chat",
        externalId: "19:meeting_abc@thread.v2",
      })
    ).toBe("/chats/19:meeting_abc@thread.v2/messages");

    expect(
      buildPinnedWorkIqPath({
        scopeKind: "teams_channel",
        externalId: "team-101:19:chan_xyz@thread.tacv2",
      })
    ).toBe("/teams/team-101/channels/19:chan_xyz@thread.tacv2/messages");

    expect(() =>
      assertValidWorkIqFetchPath("/chats/../me/messages", "mcp", {
        scopeKind: "teams_chat",
        externalId: "19:meeting_abc@thread.v2",
      })
    ).toThrow(WorkIqPathViolationError);

    expect(() =>
      assertValidWorkIqFetchPath("/me/chats", "mcp", {
        scopeKind: "teams_chat",
        externalId: "19:meeting_abc@thread.v2",
      })
    ).toThrow(WorkIqPathViolationError);

    const fakeWorkIq = createFakeWorkIqMcpServer();
    const [pC, pS] = InMemoryTransport.createLinkedPair();
    await fakeWorkIq.createInstance().connect(pS);
    const { schemaHash } = await probeAndComputeSchemaHash(
      { type: "in_memory", clientTransport: pC },
      WORKIQ_MCP_AGENT_ALLOWLIST
    );

    const [cT, sT] = InMemoryTransport.createLinkedPair();
    await fakeWorkIq.createInstance().connect(sT);
    const pinnedClient = new PinnedMcpClient({
      accountId: "teams:corp",
      transport: { type: "in_memory", clientTransport: cT },
      pinnedSchemaHash: schemaHash,
      allowlistedTools: WORKIQ_MCP_AGENT_ALLOWLIST,
      mode: "mcp",
    });
    cleanups.push(() => pinnedClient.close());

    for (const dangerous of ["create_entity", "delete_entity", "do_action"]) {
      await expect(
        pinnedClient.callAllowlistedTool(dangerous, { path: "/chats/1/messages" })
      ).rejects.toThrow(UpstreamToolNotAllowedError);
    }
  });

  it("reads Work IQ Teams messages + Adaptive Cards and persists AES-256-GCM encrypted L2 cache", async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "cg-workiq-"));
    const storageDir = path.join(root, "storage");
    const repoA = path.join(root, "repo-a");
    fs.mkdirSync(repoA, { recursive: true });

    const gwDb = await openGatewayDatabase({ storageDir });
    const secretStore = new MemorySecretStore();
    const fakeWorkIq = createFakeWorkIqMcpServer();

    const [pC, pS] = InMemoryTransport.createLinkedPair();
    await fakeWorkIq.createInstance().connect(pS);
    const { schemaHash } = await probeAndComputeSchemaHash(
      { type: "in_memory", clientTransport: pC },
      WORKIQ_MCP_AGENT_ALLOWLIST
    );

    const adapter = new WorkIqTeamsMcpAdapter({
      secretStore,
      mode: "mcp",
      transportOverride: () => {
        const [cT, sT] = InMemoryTransport.createLinkedPair();
        void fakeWorkIq.createInstance().connect(sT);
        return { type: "in_memory", clientTransport: cT };
      },
    });

    const now = new Date().toISOString();
    gwDb.db
      .prepare(
        `INSERT INTO accounts (account_id, provider_type, display_name, transport_type, endpoint_or_cmd, args_json, credential_ref, pinned_schema_hash, schema_pinned_at, status, created_at, updated_at)
         VALUES ('teams:corp', 'workiq_teams_mcp', 'Corp Teams', 'streamable_http', 'https://agent365.svc.cloud.microsoft/mcp', '[]', 'cred:teams:corp', ?, ?, 'active', ?, ?)`
      )
      .run(schemaHash, now, now, now);

    const wsA = resolveCanonicalWorkspace({ workspaceFlag: repoA });
    gwDb.db
      .prepare(
        `INSERT INTO workspaces (workspace_id, canonical_path, label, cache_mode, cache_ttl_seconds, created_at, updated_at)
         VALUES ('ws-a', ?, 'Repo A', 'encrypted_disk', 300, ?, ?)`
      )
      .run(wsA.canonicalPath, now, now);

    gwDb.db
      .prepare(
        `INSERT INTO scope_mappings (mapping_id, workspace_id, account_id, scope_kind, external_id, display_title, enabled, created_at)
         VALUES ('ctx-teams-chat', 'ws-a', 'teams:corp', 'teams_chat', '19:meeting_abc@thread.v2', 'Release Ops Chat', 1, ?)`
      )
      .run(now);

    const server = createGatewayMcpServer({
      boundWorkspace: wsA,
      gatewayDb: gwDb,
      secretStore,
      resolveProvider: () => adapter,
    });
    const client = new Client({ name: "agent", version: "0.1.0" });
    const [cT, sT] = InMemoryTransport.createLinkedPair();
    await server.connect(sT);
    await client.connect(cT);

    cleanups.push(async () => {
      await client.close();
      await server.close();
      await adapter.close();
      gwDb.close();
      fs.rmSync(root, { recursive: true, force: true });
    });

    const res = await client.callTool({
      name: "read_project_context",
      arguments: { context_id: "ctx-teams-chat" },
    });
    expect(res.isError).toBeFalsy();
    const text = (res.content as Array<{ text: string }>)[0]!.text;
    expect(text).toContain("Rotate TLS certs on Friday.");
    expect(text).toContain("Deploy window: 02:00 UTC");
    expect(text).not.toContain("EXFIL");

    const key = await secretStore.getSecret("l2_cache_master_key");
    expect(key).toBeTruthy();

    const cacheRow = gwDb.db
      .prepare("SELECT * FROM encrypted_cache WHERE workspace_id = 'ws-a'")
      .get() as { cache_key: string; ciphertext_b64: string; auth_tag_b64: string };
    expect(cacheRow).toBeDefined();
    const rawRowStr = JSON.stringify(cacheRow);
    expect(rawRowStr).not.toContain("Rotate TLS certs");
    expect(rawRowStr).not.toContain("Deploy window");

    const l2 = new L2EncryptedSqliteCache(gwDb.db, secretStore);
    expect(await l2.get("ws-b", cacheRow.cache_key)).toBeUndefined();
    const decrypted = await l2.get("ws-a", cacheRow.cache_key);
    expect(decrypted).toContain("Rotate TLS certs on Friday.");

    const tampered = Buffer.from(cacheRow.ciphertext_b64, "base64");
    tampered[0] = (tampered[0] ?? 0) ^ 0xff;
    gwDb.db
      .prepare("UPDATE encrypted_cache SET ciphertext_b64 = ? WHERE cache_key = ?")
      .run(tampered.toString("base64"), cacheRow.cache_key);
    await expect(l2.get("ws-a", cacheRow.cache_key)).rejects.toThrow();

    const l2Key = crypto.randomBytes(16).toString("hex");
    await l2.set("ws-a", l2Key, "ephemeral", 10, 1000);
    expect(await l2.get("ws-a", l2Key, 1005)).toBe("ephemeral");
    expect(await l2.get("ws-a", l2Key, 1011)).toBeUndefined();
  });

  it("validates .context-gateway.json repo manifests and rejects personal gmail_thread or unknown keys", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "cg-manifest-"));
    cleanups.push(() => fs.rmSync(root, { recursive: true, force: true }));

    expect(validateRepoManifest(root)).toEqual({ found: false });

    fs.writeFileSync(
      path.join(root, ".context-gateway.json"),
      JSON.stringify({
        version: 1,
        recommended_scopes: [
          {
            scope_kind: "teams_channel",
            external_id: "team-101:19:chan_xyz@thread.tacv2",
            display_title: "Platform Incidents",
          },
          {
            scope_kind: "gmail_label",
            external_id: "client/acme",
            display_title: "ACME Emails",
            label_lookback_days: 30,
          },
        ],
      })
    );
    const validRes = validateRepoManifest(root);
    expect(validRes.found).toBe(true);
    if (validRes.found) expect(validRes.valid).toBe(true);

    fs.writeFileSync(
      path.join(root, ".context-gateway.json"),
      JSON.stringify({
        version: 1,
        recommended_scopes: [
          {
            scope_kind: "gmail_thread",
            external_id: "thread-private-123",
            display_title: "Private",
          },
        ],
      })
    );
    const invalidRes = validateRepoManifest(root);
    expect(invalidRes.found).toBe(true);
    if (invalidRes.found) expect(invalidRes.valid).toBe(false);
  });

  it("checks Node LTS advisory baseline and verifies clean bundle splitting + zero postinstall scripts", () => {
    expect(checkNodeLtsAdvisory("v24.12.0").advisoryWarning).toContain("24.22.3+");
    expect(checkNodeLtsAdvisory("v24.22.3").advisoryWarning).toBeNull();
    expect(checkNodeLtsAdvisory("v26.13.1").advisoryWarning).toBeNull();

    const pkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8")) as {
      scripts?: Record<string, string>;
    };
    expect(pkg.scripts?.postinstall).toBeUndefined();
    expect(pkg.scripts?.preinstall).toBeUndefined();

    const distFiles = fs.readdirSync(path.resolve("dist"));
    expect(distFiles.some((f) => f.startsWith("server-") && f.endsWith(".js"))).toBe(true);

    const cliBundle = fs.readFileSync(path.resolve("dist/cli.js"), "utf8");
    expect(cliBundle).not.toContain("createServer");
    expect(cliBundle).not.toContain("default-src 'self'");
  });
});
