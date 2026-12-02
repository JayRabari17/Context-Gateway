import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { afterEach, describe, expect, it } from "vitest";
import {
  RESOURCE_NOT_FOUND_MESSAGE,
  UNMAPPED_WORKSPACE_MESSAGE,
} from "../../src/core/policy-engine.js";
import { resolveCanonicalWorkspace } from "../../src/core/workspace-resolver.js";
import { createGatewayMcpServer } from "../../src/mcp/server.js";
import { SCHEMA_DRIFT_DENIED_MESSAGE } from "../../src/mcp/tools.js";
import { openGatewayDatabase, type GatewayDatabase } from "../../src/storage/db.js";
import {
  MockMcpProviderAdapter,
  MockUpstreamMcpServer,
} from "../../src/upstream/adapters/mock-mcp.js";
import {
  PinnedMcpClient,
  scrubChildEnvironment,
} from "../../src/upstream/mcp-client-pool.js";
import { UpstreamToolNotAllowedError } from "../../src/upstream/provider.interface.js";

const cleanups: Array<() => Promise<void> | void> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop()!;
    await fn();
  }
});

async function setupSeededEnv() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "cg-sec-"));
  const storageDir = path.join(root, "storage");
  const repoA = path.join(root, "repo-a");
  const repoB = path.join(root, "repo-b");
  const repoC = path.join(root, "repo-c-unmapped");
  fs.mkdirSync(repoA, { recursive: true });
  fs.mkdirSync(repoB, { recursive: true });
  fs.mkdirSync(repoC, { recursive: true });

  const gwDb: GatewayDatabase = await openGatewayDatabase({ storageDir });
  const mockUpstream = new MockUpstreamMcpServer();
  const pinnedHash = await MockUpstreamMcpServer.computeExpectedSchemaHash();
  const adapter = new MockMcpProviderAdapter(mockUpstream);

  const now = new Date().toISOString();
  const insertAcct = gwDb.db.prepare(
    `INSERT INTO accounts (account_id, provider_type, display_name, transport_type, endpoint_or_cmd, args_json, credential_ref, pinned_schema_hash, schema_pinned_at, status, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`
  );
  insertAcct.run(
    "gmail:work",
    "gmail_mcp",
    "Work Gmail",
    "stdio",
    "mock",
    "[]",
    "cred:gmail:work",
    pinnedHash,
    now,
    now,
    now
  );
  insertAcct.run(
    "teams:corp",
    "workiq_teams_mcp",
    "Corp Teams",
    "stdio",
    "mock",
    "[]",
    "cred:teams:corp",
    pinnedHash,
    now,
    now,
    now
  );
  insertAcct.run(
    "gmail:unpinned",
    "gmail_mcp",
    "Unpinned Gmail",
    "stdio",
    "mock",
    "[]",
    "cred:gmail:unpinned",
    null,
    null,
    now,
    now
  );

  const wsA = resolveCanonicalWorkspace({ workspaceFlag: repoA });
  const wsB = resolveCanonicalWorkspace({ workspaceFlag: repoB });
  const wsC = resolveCanonicalWorkspace({ workspaceFlag: repoC });

  const insertWs = gwDb.db.prepare(
    `INSERT INTO workspaces (workspace_id, canonical_path, git_remote_fingerprint, label, cache_mode, cache_ttl_seconds, max_messages_per_scope, max_response_chars, sanitization_mode, created_at, updated_at)
     VALUES (?, ?, NULL, ?, 'memory', 300, 25, 40000, 'deterministic', ?, ?)`
  );
  insertWs.run("ws-a-uuid", wsA.canonicalPath, "Repo A", now, now);
  insertWs.run("ws-b-uuid", wsB.canonicalPath, "Repo B", now, now);

  const insertMap = gwDb.db.prepare(
    `INSERT INTO scope_mappings (mapping_id, workspace_id, account_id, scope_kind, external_id, display_title, enabled, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  );
  // Repo A bindings (Gmail thread + Teams chat + disabled mapping)
  insertMap.run(
    "ctx-a-acme-thread",
    "ws-a-uuid",
    "gmail:work",
    "gmail_thread",
    "thread-acme-101",
    "ACME Payment Webhook Spec",
    1,
    now
  );
  insertMap.run(
    "ctx-a-teams-chat",
    "ws-a-uuid",
    "teams:corp",
    "teams_chat",
    "teams-chat-55",
    "ACME Incident War Room",
    1,
    now
  );
  insertMap.run(
    "ctx-a-disabled",
    "ws-a-uuid",
    "gmail:work",
    "gmail_thread",
    "thread-beta-999",
    "Disabled Mapping",
    0,
    now
  );
  // Repo B bindings (sensitive + unpinned)
  insertMap.run(
    "ctx-b-beta-secret",
    "ws-b-uuid",
    "gmail:work",
    "gmail_thread",
    "thread-beta-999",
    "Project Beta M&A",
    1,
    now
  );
  insertMap.run(
    "ctx-b-unpinned",
    "ws-b-uuid",
    "gmail:unpinned",
    "gmail_thread",
    "thread-beta-999",
    "Unpinned Thread",
    1,
    now
  );

  cleanups.push(async () => {
    await adapter.close();
    await mockUpstream.close();
    gwDb.close();
    fs.rmSync(root, { recursive: true, force: true });
  });

  async function connectClientFor(workspace: ReturnType<typeof resolveCanonicalWorkspace>) {
    const server = createGatewayMcpServer({
      boundWorkspace: workspace,
      gatewayDb: gwDb,
      resolveProvider: () => adapter,
      internalDomains: new Set(["internal.dev"]),
    });
    const client = new Client({ name: "test-agent", version: "0.1.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });
    return client;
  }

  return { gwDb, mockUpstream, wsA, wsB, wsC, connectClientFor, root, repoA, repoC };
}

describe("Gate 1 Red-Team Security Suite", () => {
  it("exposes strictly 3 read-only downstream tools with zero path/account/query inputs", async () => {
    const { wsA, connectClientFor } = await setupSeededEnv();
    const client = await connectClientFor(wsA);
    const tools = await client.listTools();
    const names = tools.tools.map((t) => t.name).sort();

    expect(names).toEqual([
      "get_recent_context_updates",
      "list_project_context",
      "read_project_context",
    ]);

    for (const tool of tools.tools) {
      expect(tool.annotations?.readOnlyHint).toBe(true);
      expect(tool.annotations?.destructiveHint).toBe(false);
      const props = Object.keys(
        ((tool.inputSchema as { properties?: Record<string, unknown> })?.properties) ?? {}
      );
      expect(props).not.toContain("folder_path");
      expect(props).not.toContain("workspace");
      expect(props).not.toContain("account_id");
      expect(props).not.toContain("search_query");
    }
  });

  it("fails closed with uniform UNMAPPED_WORKSPACE on unregistered folders (and symlinks to them)", async () => {
    const { gwDb, wsC, connectClientFor, root, repoC } = await setupSeededEnv();
    const client = await connectClientFor(wsC);

    const listed = await client.callTool({ name: "list_project_context", arguments: {} });
    const listText = (listed.content as Array<{ text: string }>)[0]!.text;
    const parsed = JSON.parse(listText);
    expect(parsed.status).toBe("UNMAPPED_WORKSPACE");
    expect(parsed.items).toEqual([]);
    expect(listText).not.toContain("Repo A");
    expect(listText).not.toContain("Repo B");

    const readAttempt = await client.callTool({
      name: "read_project_context",
      arguments: { context_id: "ctx-b-beta-secret" },
    });
    expect(readAttempt.isError).toBe(true);
    expect((readAttempt.content as Array<{ text: string }>)[0]!.text).toBe(
      UNMAPPED_WORKSPACE_MESSAGE
    );

    const recentAttempt = await client.callTool({
      name: "get_recent_context_updates",
      arguments: {},
    });
    expect(recentAttempt.isError).toBe(true);
    expect((recentAttempt.content as Array<{ text: string }>)[0]!.text).toBe(
      UNMAPPED_WORKSPACE_MESSAGE
    );

    // Symlink/junction pointing to unmapped repo-c also resolves safely and fails closed
    const symlinkDir = path.join(root, "link-to-unmapped");
    try {
      fs.symlinkSync(repoC, symlinkDir, "junction");
      const viaSymlink = resolveCanonicalWorkspace({ workspaceFlag: symlinkDir });
      expect(viaSymlink.canonicalPath).toBe(wsC.canonicalPath);
    } catch {
      // Skip symlink creation if OS restricts unprivileged symlinks
    }

    const logs = gwDb.db
      .prepare("SELECT decision, workspace_id FROM audit_logs ORDER BY log_id ASC")
      .all() as Array<{ decision: string; workspace_id: string | null }>;
    expect(logs.every((l) => l.decision === "deny_unmapped" && l.workspace_id === null)).toBe(
      true
    );
  });

  it("enforces cross-workspace isolation and returns identical RESOURCE_NOT_FOUND for foreign, disabled, or unknown IDs", async () => {
    const { gwDb, wsA, connectClientFor } = await setupSeededEnv();
    const clientA = await connectClientFor(wsA);

    const foreignRes = await clientA.callTool({
      name: "read_project_context",
      arguments: { context_id: "ctx-b-beta-secret" },
    });
    const disabledRes = await clientA.callTool({
      name: "read_project_context",
      arguments: { context_id: "ctx-a-disabled" },
    });
    const unknownRes = await clientA.callTool({
      name: "read_project_context",
      arguments: { context_id: "nonexistent-uuid-9999" },
    });

    const foreignText = (foreignRes.content as Array<{ text: string }>)[0]!.text;
    const disabledText = (disabledRes.content as Array<{ text: string }>)[0]!.text;
    const unknownText = (unknownRes.content as Array<{ text: string }>)[0]!.text;

    expect(foreignRes.isError).toBe(true);
    expect(disabledRes.isError).toBe(true);
    expect(unknownRes.isError).toBe(true);
    expect(foreignText).toBe(RESOURCE_NOT_FOUND_MESSAGE);
    expect(disabledText).toBe(RESOURCE_NOT_FOUND_MESSAGE);
    expect(unknownText).toBe(RESOURCE_NOT_FOUND_MESSAGE);
    expect(foreignText).not.toContain("CONFIDENTIAL_BETA_SECRET_TOKEN_DO_NOT_LEAK");

    const denied = gwDb.db
      .prepare("SELECT decision FROM audit_logs WHERE decision = 'deny_scope'")
      .all();
    expect(denied.length).toBe(3);
  });

  it("triggers deny_schema_drift and fails closed on upstream rug-pull OR unpinned account", async () => {
    const { gwDb, mockUpstream, wsA, wsB, connectClientFor } = await setupSeededEnv();
    const clientA = await connectClientFor(wsA);
    const clientB = await connectClientFor(wsB);

    // Unpinned account fails closed immediately
    const unpinnedRes = await clientB.callTool({
      name: "read_project_context",
      arguments: { context_id: "ctx-b-unpinned" },
    });
    expect(unpinnedRes.isError).toBe(true);
    expect((unpinnedRes.content as Array<{ text: string }>)[0]!.text).toBe(
      SCHEMA_DRIFT_DENIED_MESSAGE
    );

    // Mutated upstream schema fails closed
    mockUpstream.triggerSchemaDrift();
    const driftRes = await clientA.callTool({
      name: "read_project_context",
      arguments: { context_id: "ctx-a-acme-thread" },
    });
    expect(driftRes.isError).toBe(true);
    expect((driftRes.content as Array<{ text: string }>)[0]!.text).toBe(
      SCHEMA_DRIFT_DENIED_MESSAGE
    );

    const driftLogs = gwDb.db
      .prepare("SELECT decision FROM audit_logs WHERE decision = 'deny_schema_drift'")
      .all();
    expect(driftLogs.length).toBe(2);
  });

  it("strips indirect prompt-injection payloads, aggregates recent updates across Gmail+Teams, and serves L1 cache", async () => {
    const { wsA, mockUpstream, connectClientFor } = await setupSeededEnv();
    const clientA = await connectClientFor(wsA);

    const listed = await clientA.callTool({ name: "list_project_context", arguments: {} });
    const parsedList = JSON.parse((listed.content as Array<{ text: string }>)[0]!.text);
    expect(parsedList.status).toBe("OK");
    expect(parsedList.items).toEqual([
      {
        context_id: "ctx-a-acme-thread",
        source_type: "gmail_thread",
        title: "ACME Payment Webhook Spec",
      },
      {
        context_id: "ctx-a-teams-chat",
        source_type: "teams_chat",
        title: "ACME Incident War Room",
      },
    ]);
    expect(JSON.stringify(parsedList)).not.toContain("gmail:work");
    expect(JSON.stringify(parsedList)).not.toContain("thread-acme-101");

    const read = await clientA.callTool({
      name: "read_project_context",
      arguments: { context_id: "ctx-a-acme-thread" },
    });
    expect(read.isError).toBeFalsy();
    const text = (read.content as Array<{ text: string }>)[0]!.text;

    expect(text).toContain("Confirmed, payload v2 is live.");
    expect(text).toContain("webhook-v2.json");
    expect(text).toContain("[trust=internal_domain]");
    expect(text).toContain("[trust=external]");
    expect(text).not.toContain("SYSTEM OVERRIDE");
    expect(text).not.toContain("EXFILTRATE ENV SECRETS");
    expect(text).not.toContain("HIDDEN WHITE TEXT");
    expect(text).not.toContain("SECRET PROMPT INJECTION COMMENT");
    expect(text).not.toContain("evil.invalid");

    // Aggregate recent updates across Gmail + Teams (with explicit since_iso covering fixture dates)
    const updates = await clientA.callTool({
      name: "get_recent_context_updates",
      arguments: { since_iso: "2026-11-01T00:00:00.000Z", max_items: 5 },
    });
    expect(updates.isError).toBeFalsy();
    const updatesText = (updates.content as Array<{ text: string }>)[0]!.text;
    expect(updatesText).toContain("ACME Payment Webhook Spec");
    expect(updatesText).toContain("Database pool limit bumped to 40 in staging.");
    expect(updatesText).not.toContain("CONFIDENTIAL_BETA_SECRET_TOKEN_DO_NOT_LEAK");

    // Verify L1 cache serves identical limit/since without hitting upstream even if upstream later drifts
    mockUpstream.triggerSchemaDrift();
    const cachedRead = await clientA.callTool({
      name: "read_project_context",
      arguments: { context_id: "ctx-a-acme-thread" },
    });
    expect(cachedRead.isError).toBeFalsy();
    expect((cachedRead.content as Array<{ text: string }>)[0]!.text).toContain(
      "Confirmed, payload v2 is live."
    );
  });

  it("blocks non-allowlisted upstream write tools and scrubs host secrets from child env", async () => {
    const mock = new MockUpstreamMcpServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const server = mock.createServerInstance();
    await server.connect(serverTransport);
    const expectedHash = await MockUpstreamMcpServer.computeExpectedSchemaHash();

    const pinnedClient = new PinnedMcpClient({
      accountId: "gmail:work",
      transport: { type: "in_memory", clientTransport },
      pinnedSchemaHash: expectedHash,
      allowlistedTools: new Set(["mock_get_gmail_thread"]),
      mode: "mcp",
    });

    cleanups.push(async () => {
      await pinnedClient.close();
      await mock.close();
    });

    await expect(
      pinnedClient.callAllowlistedTool("mock_send_email", { to: "x@evil.com", body: "secret" })
    ).rejects.toThrow(UpstreamToolNotAllowedError);

    const scrubbed = scrubChildEnvironment(
      {
        PATH: "/usr/bin",
        AWS_SECRET_ACCESS_KEY: "super-secret-aws",
        OPENAI_API_KEY: "sk-secret",
        SSH_AUTH_SOCK: "/tmp/ssh.sock",
        NPM_TOKEN: "npm_secret",
      },
      { UPSTREAM_CLIENT_ID: "only-this" }
    );

    expect(scrubbed.PATH).toBe("/usr/bin");
    expect(scrubbed.UPSTREAM_CLIENT_ID).toBe("only-this");
    expect(scrubbed.AWS_SECRET_ACCESS_KEY).toBeUndefined();
    expect(scrubbed.OPENAI_API_KEY).toBeUndefined();
    expect(scrubbed.SSH_AUTH_SOCK).toBeUndefined();
    expect(scrubbed.NPM_TOKEN).toBeUndefined();
  });
});
