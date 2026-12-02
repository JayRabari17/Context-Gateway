import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { afterEach, describe, expect, it } from "vitest";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

describe("CLI & MCP stdio integration", () => {
  it("serves clean JSON-RPC over stdio with zero stdout warnings or non-RPC noise", async () => {
    const cliEntry = path.resolve("dist/cli.js");
    expect(fs.existsSync(cliEntry)).toBe(true);

    const root = fs.mkdtempSync(path.join(os.tmpdir(), "cg-stdio-"));
    tempDirs.push(root);
    const storageDir = path.join(root, "storage");
    const workspaceDir = path.join(root, "unmapped-repo");
    fs.mkdirSync(workspaceDir, { recursive: true });

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [cliEntry, "mcp", "--workspace", workspaceDir],
      env: {
        ...process.env,
        CONTEXT_GATEWAY_HOME: storageDir,
      },
      stderr: "pipe",
    });

    const stderrChunks: string[] = [];
    transport.stderr?.on("data", (chunk: Buffer) => {
      stderrChunks.push(chunk.toString("utf8"));
    });

    const client = new Client({ name: "stdio-test-client", version: "0.1.0" });

    try {
      await client.connect(transport);
      const listedTools = await client.listTools();
      expect(listedTools.tools.map((t) => t.name).sort()).toEqual([
        "get_recent_context_updates",
        "list_project_context",
        "read_project_context",
      ]);

      const res = await client.callTool({ name: "list_project_context", arguments: {} });
      const parsed = JSON.parse((res.content as Array<{ text: string }>)[0]!.text);
      expect(parsed.status).toBe("UNMAPPED_WORKSPACE");
      expect(parsed.items).toEqual([]);
      expect(stderrChunks.join("")).not.toContain("ExperimentalWarning");
    } finally {
      await client.close();
    }
  });

  it("rejects the removed 'fetch' subcommand and runs 'doctor' cleanly", () => {
    const cliEntry = path.resolve("dist/cli.js");
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "cg-cli-"));
    tempDirs.push(root);
    const storageDir = path.join(root, "storage");

    let fetchFailed = false;
    try {
      execFileSync(process.execPath, [cliEntry, "fetch"], {
        env: { ...process.env, CONTEXT_GATEWAY_HOME: storageDir },
        stdio: "pipe",
      });
    } catch {
      fetchFailed = true;
    }
    expect(fetchFailed).toBe(true);

    const doctorOut = execFileSync(process.execPath, [cliEntry, "doctor"], {
      env: { ...process.env, CONTEXT_GATEWAY_HOME: storageDir },
      encoding: "utf8",
    });
    const doctorJson = JSON.parse(doctorOut);
    expect(doctorJson.database).toBe("ok");
    expect(doctorJson.nodeVersion).toBe(process.version);
  });
});
