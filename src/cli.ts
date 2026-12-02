import { execFile } from "node:child_process";
import { AuditLogger } from "./core/audit.js";
import { checkNodeLtsAdvisory } from "./core/health.js";
import { validateRepoManifest } from "./core/manifest.js";
import { resolveStorageDir } from "./core/paths.js";
import { resolveCanonicalWorkspace } from "./core/workspace-resolver.js";
import { serveGatewayStdio } from "./mcp/server.js";
import { openGatewayDatabase } from "./storage/db.js";
import { KeyringSecretStore } from "./storage/secrets.js";
import { GatewayProviderRegistry } from "./upstream/registry.js";

function parseFlagValue(args: string[], flag: string): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === flag && i + 1 < args.length) {
      return args[i + 1];
    }
    if (arg?.startsWith(`${flag}=`)) {
      return arg.slice(flag.length + 1);
    }
  }
  return undefined;
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function printHelp(): void {
  process.stderr.write(
    [
      "Usage: context-gateway <command> [options]",
      "",
      "Commands:",
      "  mcp [--workspace <path>]             Start headless read-only MCP stdio server",
      "  ui [--no-open] [--idle-ms <ms>]      Start ephemeral 127.0.0.1 Mapping UI",
      "  doctor [--workspace <path>]          Check Node LTS, storage, keychain, accounts, manifest",
      "  audit [--limit <n>] [--decision <d>] Inspect recent metadata audit logs",
      "",
    ].join("\n")
  );
}

function openBrowserBestEffort(url: string): void {
  try {
    if (process.platform === "win32") {
      execFile("rundll32", ["url.dll,FileProtocolHandler", url], { windowsHide: true });
    } else if (process.platform === "darwin") {
      execFile("open", [url]);
    } else {
      execFile("xdg-open", [url]);
    }
  } catch {
    // User can copy URL from terminal output if headless
  }
}

async function runMcp(args: string[]): Promise<void> {
  const workspaceFlag = parseFlagValue(args, "--workspace");
  const boundWorkspace = resolveCanonicalWorkspace({ workspaceFlag });
  const gatewayDb = await openGatewayDatabase({
    activeWorkspacePath: boundWorkspace.canonicalPath,
  });
  const secretStore = new KeyringSecretStore();
  const registry = new GatewayProviderRegistry(secretStore, "mcp");

  const handle = serveGatewayStdio({
    boundWorkspace,
    gatewayDb,
    secretStore,
    resolveProvider: (scope) => registry.resolve(scope),
  });

  const shutdown = async () => {
    await handle.close();
    await registry.close();
    gatewayDb.close();
    process.exit(0);
  };

  process.once("SIGINT", () => void shutdown());
  process.once("SIGTERM", () => void shutdown());
}

async function runUi(args: string[]): Promise<void> {
  const noOpen = hasFlag(args, "--no-open");
  const idleRaw = parseFlagValue(args, "--idle-ms");
  const idleTimeoutMs = idleRaw ? Number.parseInt(idleRaw, 10) : 5 * 60 * 1000;

  const gatewayDb = await openGatewayDatabase();
  const secretStore = new KeyringSecretStore();

  // Dynamic import keeps HTTP/UI code completely unloaded in `mcp` mode
  const { startEphemeralUiServer } = await import("./ui/server.js");

  let closedResolve: (() => void) | null = null;
  const closedPromise = new Promise<void>((resolve) => {
    closedResolve = resolve;
  });

  const uiServer = await startEphemeralUiServer({
    gatewayDb,
    secretStore,
    idleTimeoutMs: Number.isFinite(idleTimeoutMs) && idleTimeoutMs >= 0 ? idleTimeoutMs : 300000,
    onClosed: () => {
      gatewayDb.close();
      closedResolve?.();
    },
  });

  process.stdout.write(`Context Gateway Mapping UI running at: ${uiServer.authUrl}\n`);
  process.stdout.write("Bound strictly to 127.0.0.1. Use 'Save & Shut Down' or Ctrl+C to exit.\n");

  if (!noOpen) {
    openBrowserBestEffort(uiServer.authUrl);
  }

  const onSig = () => {
    void uiServer.close();
  };
  process.once("SIGINT", onSig);
  process.once("SIGTERM", onSig);

  await closedPromise;
  process.off("SIGINT", onSig);
  process.off("SIGTERM", onSig);
}

async function runDoctor(args: string[]): Promise<void> {
  const storageDir = resolveStorageDir();
  const workspaceFlag = parseFlagValue(args, "--workspace");
  let activeWorkspace: string | undefined;
  let manifestStatus: unknown = { found: false };

  try {
    const resolved = resolveCanonicalWorkspace({ workspaceFlag });
    activeWorkspace = resolved.canonicalPath;
    manifestStatus = validateRepoManifest(resolved.canonicalPath);
  } catch {
    activeWorkspace = undefined;
  }

  const gatewayDb = await openGatewayDatabase({
    storageDir,
    activeWorkspacePath: activeWorkspace,
  });

  let keychainStatus = "ok";
  const accountSummaries: Array<{
    account_id: string;
    provider_type: string;
    status: string;
    schema_pinned: boolean;
    has_credential: boolean;
  }> = [];

  try {
    const secrets = new KeyringSecretStore();
    await secrets.getSecret("__doctor_probe__");

    const accounts = gatewayDb.db
      .prepare(
        "SELECT account_id, provider_type, credential_ref, pinned_schema_hash, status FROM accounts"
      )
      .all() as Array<{
      account_id: string;
      provider_type: string;
      credential_ref: string;
      pinned_schema_hash: string | null;
      status: string;
    }>;

    for (const a of accounts) {
      const cred = await secrets.getSecret(a.credential_ref);
      accountSummaries.push({
        account_id: a.account_id,
        provider_type: a.provider_type,
        status: a.status,
        schema_pinned: Boolean(a.pinned_schema_hash),
        has_credential: Boolean(cred),
      });
    }
  } catch (err) {
    keychainStatus = `error: ${err instanceof Error ? err.message : String(err)}`;
  } finally {
    gatewayDb.close();
  }

  const nodeCheck = checkNodeLtsAdvisory(process.version);

  process.stdout.write(
    JSON.stringify(
      {
        nodeVersion: nodeCheck.current,
        nodeAdvisoryWarning: nodeCheck.advisoryWarning,
        platform: process.platform,
        storageDir,
        database: "ok",
        keychain: keychainStatus,
        accounts: accountSummaries,
        repoManifest: manifestStatus,
      },
      null,
      2
    ) + "\n"
  );
}

async function runAudit(args: string[]): Promise<void> {
  const limitRaw = parseFlagValue(args, "--limit");
  const decisionFilter = parseFlagValue(args, "--decision");
  let limit = 25;
  if (limitRaw) {
    const parsed = Number.parseInt(limitRaw, 10);
    if (Number.isFinite(parsed) && parsed > 0) limit = Math.min(parsed, 500);
  }

  const gatewayDb = await openGatewayDatabase();
  try {
    const audit = new AuditLogger(gatewayDb.db);
    let rows = audit.listRecent(limit);
    if (decisionFilter) {
      rows = rows.filter((r) => r.decision === decisionFilter);
    }
    process.stdout.write(JSON.stringify(rows, null, 2) + "\n");
  } finally {
    gatewayDb.close();
  }
}

async function main(): Promise<void> {
  const [, , command, ...rest] = process.argv;

  switch (command) {
    case "mcp":
      await runMcp(rest);
      break;
    case "ui":
      await runUi(rest);
      break;
    case "doctor":
      await runDoctor(rest);
      break;
    case "audit":
      await runAudit(rest);
      break;
    case "--help":
    case "-h":
    case undefined:
      printHelp();
      process.exitCode = command ? 0 : 1;
      break;
    default:
      process.stderr.write(`Unknown subcommand: ${command}\n`);
      printHelp();
      process.exitCode = 1;
  }
}

main().catch((err) => {
  process.stderr.write(
    `[context-gateway] Fatal error: ${err instanceof Error ? err.message : String(err)}\n`
  );
  process.exit(1);
});
