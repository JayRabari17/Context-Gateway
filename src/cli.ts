import { execFile } from "node:child_process";
import { AuditLogger, VALID_AUDIT_DECISIONS, type AuditDecision } from "./core/audit.js";
import { checkNodeLtsAdvisory } from "./core/health.js";
import { validateRepoManifest } from "./core/manifest.js";
import { resolveStorageDir } from "./core/paths.js";
import { resolveCanonicalWorkspace } from "./core/workspace-resolver.js";
import { serveGatewayStdio } from "./mcp/server.js";
import { openGatewayDatabase } from "./storage/db.js";
import { KeyringSecretStore } from "./storage/secrets.js";
import { buildIdeConfigSnippets } from "./ui/routes.js";
import { PROVIDER_CATALOG } from "./upstream/provider-catalog.js";
import { GatewayProviderRegistry } from "./upstream/registry.js";

function parseFlags(
  args: string[],
  allowedValueFlags: ReadonlySet<string>,
  allowedBoolFlags: ReadonlySet<string>
): { values: Map<string, string>; flags: Set<string> } {
  const values = new Map<string, string>();
  const flags = new Set<string>();

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (!arg.startsWith("-")) {
      throw new Error(`Unexpected positional argument: ${arg}`);
    }
    const eqIdx = arg.indexOf("=");
    if (eqIdx !== -1) {
      const key = arg.slice(0, eqIdx);
      const val = arg.slice(eqIdx + 1);
      if (!allowedValueFlags.has(key)) {
        throw new Error(`Unknown option: ${key}`);
      }
      if (!val) {
        throw new Error(`Option ${key} requires a non-empty value`);
      }
      values.set(key, val);
      continue;
    }

    if (allowedBoolFlags.has(arg)) {
      flags.add(arg);
      continue;
    }
    if (allowedValueFlags.has(arg)) {
      const next = args[i + 1];
      if (!next || next.startsWith("--")) {
        throw new Error(`Option ${arg} requires a value`);
      }
      values.set(arg, next);
      i += 1;
      continue;
    }
    throw new Error(`Unknown option: ${arg}`);
  }

  return { values, flags };
}

function printHelp(): void {
  process.stderr.write(
    [
      "Usage: context-gateway <command> [options]",
      "",
      "Commands:",
      "  mcp [--workspace <path>]                          Start headless MCP stdio server (zero open ports)",
      "  ui [--workspace <path>] [--no-open] [--idle-ms N] Start ephemeral 127.0.0.1 Mapping UI",
      "  config [--client cursor|claude-code|zed] [--workspace <path>]",
      "                                                    Print ready-to-paste IDE MCP configuration",
      "  doctor [--workspace <path>] [--pretty]            Check Node LTS, storage, keychain, accounts, manifest",
      "  audit [--limit <n>] [--decision <d>] [--pretty]   Inspect recent metadata-only audit logs",
      "  providers [--pretty]                              List all 17 supported providers, capabilities, and scope formats",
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
  const { values } = parseFlags(args, new Set(["--workspace"]), new Set());
  const workspaceFlag = values.get("--workspace");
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

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    try {
      await handle.close();
      await registry.close();
    } finally {
      gatewayDb.close();
      process.exit(0);
    }
  };

  process.once("SIGINT", () => void shutdown());
  process.once("SIGTERM", () => void shutdown());
  process.stdin.once("end", () => void shutdown());
}

async function runUi(args: string[]): Promise<void> {
  const { values, flags } = parseFlags(
    args,
    new Set(["--workspace", "--idle-ms"]),
    new Set(["--no-open"])
  );
  const noOpen = flags.has("--no-open");
  const idleRaw = values.get("--idle-ms");
  let idleTimeoutMs = 5 * 60 * 1000;
  if (idleRaw !== undefined) {
    const parsed = Number.parseInt(idleRaw, 10);
    if (!Number.isFinite(parsed) || parsed < 0) {
      throw new Error(`Invalid --idle-ms value: ${idleRaw}`);
    }
    idleTimeoutMs = parsed;
  }

  let initialWorkspacePath: string | undefined;
  try {
    const resolved = resolveCanonicalWorkspace({ workspaceFlag: values.get("--workspace") });
    initialWorkspacePath = resolved.canonicalPath;
  } catch {
    initialWorkspacePath = undefined;
  }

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
    idleTimeoutMs,
    initialWorkspacePath,
    onClosed: () => {
      gatewayDb.close();
      closedResolve?.();
    },
  });

  process.stdout.write(`Context Gateway Mapping UI running at: ${uiServer.authUrl}\n`);
  process.stdout.write(
    "Bound strictly to 127.0.0.1 (single-use token; do not share this URL). Use 'Save & Shut Down' or Ctrl+C to exit.\n"
  );

  if (!noOpen) {
    openBrowserBestEffort(uiServer.authUrl);
  }

  const onSig = () => {
    const forceTimer = setTimeout(() => process.exit(0), 3000);
    forceTimer.unref?.();
    void uiServer.close();
  };
  process.once("SIGINT", onSig);
  process.once("SIGTERM", onSig);

  await closedPromise;
  process.off("SIGINT", onSig);
  process.off("SIGTERM", onSig);
}

async function runConfig(args: string[]): Promise<void> {
  const { values } = parseFlags(args, new Set(["--client", "--workspace"]), new Set());
  const client = (values.get("--client") ?? "cursor").toLowerCase();
  const resolved = resolveCanonicalWorkspace({ workspaceFlag: values.get("--workspace") });
  const snippets = buildIdeConfigSnippets(resolved.canonicalPath);

  if (client === "cursor") {
    process.stdout.write(`${snippets.cursor}\n`);
    return;
  }
  if (client === "claude-code" || client === "claude") {
    process.stdout.write(`${snippets.claudeCode}\n`);
    return;
  }
  if (client === "zed") {
    process.stdout.write(`${snippets.zed}\n`);
    return;
  }
  throw new Error(`Unsupported --client '${client}'. Supported values: cursor, claude-code, zed`);
}

async function runDoctor(args: string[]): Promise<void> {
  const { values, flags } = parseFlags(args, new Set(["--workspace"]), new Set(["--pretty"]));
  const storageDir = resolveStorageDir();
  const workspaceFlag = values.get("--workspace");
  let activeWorkspace: string | undefined;
  let workspaceError: string | undefined;
  let manifestStatus: unknown = { found: false };

  try {
    const resolved = resolveCanonicalWorkspace({ workspaceFlag });
    activeWorkspace = resolved.canonicalPath;
    manifestStatus = validateRepoManifest(resolved.canonicalPath);
  } catch (err) {
    activeWorkspace = undefined;
    workspaceError = err instanceof Error ? err.message : String(err);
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
  const report = {
    nodeVersion: nodeCheck.current,
    nodeAdvisoryWarning: nodeCheck.advisoryWarning,
    platform: process.platform,
    storageDir,
    activeWorkspace: activeWorkspace ?? null,
    workspaceError: workspaceError ?? null,
    database: "ok",
    keychain: keychainStatus,
    accounts: accountSummaries,
    repoManifest: manifestStatus,
  };

  if (flags.has("--pretty")) {
    const lines = [
      "Context Gateway Doctor",
      `  Node.js:   ${report.nodeVersion}${report.nodeAdvisoryWarning ? ` (WARN: ${report.nodeAdvisoryWarning})` : " (ok)"}`,
      `  Storage:   ${report.storageDir} (db: ${report.database})`,
      `  Keychain:  ${report.keychain}`,
      `  Workspace: ${report.activeWorkspace ?? `not resolved (${report.workspaceError ?? "n/a"})`}`,
      `  Accounts:  ${report.accounts.length}`,
      ...report.accounts.map(
        (a) =>
          `    - ${a.account_id} [${a.provider_type}] status=${a.status} pin=${a.schema_pinned ? "pinned" : "UNPINNED"} cred=${a.has_credential ? "present" : "missing"}`
      ),
    ];
    process.stdout.write(`${lines.join("\n")}\n`);
    return;
  }

  process.stdout.write(JSON.stringify(report, null, 2) + "\n");
}

async function runProviders(args: string[]): Promise<void> {
  const { flags } = parseFlags(args, new Set(), new Set(["--pretty"]));
  const pretty = flags.has("--pretty");
  if (!pretty) {
    process.stdout.write(
      JSON.stringify(
        PROVIDER_CATALOG.map((p) => ({
          providerType: p.providerType,
          displayName: p.displayName,
          category: p.categoryLabel,
          capabilities: p.capabilities,
          endpointTemplate: p.endpointTemplate,
          minimalScopes: p.minimalScopes,
          scopes: p.scopes.map((s) => ({ kind: s.kind, placeholder: s.placeholder })),
        })),
        null,
        2
      ) + "\n"
    );
    return;
  }

  const byCategory = new Map<string, typeof PROVIDER_CATALOG[number][]>();
  for (const entry of PROVIDER_CATALOG) {
    const list = byCategory.get(entry.categoryLabel) ?? [];
    list.push(entry);
    byCategory.set(entry.categoryLabel, list);
  }
  process.stdout.write(`Context Gateway Supported Providers (${PROVIDER_CATALOG.length})\n`);
  for (const [cat, entries] of byCategory) {
    process.stdout.write(`\n[${cat}]\n`);
    for (const e of entries) {
      const caps = [
        "Read",
        e.capabilities.draft ? "Draft" : null,
        e.capabilities.writeGated ? "Write-Gated" : null,
      ]
        .filter(Boolean)
        .join(" / ");
      const scopeList = e.scopes.map((s) => s.kind).join(", ");
      process.stdout.write(`  - ${e.providerType.padEnd(22)} ${e.displayName} (${caps})\n`);
      process.stdout.write(`    Scopes: ${scopeList}\n`);
      process.stdout.write(`    Auth:   ${e.authHint}\n`);
    }
  }
}

async function runAudit(args: string[]): Promise<void> {
  const { values, flags } = parseFlags(
    args,
    new Set(["--limit", "--decision"]),
    new Set(["--pretty"])
  );
  const limitRaw = values.get("--limit");
  const decisionFilter = values.get("--decision");
  let limit = 25;
  if (limitRaw !== undefined) {
    const parsed = Number.parseInt(limitRaw, 10);
    if (!Number.isFinite(parsed) || parsed <= 0 || parsed > 500) {
      throw new Error(`Invalid --limit value '${limitRaw}' (expected 1..500)`);
    }
    limit = parsed;
  }
  if (decisionFilter !== undefined && !VALID_AUDIT_DECISIONS.has(decisionFilter as AuditDecision)) {
    throw new Error(
      `Invalid --decision '${decisionFilter}'. Valid values: ${[...VALID_AUDIT_DECISIONS].join(", ")}`
    );
  }

  const gatewayDb = await openGatewayDatabase();
  try {
    const audit = new AuditLogger(gatewayDb.db);
    let rows = audit.listRecent(limit);
    if (decisionFilter) {
      rows = rows.filter((r) => r.decision === decisionFilter);
    }
    if (flags.has("--pretty")) {
      if (rows.length === 0) {
        process.stdout.write("No audit entries found.\n");
        return;
      }
      for (const r of rows) {
        process.stdout.write(
          `${r.ts}  ${r.mode.padEnd(6)}  ${r.decision.padEnd(18)}  ${r.tool_name.padEnd(26)}  ${r.bytes_returned}B  ${r.latency_ms}ms\n`
        );
      }
      return;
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
    case "config":
      await runConfig(rest);
      break;
    case "doctor":
      await runDoctor(rest);
      break;
    case "audit":
      await runAudit(rest);
      break;
    case "providers":
      await runProviders(rest);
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
    `[context-gateway] Fatal error: ${err instanceof Error ? err.message : String(err)}\nRun 'context-gateway --help' or 'context-gateway doctor' for diagnostics.\n`
  );
  process.exit(1);
});
