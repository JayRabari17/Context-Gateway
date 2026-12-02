import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { assertSafeStoragePath, resolveStorageDir } from "../core/paths.js";

let sqliteModulePromise: Promise<typeof import("node:sqlite")> | null = null;
let warningFilterInstalled = false;

/**
 * Installs a narrow warning filter suppressing ONLY the Node `ExperimentalWarning`
 * for `SQLite` while preserving all other warnings.
 */
function installSqliteWarningFilter(): void {
  if (warningFilterInstalled) return;
  warningFilterInstalled = true;

  const originalEmitWarning = process.emitWarning.bind(process);
  process.emitWarning = ((warning: string | Error, ...args: unknown[]) => {
    const message = typeof warning === "string" ? warning : warning.message;
    const warningType =
      typeof args[0] === "string"
        ? args[0]
        : typeof args[0] === "object" && args[0] !== null && "type" in args[0]
          ? String((args[0] as { type?: unknown }).type ?? "")
          : warning instanceof Error
            ? warning.name
            : "";

    if (warningType === "ExperimentalWarning" && /sqlite/i.test(message)) {
      return;
    }

    return (originalEmitWarning as (...a: unknown[]) => void)(warning, ...args);
  }) as typeof process.emitWarning;
}

async function loadSqlite(): Promise<typeof import("node:sqlite")> {
  installSqliteWarningFilter();
  if (!sqliteModulePromise) {
    sqliteModulePromise = import("node:sqlite");
  }
  return sqliteModulePromise;
}

const MIGRATIONS: ReadonlyArray<{ version: number; sql: string }> = [
  {
    version: 1,
    sql: `
      CREATE TABLE IF NOT EXISTS accounts (
        account_id          TEXT PRIMARY KEY,
        provider_type       TEXT NOT NULL CHECK (provider_type IN (
                              'gmail_mcp', 'workiq_teams_mcp',
                              'gmail_direct', 'graph_teams_direct'
                            )),
        display_name        TEXT NOT NULL,
        transport_type      TEXT NOT NULL CHECK (transport_type IN ('streamable_http', 'stdio', 'direct_api')),
        endpoint_or_cmd     TEXT NOT NULL,
        args_json           TEXT NOT NULL DEFAULT '[]',
        credential_ref      TEXT NOT NULL,
        pinned_schema_hash  TEXT,
        schema_pinned_at    TEXT,
        status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'reauth_required')),
        created_at          TEXT NOT NULL,
        updated_at          TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS reader_llm_profiles (
        profile_id          TEXT PRIMARY KEY,
        provider            TEXT NOT NULL,
        model_name          TEXT NOT NULL,
        credential_ref      TEXT,
        system_prompt_hash  TEXT NOT NULL,
        created_at          TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS workspaces (
        workspace_id            TEXT PRIMARY KEY,
        canonical_path          TEXT NOT NULL UNIQUE,
        git_remote_fingerprint  TEXT,
        label                   TEXT NOT NULL,
        cache_mode              TEXT NOT NULL DEFAULT 'memory' CHECK (cache_mode IN ('none', 'memory', 'encrypted_disk')),
        cache_ttl_seconds       INTEGER NOT NULL DEFAULT 300,
        max_messages_per_scope  INTEGER NOT NULL DEFAULT 25,
        max_response_chars      INTEGER NOT NULL DEFAULT 40000,
        sanitization_mode       TEXT NOT NULL DEFAULT 'deterministic' CHECK (sanitization_mode IN (
                                  'deterministic', 'quarantined_reader_external_only', 'quarantined_reader_all'
                                )),
        reader_llm_profile_id   TEXT REFERENCES reader_llm_profiles(profile_id) ON DELETE SET NULL,
        created_at              TEXT NOT NULL,
        updated_at              TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS scope_mappings (
        mapping_id          TEXT PRIMARY KEY,
        workspace_id        TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        account_id          TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE RESTRICT,
        scope_kind          TEXT NOT NULL CHECK (scope_kind IN (
                              'gmail_thread', 'gmail_label', 'teams_chat', 'teams_channel'
                            )),
        external_id         TEXT NOT NULL,
        display_title       TEXT NOT NULL,
        label_max_threads   INTEGER NOT NULL DEFAULT 10,
        label_lookback_days INTEGER NOT NULL DEFAULT 30,
        enabled             INTEGER NOT NULL DEFAULT 1,
        created_at          TEXT NOT NULL,
        UNIQUE (workspace_id, account_id, scope_kind, external_id)
      );

      CREATE TABLE IF NOT EXISTS encrypted_cache (
        cache_key           TEXT PRIMARY KEY,
        workspace_id        TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        iv_b64              TEXT NOT NULL,
        auth_tag_b64        TEXT NOT NULL,
        ciphertext_b64      TEXT NOT NULL,
        expires_at          INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        log_id              INTEGER PRIMARY KEY AUTOINCREMENT,
        ts                  TEXT NOT NULL,
        mode                TEXT NOT NULL CHECK (mode IN ('mcp', 'ui', 'doctor')),
        workspace_id        TEXT,
        attempted_path_hash TEXT NOT NULL,
        tool_name           TEXT NOT NULL,
        account_id          TEXT,
        scope_ref           TEXT,
        decision            TEXT NOT NULL CHECK (decision IN ('allow', 'deny_unmapped', 'deny_scope', 'deny_schema_drift', 'error')),
        bytes_returned      INTEGER NOT NULL DEFAULT 0,
        latency_ms          INTEGER NOT NULL DEFAULT 0
      );

      CREATE INDEX IF NOT EXISTS idx_scope_mappings_workspace ON scope_mappings(workspace_id, enabled);
      CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(ts);
    `,
  },
];

export interface OpenDatabaseOptions {
  storageDir?: string;
  activeWorkspacePath?: string;
}

export interface GatewayDatabase {
  db: DatabaseSync;
  dbPath: string;
  storageDir: string;
  close: () => void;
}

function applyPosixPermissions(targetPath: string, mode: number): void {
  if (process.platform === "win32") return;
  try {
    fs.chmodSync(targetPath, mode);
  } catch {
    // Best-effort on filesystems that don't support POSIX modes.
  }
}

export async function openGatewayDatabase(
  options: OpenDatabaseOptions = {}
): Promise<GatewayDatabase> {
  const requestedDir = options.storageDir ?? resolveStorageDir();
  const safeStorageDir = assertSafeStoragePath(requestedDir, options.activeWorkspacePath);

  fs.mkdirSync(safeStorageDir, { recursive: true, mode: 0o700 });
  applyPosixPermissions(safeStorageDir, 0o700);

  const dbPath = path.join(safeStorageDir, "gateway.db");
  const { DatabaseSync: SqliteDatabaseSync } = await loadSqlite();
  const db = new SqliteDatabaseSync(dbPath);
  applyPosixPermissions(dbPath, 0o600);

  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version    INTEGER PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
  `);

  const appliedRows = db.prepare("SELECT version FROM schema_migrations").all() as Array<{
    version: number;
  }>;
  const applied = new Set(appliedRows.map((r) => r.version));

  const insertMigration = db.prepare(
    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)"
  );

  for (const migration of MIGRATIONS) {
    if (applied.has(migration.version)) continue;
    db.exec("BEGIN IMMEDIATE;");
    try {
      db.exec(migration.sql);
      insertMigration.run(migration.version, new Date().toISOString());
      db.exec("COMMIT;");
    } catch (err) {
      db.exec("ROLLBACK;");
      throw err;
    }
  }

  return {
    db,
    dbPath,
    storageDir: safeStorageDir,
    close: () => {
      db.close();
    },
  };
}
