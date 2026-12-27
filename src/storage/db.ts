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

const MIGRATIONS: ReadonlyArray<{ version: number; sql: string; disableForeignKeys?: boolean }> = [
  {
    version: 1,
    sql: `
      CREATE TABLE IF NOT EXISTS accounts (
        account_id          TEXT PRIMARY KEY,
        provider_type       TEXT NOT NULL CHECK (provider_type IN (
                              'gmail_mcp', 'workiq_teams_mcp',
                              'gmail_direct', 'graph_teams_direct', 'mock_mcp'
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
        cache_ttl_seconds       INTEGER NOT NULL DEFAULT 300 CHECK (cache_ttl_seconds >= 0 AND cache_ttl_seconds <= 86400),
        max_messages_per_scope  INTEGER NOT NULL DEFAULT 25 CHECK (max_messages_per_scope > 0 AND max_messages_per_scope <= 100),
        max_response_chars      INTEGER NOT NULL DEFAULT 40000 CHECK (max_response_chars >= 1000 AND max_response_chars <= 200000),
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
        label_max_threads   INTEGER NOT NULL DEFAULT 10 CHECK (label_max_threads > 0 AND label_max_threads <= 50),
        label_lookback_days INTEGER NOT NULL DEFAULT 30 CHECK (label_lookback_days > 0 AND label_lookback_days <= 365),
        enabled             INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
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
        decision            TEXT NOT NULL CHECK (decision IN (
                              'allow', 'deny_unmapped', 'deny_scope', 'deny_schema_drift', 'error',
                              'allow_draft', 'queue_write', 'approve_write', 'reject_write',
                              'deny_write_policy', 'deny_recipient', 'deny_rate_limit', 'ui_mutation'
                            )),
        bytes_returned      INTEGER NOT NULL DEFAULT 0,
        latency_ms          INTEGER NOT NULL DEFAULT 0
      );

      CREATE INDEX IF NOT EXISTS idx_scope_mappings_workspace ON scope_mappings(workspace_id, enabled);
      CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(ts);
    `,
  },
  {
    version: 2,
    sql: `
      -- Granular read/write access controls: per-workspace ceiling & per-mapping mode (fail-closed read_only default)
      ALTER TABLE workspaces ADD COLUMN max_access_mode TEXT NOT NULL DEFAULT 'read_only'
        CHECK (max_access_mode IN ('read_only', 'draft_only', 'write_gated'));
      ALTER TABLE workspaces ADD COLUMN allow_external_recipients INTEGER NOT NULL DEFAULT 0
        CHECK (allow_external_recipients IN (0, 1));
      ALTER TABLE workspaces ADD COLUMN allowed_recipient_domains_json TEXT NOT NULL DEFAULT '[]';
      ALTER TABLE workspaces ADD COLUMN max_writes_per_hour INTEGER NOT NULL DEFAULT 10
        CHECK (max_writes_per_hour >= 0 AND max_writes_per_hour <= 100);
      ALTER TABLE workspaces ADD COLUMN max_write_body_bytes INTEGER NOT NULL DEFAULT 16384
        CHECK (max_write_body_bytes > 0 AND max_write_body_bytes <= 131072);

      ALTER TABLE scope_mappings ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'read_only'
        CHECK (access_mode IN ('read_only', 'draft_only', 'write_gated'));
      ALTER TABLE scope_mappings ADD COLUMN allowed_recipients_json TEXT NOT NULL DEFAULT '[]';
      ALTER TABLE scope_mappings ADD COLUMN max_drafts_per_day INTEGER NOT NULL DEFAULT 20
        CHECK (max_drafts_per_day >= 0 AND max_drafts_per_day <= 200);
      ALTER TABLE scope_mappings ADD COLUMN max_sends_per_day INTEGER NOT NULL DEFAULT 5
        CHECK (max_sends_per_day >= 0 AND max_sends_per_day <= 50);

      -- Out-of-band human approval queue for write_gated actions (never auto-sent inline by MCP)
      CREATE TABLE IF NOT EXISTS pending_write_actions (
        action_id           TEXT PRIMARY KEY,
        workspace_id        TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        mapping_id          TEXT NOT NULL REFERENCES scope_mappings(mapping_id) ON DELETE CASCADE,
        account_id          TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE RESTRICT,
        action_kind         TEXT NOT NULL CHECK (action_kind IN ('create_draft', 'send_reply', 'post_message')),
        recipients_json     TEXT NOT NULL,
        subject             TEXT NOT NULL DEFAULT '',
        body_text           TEXT NOT NULL,
        body_sha256         TEXT NOT NULL,
        body_bytes          INTEGER NOT NULL CHECK (body_bytes > 0),
        status              TEXT NOT NULL DEFAULT 'pending'
                              CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'executed')),
        source_taint_level  TEXT NOT NULL CHECK (source_taint_level IN ('clean', 'external_context_read')),
        created_at          INTEGER NOT NULL,
        expires_at          INTEGER NOT NULL,
        decided_at          INTEGER,
        decision_note       TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_pending_write_workspace_status
        ON pending_write_actions(workspace_id, status, created_at);

      -- Enforce append-only immutability on audit_logs at the database layer
      CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
      BEFORE UPDATE ON audit_logs BEGIN
        SELECT RAISE(ABORT, 'audit_logs is append-only');
      END;

      CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
      BEFORE DELETE ON audit_logs BEGIN
        SELECT RAISE(ABORT, 'audit_logs is append-only');
      END;
    `,
  },

  {
    version: 3,
    disableForeignKeys: true,
    sql: `
      CREATE TABLE accounts_v3 (
        account_id          TEXT PRIMARY KEY,
        provider_type       TEXT NOT NULL CHECK (provider_type IN (
                              'gmail_mcp', 'workiq_teams_mcp', 'gmail_direct', 'graph_teams_direct',
                              'slack_rest', 'discord_rest',
                              'linear_graphql', 'github_rest', 'jira_rest',
                              'notion_rest', 'confluence_rest', 'google_drive_rest',
                              'google_calendar_rest', 'sentry_rest', 'pagerduty_rest', 'zendesk_rest',
                              'mock_mcp'
                            )),
        display_name        TEXT NOT NULL,
        transport_type      TEXT NOT NULL CHECK (transport_type IN (
                              'streamable_http', 'stdio', 'direct_api'
                            )),
        endpoint_or_cmd     TEXT NOT NULL,
        args_json           TEXT NOT NULL DEFAULT '[]',
        credential_ref      TEXT NOT NULL,
        pinned_schema_hash  TEXT,
        schema_pinned_at    TEXT,
        status              TEXT NOT NULL DEFAULT 'active'
                            CHECK (status IN ('active', 'disabled', 'schema_drift')),
        created_at          TEXT NOT NULL,
        updated_at          TEXT NOT NULL
      );

      INSERT INTO accounts_v3 SELECT * FROM accounts;
      DROP TABLE accounts;
      ALTER TABLE accounts_v3 RENAME TO accounts;

      CREATE TABLE scope_mappings_v3 (
        mapping_id              TEXT PRIMARY KEY,
        workspace_id            TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        account_id              TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
        scope_kind              TEXT NOT NULL CHECK (scope_kind IN (
                                  'gmail_thread', 'gmail_label', 'teams_chat', 'teams_channel',
                                  'slack_channel', 'slack_thread', 'discord_channel', 'discord_thread',
                                  'linear_project', 'linear_issue', 'github_repo_issues', 'github_issue', 'github_pr',
                                  'jira_project', 'jira_issue', 'notion_page', 'notion_database',
                                  'confluence_space', 'confluence_page', 'gdrive_folder', 'gdrive_doc',
                                  'gcal_calendar', 'gcal_event_series', 'sentry_project', 'sentry_issue',
                                  'pagerduty_service', 'pagerduty_incident', 'zendesk_view', 'zendesk_ticket'
                                )),
        external_id             TEXT NOT NULL,
        display_title           TEXT NOT NULL,
        label_max_threads       INTEGER NOT NULL DEFAULT 15,
        label_lookback_days     INTEGER NOT NULL DEFAULT 30,
        enabled                 INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
        created_at              TEXT NOT NULL,
        access_mode             TEXT NOT NULL DEFAULT 'read_only'
                                CHECK (access_mode IN ('read_only', 'draft_only', 'write_gated')),
        allowed_recipients_json TEXT NOT NULL DEFAULT '[]',
        max_drafts_per_day      INTEGER NOT NULL DEFAULT 10,
        max_sends_per_day       INTEGER NOT NULL DEFAULT 5,
        UNIQUE (workspace_id, account_id, scope_kind, external_id)
      );

      INSERT INTO scope_mappings_v3 (
        mapping_id, workspace_id, account_id, scope_kind, external_id, display_title,
        label_max_threads, label_lookback_days, enabled, created_at,
        access_mode, allowed_recipients_json, max_drafts_per_day, max_sends_per_day
      )
      SELECT
        mapping_id, workspace_id, account_id, scope_kind, external_id, display_title,
        label_max_threads, label_lookback_days, enabled, created_at,
        access_mode, allowed_recipients_json, max_drafts_per_day, max_sends_per_day
      FROM scope_mappings;

      DROP TABLE scope_mappings;
      ALTER TABLE scope_mappings_v3 RENAME TO scope_mappings;
      CREATE INDEX IF NOT EXISTS idx_scope_mappings_workspace ON scope_mappings(workspace_id, enabled);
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
    if (fs.existsSync(targetPath)) {
      fs.chmodSync(targetPath, mode);
    }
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

  // Set busy_timeout BEFORE journal_mode = WAL to prevent SQLITE_BUSY on concurrent startup
  db.exec(`
    PRAGMA busy_timeout = 5000;
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA secure_delete = ON;
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version    INTEGER PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
  `);

  applyPosixPermissions(`${dbPath}-wal`, 0o600);
  applyPosixPermissions(`${dbPath}-shm`, 0o600);

  const appliedRows = db.prepare("SELECT version FROM schema_migrations").all() as Array<{
    version: number;
  }>;
  const applied = new Set(appliedRows.map((r) => r.version));

  const insertMigration = db.prepare(
    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)"
  );

  for (const migration of MIGRATIONS) {
    if (applied.has(migration.version)) continue;
    if (migration.disableForeignKeys) {
      db.exec("PRAGMA foreign_keys = OFF;");
    }
    db.exec("BEGIN IMMEDIATE;");
    try {
      db.exec(migration.sql);
      insertMigration.run(migration.version, new Date().toISOString());
      db.exec("COMMIT;");
    } catch (err) {
      try {
        db.exec("ROLLBACK;");
      } catch {
        // SQLite may have already rolled back automatically
      }
      throw err;
    } finally {
      if (migration.disableForeignKeys) {
        db.exec("PRAGMA foreign_keys = ON;");
      }
    }
  }

  applyPosixPermissions(`${dbPath}-wal`, 0o600);
  applyPosixPermissions(`${dbPath}-shm`, 0o600);

  return {
    db,
    dbPath,
    storageDir: safeStorageDir,
    close: () => {
      db.close();
    },
  };
}
