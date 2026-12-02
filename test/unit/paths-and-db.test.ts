import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  assertSafeStoragePath,
  normalizePathForComparison,
  stripExtendedWindowsPrefix,
  UnsafeStoragePathError,
} from "../../src/core/paths.js";
import {
  PathTraversalError,
  resolveCanonicalWorkspace,
} from "../../src/core/workspace-resolver.js";
import { openGatewayDatabase } from "../../src/storage/db.js";
import { MemorySecretStore } from "../../src/storage/secrets.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

describe("paths, workspace resolver, and storage guardrails", () => {
  it("strips Windows extended prefixes and normalizes casing consistently", () => {
    if (process.platform === "win32") {
      expect(stripExtendedWindowsPrefix("\\\\?\\C:\\Users\\Test\\Repo")).toBe(
        "C:\\Users\\Test\\Repo"
      );
      expect(stripExtendedWindowsPrefix("\\\\?\\UNC\\server\\share\\repo")).toBe(
        "\\\\server\\share\\repo"
      );
      expect(normalizePathForComparison("C:\\Users\\Jay\\Repo\\")).toBe(
        normalizePathForComparison("c:\\users\\jay\\repo")
      );
    } else {
      expect(normalizePathForComparison("/tmp/Repo/")).toBe("/tmp/Repo");
    }
  });

  it("resolves workspace waterfall: --workspace -> IDE env -> git root -> cwd", () => {
    const root = makeTempDir("cg-ws-");
    const repo = path.join(root, "repo-a");
    const sub = path.join(repo, "packages", "api");
    fs.mkdirSync(path.join(repo, ".git"), { recursive: true });
    fs.mkdirSync(sub, { recursive: true });

    // Upward git root discovery from nested subdir
    const fromSub = resolveCanonicalWorkspace({ cwd: sub, env: {} });
    expect(fromSub.source).toBe("git_root");
    expect(fromSub.canonicalPath).toBe(normalizePathForComparison(fs.realpathSync.native(repo)));

    // IDE env beats git root
    const other = path.join(root, "other");
    fs.mkdirSync(other, { recursive: true });
    const fromEnv = resolveCanonicalWorkspace({
      cwd: sub,
      env: { ZED_WORKTREE_ROOT: other },
    });
    expect(fromEnv.source).toBe("ide_env");
    expect(fromEnv.canonicalPath).toBe(normalizePathForComparison(fs.realpathSync.native(other)));

    // Explicit --workspace beats IDE env
    const fromFlag = resolveCanonicalWorkspace({
      workspaceFlag: repo,
      cwd: sub,
      env: { ZED_WORKTREE_ROOT: other },
    });
    expect(fromFlag.source).toBe("cli_flag");
    expect(fromFlag.canonicalPath).toBe(normalizePathForComparison(fs.realpathSync.native(repo)));
  });

  it("rejects relative path traversal ('..') in workspace flags, IDE env, and cwd", () => {
    const root = makeTempDir("cg-trav-");
    const mapped = path.join(root, "mapped-folder");
    fs.mkdirSync(mapped, { recursive: true });

    expect(() =>
      resolveCanonicalWorkspace({
        workspaceFlag: `${root}${path.sep}..${path.sep}mapped-folder`,
      })
    ).toThrow(PathTraversalError);

    expect(() =>
      resolveCanonicalWorkspace({
        cwd: root,
        env: { WORKSPACE_FOLDER: "../escape" },
      })
    ).toThrow(PathTraversalError);

    expect(() =>
      resolveCanonicalWorkspace({
        cwd: `${root}${path.sep}..${path.sep}mapped-folder`,
        env: {},
      })
    ).toThrow(PathTraversalError);
  });

  it("rejects opening gateway.db inside the active workspace or any .git directory", async () => {
    const root = makeTempDir("cg-guard-");
    const repo = path.join(root, "my-repo");
    const gitSub = path.join(repo, ".git", "hooks");
    const insideWorkspace = path.join(repo, ".context-gateway");
    fs.mkdirSync(gitSub, { recursive: true });

    expect(() => assertSafeStoragePath(insideWorkspace, repo)).toThrow(UnsafeStoragePathError);
    expect(() => assertSafeStoragePath(gitSub)).toThrow(UnsafeStoragePathError);

    await expect(
      openGatewayDatabase({ storageDir: insideWorkspace, activeWorkspacePath: repo })
    ).rejects.toThrow(UnsafeStoragePathError);

    await expect(
      openGatewayDatabase({ storageDir: gitSub })
    ).rejects.toThrow(UnsafeStoragePathError);
  });

  it("opens WAL-mode SQLite DB, creates all schema tables, and preserves non-SQLite warnings", async () => {
    const root = makeTempDir("cg-db-");
    const storageDir = path.join(root, "storage");
    const workspaceDir = path.join(root, "workspace");
    fs.mkdirSync(workspaceDir, { recursive: true });

    const observedWarnings: string[] = [];
    const listener = (w: Error) => observedWarnings.push(`${w.name}:${w.message}`);
    process.on("warning", listener);

    const gwDb = await openGatewayDatabase({
      storageDir,
      activeWorkspacePath: workspaceDir,
    });

    process.emitWarning("Custom experimental feature check", "ExperimentalWarning");
    await new Promise((r) => setTimeout(r, 25));
    process.off("warning", listener);

    try {
      expect(observedWarnings.some((w) => /sqlite/i.test(w))).toBe(false);
      expect(observedWarnings.some((w) => w.includes("Custom experimental feature check"))).toBe(
        true
      );

      const tables = gwDb.db
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .all() as Array<{ name: string }>;
      const tableNames = tables.map((t) => t.name);
      expect(tableNames).toEqual(
        expect.arrayContaining([
          "accounts",
          "audit_logs",
          "encrypted_cache",
          "reader_llm_profiles",
          "schema_migrations",
          "scope_mappings",
          "workspaces",
        ])
      );
    } finally {
      gwDb.close();
    }
  });

  it("supports MemorySecretStore lifecycle", async () => {
    const store = new MemorySecretStore();
    expect(await store.getSecret("gmail:work")).toBeNull();
    await store.setSecret("gmail:work", "secret-refresh-token");
    expect(await store.getSecret("gmail:work")).toBe("secret-refresh-token");
    expect(await store.deleteSecret("gmail:work")).toBe(true);
    expect(await store.getSecret("gmail:work")).toBeNull();
  });
});
