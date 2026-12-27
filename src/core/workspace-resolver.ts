import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { canonicalizeExistingPath, stripExtendedWindowsPrefix } from "./paths.js";

export type WorkspaceResolutionSource = "cli_flag" | "ide_env" | "git_root" | "cwd";

export interface ResolvedWorkspaceInput {
  canonicalPath: string;
  pathHash: string;
  source: WorkspaceResolutionSource;
  gitRemoteFingerprint: string | null;
}

export class PathTraversalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PathTraversalError";
  }
}

export class WorkspaceNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WorkspaceNotFoundError";
  }
}

const IDE_WORKSPACE_ENV_VARS = [
  "WORKSPACE_FOLDER",
  "ZED_WORKTREE_ROOT",
  "CURSOR_WORKSPACE_ROOT",
  "VSCODE_WORKSPACE_FOLDER",
] as const;

export function hasRelativeTraversal(rawPath: string): boolean {
  if (rawPath.includes("\0")) return true;
  const cleaned = stripExtendedWindowsPrefix(rawPath.trim());
  return /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(cleaned);
}

export function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

function findGitRootUpward(startDir: string): string | null {
  let cursor = canonicalizeExistingPath(startDir);
  while (true) {
    const gitMarker = path.join(cursor, ".git");
    if (fs.existsSync(gitMarker)) {
      return cursor;
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) {
      return null;
    }
    cursor = parent;
  }
}

function normalizeGitRemoteUrl(rawUrl: string): string {
  return rawUrl.trim().replace(/\.git$/i, "").toLowerCase();
}

export function readGitRemoteFingerprint(repoRoot: string): string | null {
  try {
    const dotGit = path.join(repoRoot, ".git");
    let dotGitLstat: fs.Stats;
    try {
      dotGitLstat = fs.lstatSync(dotGit);
    } catch {
      return null;
    }
    if (dotGitLstat.isSymbolicLink()) return null;

    let gitDir = dotGit;
    if (dotGitLstat.isFile()) {
      const content = fs.readFileSync(dotGit, "utf8");
      const match = /^gitdir:\s*(.+)$/im.exec(content);
      if (!match?.[1]) return null;
      const rawGitDir = match[1].trim();
      if (rawGitDir.includes("\0")) return null;
      gitDir = path.isAbsolute(rawGitDir) ? rawGitDir : path.resolve(repoRoot, rawGitDir);

      // Support git worktrees where shared config lives in `commondir`
      const commonDirFile = path.join(gitDir, "commondir");
      if (fs.existsSync(commonDirFile) && !fs.lstatSync(commonDirFile).isSymbolicLink()) {
        const commonRel = fs.readFileSync(commonDirFile, "utf8").trim();
        if (commonRel && !commonRel.includes("\0")) {
          const commonDir = path.isAbsolute(commonRel)
            ? commonRel
            : path.resolve(gitDir, commonRel);
          const commonConfig = path.join(commonDir, "config");
          if (fs.existsSync(commonConfig)) {
            gitDir = commonDir;
          }
        }
      }
    }

    const configPath = path.join(gitDir, "config");
    if (!fs.existsSync(configPath)) return null;
    const configStat = fs.lstatSync(configPath);
    if (configStat.isSymbolicLink() || !configStat.isFile() || configStat.size > 262_144) {
      return null;
    }

    const configText = fs.readFileSync(configPath, "utf8");
    const originSection = /\[remote\s+"origin"\]([\s\S]*?)(?:\n\[|$)/i.exec(configText);
    if (!originSection?.[1]) return null;

    const urlMatch = /^\s*url\s*=\s*(.+)$/im.exec(originSection[1]);
    if (!urlMatch?.[1]) return null;

    return sha256Hex(normalizeGitRemoteUrl(urlMatch[1]));
  } catch {
    return null;
  }
}

export interface ResolveWorkspaceOptions {
  workspaceFlag?: string;
  cwd?: string;
  env?: NodeJS.ProcessEnv;
}

/**
 * Resolves the canonical project workspace deterministically without relying on
 * deprecated MCP `roots/list`.
 *
 * Waterfall:
 * 1. Explicit `--workspace <path>`
 * 2. IDE workspace environment variable
 * 3. Git repository root discovered by walking upward from `cwd`
 * 4. `cwd` itself (caller's policy engine still fails closed if unregistered)
 */
export function resolveCanonicalWorkspace(
  options: ResolveWorkspaceOptions = {}
): ResolvedWorkspaceInput {
  const env = options.env ?? process.env;
  const rawCwd = options.cwd ?? process.cwd();

  let candidateRaw: string | undefined;
  let source: WorkspaceResolutionSource = "cwd";

  if (options.workspaceFlag !== undefined && options.workspaceFlag.trim() !== "") {
    candidateRaw = options.workspaceFlag.trim();
    source = "cli_flag";
  } else {
    for (const key of IDE_WORKSPACE_ENV_VARS) {
      const val = env[key]?.trim();
      if (val) {
        candidateRaw = val;
        source = "ide_env";
        break;
      }
    }
  }

  if (candidateRaw !== undefined) {
    if (hasRelativeTraversal(candidateRaw)) {
      throw new PathTraversalError("Relative path traversal ('..') is not permitted in workspace path");
    }
    let canonicalPath: string;
    try {
      canonicalPath = canonicalizeExistingPath(candidateRaw);
    } catch {
      throw new WorkspaceNotFoundError("Specified workspace path does not exist");
    }
    const stat = fs.statSync(canonicalPath);
    if (!stat.isDirectory()) {
      throw new WorkspaceNotFoundError("Specified workspace path is not a directory");
    }
    return {
      canonicalPath,
      pathHash: sha256Hex(canonicalPath),
      source,
      gitRemoteFingerprint: readGitRemoteFingerprint(canonicalPath),
    };
  }

  if (hasRelativeTraversal(rawCwd)) {
    throw new PathTraversalError("Relative path traversal ('..') is not permitted in cwd");
  }
  let canonicalCwd: string;
  try {
    canonicalCwd = canonicalizeExistingPath(rawCwd);
  } catch {
    throw new WorkspaceNotFoundError("Working directory does not exist");
  }
  const gitRoot = findGitRootUpward(canonicalCwd);
  if (gitRoot) {
    return {
      canonicalPath: gitRoot,
      pathHash: sha256Hex(gitRoot),
      source: "git_root",
      gitRemoteFingerprint: readGitRemoteFingerprint(gitRoot),
    };
  }

  return {
    canonicalPath: canonicalCwd,
    pathHash: sha256Hex(canonicalCwd),
    source: "cwd",
    gitRemoteFingerprint: null,
  };
}
