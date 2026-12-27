import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const WIN32 = process.platform === "win32";
const MAX_SYMLINK_DEPTH = 40;

/**
 * Strips Windows extended-length and device path prefixes (`\\?\`, `\\?\UNC\`, `\\.\`).
 */
export function stripExtendedWindowsPrefix(p: string): string {
  if (!WIN32) return p;
  if (/^\\\\\?\\unc\\/i.test(p)) {
    return "\\\\" + p.slice("\\\\?\\UNC\\".length);
  }
  if (p.startsWith("\\\\?\\") || p.startsWith("\\\\.\\")) {
    return p.slice(4);
  }
  return p;
}

/**
 * Removes trailing path separators except for filesystem roots (`/` or `C:\`).
 */
function trimTrailingSep(p: string): string {
  const root = path.parse(p).root;
  let out = p;
  while (out.length > root.length && (out.endsWith("\\") || out.endsWith("/"))) {
    out = out.slice(0, -1);
  }
  return out;
}

/**
 * Normalizes path casing on win32 and strips trailing separators.
 */
export function normalizePathForComparison(p: string): string {
  const stripped = trimTrailingSep(path.normalize(stripExtendedWindowsPrefix(p)));
  return WIN32 ? stripped.toLowerCase() : stripped;
}

/**
 * Canonicalizes an existing filesystem path using `fs.realpathSync.native()`,
 * stripping `\\?\` prefixes and normalizing casing on `win32`.
 */
export function canonicalizeExistingPath(inputPath: string): string {
  const cleaned = stripExtendedWindowsPrefix(path.resolve(inputPath));
  const real = fs.realpathSync.native(cleaned);
  return normalizePathForComparison(real);
}

/**
 * Canonicalizes a path that may not exist yet, safely resolving dangling symlinks
 * via `lstatSync` + `readlinkSync` so a dangling symlink into a workspace or `.git`
 * cannot bypass storage safety checks.
 */
export function canonicalizePossiblyMissingPath(inputPath: string, depth = 0): string {
  if (depth > MAX_SYMLINK_DEPTH) {
    throw new UnsafeStoragePathError(`Symlink loop detected while resolving path: ${inputPath}`);
  }
  if (inputPath.includes("\0")) {
    throw new UnsafeStoragePathError("Null byte is not permitted in filesystem path");
  }

  const resolved = path.resolve(stripExtendedWindowsPrefix(inputPath));
  const pending: string[] = [];
  let cursor = resolved;

  while (true) {
    let lstat: fs.Stats | null = null;
    try {
      lstat = fs.lstatSync(cursor);
    } catch {
      lstat = null;
    }

    if (lstat !== null) {
      if (lstat.isSymbolicLink()) {
        const linkTarget = fs.readlinkSync(cursor);
        const resolvedTarget = path.isAbsolute(linkTarget)
          ? linkTarget
          : path.resolve(path.dirname(cursor), linkTarget);
        const targetWithPending =
          pending.length > 0
            ? path.join(resolvedTarget, ...pending.reverse())
            : resolvedTarget;
        return canonicalizePossiblyMissingPath(targetWithPending, depth + 1);
      }

      const realBase = canonicalizeExistingPath(cursor);
      const joined = pending.length > 0 ? path.join(realBase, ...pending.reverse()) : realBase;
      return normalizePathForComparison(joined);
    }

    const parent = path.dirname(cursor);
    if (parent === cursor) {
      return normalizePathForComparison(resolved);
    }
    pending.push(path.basename(cursor));
    cursor = parent;
  }
}

/**
 * Returns true if `candidate` equals `parent` or is nested inside `parent`.
 */
export function isPathInsideOrEqual(candidate: string, parent: string): boolean {
  const normCandidate = normalizePathForComparison(candidate);
  const normParent = normalizePathForComparison(parent);
  if (normCandidate === normParent) return true;
  const rel = path.relative(normParent, normCandidate);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

/**
 * Checks whether a path contains a `.git` path segment (including NTFS trailing dot/space
 * aliases like `.git.` or `.git `) or resides inside a `.git` directory.
 */
export function isInsideGitDirectory(targetPath: string): boolean {
  const normalized = normalizePathForComparison(targetPath);
  const segments = normalized.split(/[\\/]+/).filter(Boolean);
  return segments.some((seg) => seg.replace(/[. ]+$/, "").toLowerCase() === ".git");
}

function validateEnvBaseDir(raw: string, varName: string): string {
  const trimmed = raw.trim();
  if (trimmed.includes("\0")) {
    throw new UnsafeStoragePathError(`Null byte is not permitted in ${varName}`);
  }
  const stripped = stripExtendedWindowsPrefix(trimmed);
  if (!path.isAbsolute(stripped)) {
    throw new UnsafeStoragePathError(`${varName} must be an absolute path: ${trimmed}`);
  }
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(stripped)) {
    throw new UnsafeStoragePathError(`Relative path traversal ('..') is not permitted in ${varName}`);
  }
  return trimmed;
}

/**
 * Resolves the out-of-repo storage directory for `gateway.db` and `audit_logs`.
 */
export function resolveStorageDir(env: NodeJS.ProcessEnv = process.env): string {
  const override = env.CONTEXT_GATEWAY_HOME?.trim();
  if (override) {
    return canonicalizePossiblyMissingPath(validateEnvBaseDir(override, "CONTEXT_GATEWAY_HOME"));
  }

  if (WIN32) {
    const rawBase = env.LOCALAPPDATA?.trim();
    const base = rawBase
      ? validateEnvBaseDir(rawBase, "LOCALAPPDATA")
      : path.join(os.homedir(), "AppData", "Local");
    return canonicalizePossiblyMissingPath(path.join(base, "context-gateway"));
  }

  const rawXdg = env.XDG_CONFIG_HOME?.trim();
  const xdg = rawXdg ? validateEnvBaseDir(rawXdg, "XDG_CONFIG_HOME") : path.join(os.homedir(), ".config");
  return canonicalizePossiblyMissingPath(path.join(xdg, "context-gateway"));
}

export class UnsafeStoragePathError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnsafeStoragePathError";
  }
}

/**
 * Guardrail: Rejects opening/creating `gateway.db` if the resolved storage path
 * resides inside the active workspace or any `.git` directory.
 */
export function assertSafeStoragePath(
  storageDir: string,
  activeWorkspacePath?: string
): string {
  const canonicalStorage = canonicalizePossiblyMissingPath(storageDir);

  if (isInsideGitDirectory(canonicalStorage)) {
    throw new UnsafeStoragePathError(
      `Refusing to open storage inside a .git directory: ${canonicalStorage}`
    );
  }

  if (activeWorkspacePath) {
    const canonicalWorkspace = canonicalizePossiblyMissingPath(activeWorkspacePath);
    if (isPathInsideOrEqual(canonicalStorage, canonicalWorkspace)) {
      throw new UnsafeStoragePathError(
        `Refusing to open storage inside active workspace (${canonicalWorkspace}): ${canonicalStorage}`
      );
    }
  }

  return canonicalStorage;
}
