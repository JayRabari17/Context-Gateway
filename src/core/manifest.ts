import fs from "node:fs";
import path from "node:path";
import { z } from "zod";

const MAX_MANIFEST_BYTES = 65_536;

/**
 * Optional shareable `.context-gateway.json` repository manifest.
 * Strictly permits tenant-wide non-secret identifiers (`teams_channel`, `gmail_label`)
 * and rejects mailbox-specific `gmail_thread` IDs, tokens, or message bodies.
 */
export const RepoManifestEntrySchema = z
  .object({
    scope_kind: z.enum(["teams_channel", "gmail_label"]),
    external_id: z.string().min(1).max(256),
    display_title: z.string().min(1).max(160),
    label_lookback_days: z.number().int().min(1).max(365).optional(),
  })
  .strict();

export const RepoManifestSchema = z
  .object({
    version: z.literal(1),
    recommended_scopes: z.array(RepoManifestEntrySchema).max(25),
  })
  .strict();

export type RepoManifest = z.infer<typeof RepoManifestSchema>;

export function validateRepoManifest(
  repoRoot: string
): { found: false } | { found: true; valid: true; manifest: RepoManifest } | { found: true; valid: false; error: string } {
  const manifestPath = path.join(repoRoot, ".context-gateway.json");
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(manifestPath);
  } catch {
    return { found: false };
  }

  if (stat.isSymbolicLink() || !stat.isFile()) {
    return { found: true, valid: false, error: ".context-gateway.json must be a regular non-symlink file" };
  }
  if (stat.size > MAX_MANIFEST_BYTES) {
    return { found: true, valid: false, error: `.context-gateway.json exceeds maximum size (${MAX_MANIFEST_BYTES} bytes)` };
  }

  try {
    const raw = fs.readFileSync(manifestPath, "utf8");
    const parsed = JSON.parse(raw) as unknown;
    const validated = RepoManifestSchema.parse(parsed);
    return { found: true, valid: true, manifest: validated };
  } catch (err) {
    return {
      found: true,
      valid: false,
      error: err instanceof Error ? err.message : "Invalid .context-gateway.json manifest",
    };
  }
}
