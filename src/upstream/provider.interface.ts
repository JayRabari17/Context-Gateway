import crypto from "node:crypto";
import type { AuthorizedScope, ScopeKind } from "../core/policy-engine.js";
import type { RawProviderMessage } from "../core/sanitizer.js";

export interface ReadScopeRequest {
  scope: AuthorizedScope;
  limit: number;
  sinceIso?: string;
}

export interface NormalizedConversation {
  externalId: string;
  scopeKind: ScopeKind;
  title: string;
  messages: RawProviderMessage[];
}

export interface ToolSchemaDefinition {
  name: string;
  description?: string;
  inputSchema?: unknown;
}

export class SchemaDriftError extends Error {
  constructor(
    message: string,
    public readonly accountId: string,
    public readonly expectedHash: string | null,
    public readonly actualHash: string
  ) {
    super(message);
    this.name = "SchemaDriftError";
  }
}

export class UpstreamToolNotAllowedError extends Error {
  constructor(toolName: string, mode: string) {
    super(`Upstream tool '${toolName}' is not allowlisted for mode '${mode}'`);
    this.name = "UpstreamToolNotAllowedError";
  }
}

function canonicalizeJson(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeJson);
  }
  if (value !== null && typeof value === "object") {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[key];
      if (v !== undefined) {
        sorted[key] = canonicalizeJson(v);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Computes a deterministic SHA-256 hash over the allowlisted upstream tool
 * definitions (names, descriptions, and JSON input schemas).
 */
export function computeToolSchemaHash(
  tools: ReadonlyArray<ToolSchemaDefinition>,
  allowlistedToolNames?: ReadonlySet<string>
): string {
  const filtered = allowlistedToolNames
    ? tools.filter((t) => allowlistedToolNames.has(t.name))
    : [...tools];

  const normalized = filtered
    .map((t) => ({
      name: t.name,
      description: t.description ?? "",
      inputSchema: canonicalizeJson(t.inputSchema ?? {}),
    }))
    .sort((a, b) => a.name.localeCompare(b.name));

  return crypto
    .createHash("sha256")
    .update(JSON.stringify(normalized), "utf8")
    .digest("hex");
}

export interface ProviderAdapter {
  readonly providerType: string;
  readScope(req: ReadScopeRequest): Promise<NormalizedConversation>;
  close?(): Promise<void>;
}
