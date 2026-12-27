import crypto from "node:crypto";
import type { AuthorizedScope, ScopeKind } from "../core/policy-engine.js";
import type { RawProviderMessage } from "../core/sanitizer.js";

export interface ReadScopeRequest {
  scope: AuthorizedScope;
  limit: number;
  sinceIso?: string;
}

export interface CreateDraftRequest {
  scope: AuthorizedScope;
  recipients: string[];
  subject: string;
  bodyText: string;
}

export interface CreateDraftResult {
  draftId: string;
  scopeKind: ScopeKind;
  externalId: string;
  status: "draft_created";
}

export interface SendApprovedReplyRequest {
  scope: AuthorizedScope;
  recipients: string[];
  subject: string;
  bodyText: string;
  actionId: string;
}

export interface SendApprovedReplyResult {
  messageId: string;
  scopeKind: ScopeKind;
  externalId: string;
  status: "sent";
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

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function canonicalizeJson(value: unknown, parentKey?: string): unknown {
  if (Array.isArray(value)) {
    const mapped = value.map((item) => canonicalizeJson(item));
    if (parentKey === "required" && mapped.every((v) => typeof v === "string")) {
      return [...(mapped as string[])].sort(compareCodeUnits);
    }
    return mapped;
  }
  if (value !== null && typeof value === "object") {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort(compareCodeUnits)) {
      const v = (value as Record<string, unknown>)[key];
      if (v !== undefined) {
        sorted[key] = canonicalizeJson(v, key);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Computes a deterministic, locale-independent SHA-256 hash over the allowlisted
 * upstream tool definitions (names, descriptions, and JSON input schemas).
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
    .sort((a, b) => compareCodeUnits(a.name, b.name));

  return crypto
    .createHash("sha256")
    .update(JSON.stringify(normalized), "utf8")
    .digest("hex");
}

export interface ProviderAdapter {
  readonly providerType: string;
  readScope(req: ReadScopeRequest): Promise<NormalizedConversation>;
  createDraft?(req: CreateDraftRequest): Promise<CreateDraftResult>;
  sendApprovedReply?(req: SendApprovedReplyRequest): Promise<SendApprovedReplyResult>;
  close?(): Promise<void>;
}
