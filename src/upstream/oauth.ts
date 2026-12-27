import crypto from "node:crypto";
import { z } from "zod";
import type { SecretStore } from "../storage/secrets.js";

export const StoredOAuthCredentialSchema = z.object({
  accessToken: z.string().min(1),
  refreshToken: z.string().optional(),
  expiresAtEpochSec: z.number().optional(),
  clientId: z.string().optional(),
  clientSecret: z.string().optional(),
  tokenEndpoint: z.string().url().optional(),
  scopes: z.array(z.string()).optional(),
});

export type StoredOAuthCredential = z.infer<typeof StoredOAuthCredentialSchema>;

export const GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly";

export function generatePkcePair(): { codeVerifier: string; codeChallenge: string } {
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  const codeChallenge = crypto
    .createHash("sha256")
    .update(codeVerifier, "ascii")
    .digest("base64url");
  return { codeVerifier, codeChallenge };
}

export function buildGoogleOAuthAuthorizeUrl(params: {
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
}): string {
  const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  url.searchParams.set("client_id", params.clientId);
  url.searchParams.set("redirect_uri", params.redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", GMAIL_READONLY_SCOPE);
  url.searchParams.set("access_type", "offline");
  url.searchParams.set("prompt", "consent");
  url.searchParams.set("code_challenge", params.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("state", params.state);
  return url.toString();
}

export interface ProtectedResourceMetadata {
  resource: string;
  authorization_servers?: string[];
  scopes_supported?: string[];
}

/**
 * Discovers OAuth 2.0 Protected Resource Metadata per RFC 9728, checking both
 * the path-suffixed well-known URL and the origin root fallback.
 */
export async function discoverOAuthProtectedResource(
  mcpEndpointUrl: string,
  fetchImpl: typeof fetch = fetch
): Promise<ProtectedResourceMetadata | null> {
  try {
    const endpoint = new URL(mcpEndpointUrl);
    const trimmedPath = endpoint.pathname.replace(/\/+$/, "");
    const candidates: string[] = [];
    if (trimmedPath && trimmedPath !== "/") {
      candidates.push(
        new URL(`/.well-known/oauth-protected-resource${trimmedPath}`, endpoint.origin).toString()
      );
    }
    candidates.push(new URL("/.well-known/oauth-protected-resource", endpoint.origin).toString());

    for (const candidateUrl of candidates) {
      try {
        const res = await fetchImpl(candidateUrl, {
          headers: { Accept: "application/json" },
        });
        if (!res.ok) continue;
        const data = (await res.json()) as ProtectedResourceMetadata;
        if (data && typeof data.resource === "string") {
          return data;
        }
      } catch {
        continue;
      }
    }
    return null;
  } catch {
    return null;
  }
}

export async function refreshOAuthCredential(
  cred: StoredOAuthCredential,
  fetchImpl: typeof fetch = fetch
): Promise<StoredOAuthCredential | null> {
  if (!cred.refreshToken || !cred.tokenEndpoint || !cred.clientId) {
    return null;
  }
  const body = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: cred.refreshToken,
    client_id: cred.clientId,
  });
  if (cred.clientSecret) {
    body.set("client_secret", cred.clientSecret);
  }

  const res = await fetchImpl(cred.tokenEndpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });
  if (!res.ok) return null;

  const json = (await res.json()) as {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
  };
  if (!json.access_token) return null;

  return {
    ...cred,
    accessToken: json.access_token,
    refreshToken: json.refresh_token ?? cred.refreshToken,
    expiresAtEpochSec:
      typeof json.expires_in === "number"
        ? Math.floor(Date.now() / 1000) + json.expires_in
        : cred.expiresAtEpochSec,
  };
}

/**
 * Resolves a valid Bearer access token from OS Keychain (`SecretStore`),
 * transparently refreshing expired OAuth credentials when refresh metadata exists.
 * Fails closed (returns undefined) if a token is expired and cannot be refreshed.
 */
export async function resolveBearerTokenFromVault(
  secretStore: SecretStore,
  credentialRef: string,
  fetchImpl: typeof fetch = fetch
): Promise<string | undefined> {
  const raw = await secretStore.getSecret(credentialRef);
  if (!raw) return undefined;

  let parsed: StoredOAuthCredential;
  try {
    const json = JSON.parse(raw) as unknown;
    parsed = StoredOAuthCredentialSchema.parse(json);
  } catch {
    // Support storing a plain bearer token string directly in Keychain
    return raw.trim() || undefined;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (parsed.expiresAtEpochSec && parsed.expiresAtEpochSec - 60 <= nowSec) {
    const refreshed = await refreshOAuthCredential(parsed, fetchImpl);
    if (refreshed) {
      await secretStore.setSecret(credentialRef, JSON.stringify(refreshed));
      return refreshed.accessToken;
    }
    // Fail closed if token is actually expired rather than sending a stale token
    if (parsed.expiresAtEpochSec <= nowSec) {
      return undefined;
    }
  }

  return parsed.accessToken;
}
