import dns from "node:dns/promises";
import net from "node:net";

export interface SafeFetchOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH";
  headers?: Record<string, string>;
  body?: string;
  hostAllowlist: ReadonlyArray<RegExp>;
  maxResponseBytes?: number;
  timeoutMs?: number;
  /** Test-only injection hooks. Production always uses native fetch + DNS SSRF checks. */
  fetchImpl?: typeof fetch;
  skipDnsCheck?: boolean;
}

export interface SafeFetchResponse {
  status: number;
  ok: boolean;
  headers: Headers;
  text: string;
  json<T = unknown>(): T;
}

export class UpstreamSecurityError extends Error {
  constructor(message: string, public readonly code: string) {
    super(message);
    this.name = "UpstreamSecurityError";
  }
}

/**
 * Checks whether an IPv4 address falls into loopback, private, link-local,
 * CGNAT, multicast, or cloud metadata (169.254.169.254) ranges.
 */
export function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts as [number, number, number, number];
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a >= 224) return true; // multicast & reserved
  return false;
}

/**
 * Checks whether an IPv4 or IPv6 address (including IPv4-mapped IPv6 ::ffff:a.b.c.d)
 * is blocked for outbound SaaS upstream requests.
 */
export function isBlockedIpAddress(address: string): boolean {
  const lower = address.trim().toLowerCase();
  if (net.isIPv4(lower)) {
    return isBlockedIpv4(lower);
  }
  if (net.isIPv6(lower)) {
    // Unwrap IPv4-mapped IPv6 (e.g., ::ffff:127.0.0.1 or ::ffff:7f00:1)
    const v4MappedDotted = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(lower);
    if (v4MappedDotted?.[1]) {
      return isBlockedIpv4(v4MappedDotted[1]);
    }
    const v4MappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(lower);
    if (v4MappedHex?.[1] && v4MappedHex?.[2]) {
      const hi = parseInt(v4MappedHex[1], 16);
      const lo = parseInt(v4MappedHex[2], 16);
      return isBlockedIpv4(`${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`);
    }
    if (lower === "::" || lower === "::1") return true;
    if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // fc00::/7 ULA
    if (lower.startsWith("fe8") || lower.startsWith("fe9") || lower.startsWith("fea") || lower.startsWith("feb")) {
      return true; // fe80::/10 link-local
    }
    if (lower.startsWith("ff")) return true; // ff00::/8 multicast
    return false;
  }
  return true;
}

/**
 * Validates URL scheme, credentials, port, and anchored hostname allowlist.
 */
export function assertSafeUpstreamUrl(
  rawUrl: string,
  hostAllowlist: ReadonlyArray<RegExp>
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new UpstreamSecurityError("Invalid upstream URL", "INVALID_URL");
  }
  if (parsed.protocol !== "https:") {
    throw new UpstreamSecurityError(
      `Upstream URL must use https: (got '${parsed.protocol}')`,
      "INSECURE_PROTOCOL"
    );
  }
  if (parsed.username || parsed.password) {
    throw new UpstreamSecurityError("Upstream URL must not contain embedded credentials", "EMBEDDED_CREDS");
  }
  if (parsed.port && parsed.port !== "443") {
    throw new UpstreamSecurityError(`Upstream URL port '${parsed.port}' is not allowed`, "DISALLOWED_PORT");
  }
  if (net.isIP(parsed.hostname) !== 0) {
    throw new UpstreamSecurityError("Direct IP literals are blocked for upstream requests", "IP_LITERAL_BLOCKED");
  }
  if (hostAllowlist.length === 0 || !hostAllowlist.some((re) => re.test(parsed.hostname))) {
    throw new UpstreamSecurityError(
      `Hostname '${parsed.hostname}' is not in the provider allowlist`,
      "HOST_NOT_ALLOWED"
    );
  }
  return parsed;
}

/**
 * Hardened zero-dependency Node 24 fetch wrapper for all REST/GraphQL upstream providers:
 * - Enforces HTTPS-only, no credentials in URL, port 443, and strict hostname allowlist
 * - Blocks DNS resolution to loopback, private, link-local, or cloud metadata IPs
 * - Disables HTTP redirects (`redirect: "error"`) to prevent open-redirect SSRF & token leakage
 * - Enforces timeout via AbortSignal.timeout and streaming byte cap via ReadableStream reader
 */
export async function safeUpstreamFetch(
  rawUrl: string,
  options: SafeFetchOptions
): Promise<SafeFetchResponse> {
  const parsed = assertSafeUpstreamUrl(rawUrl, options.hostAllowlist);

  if (!options.skipDnsCheck) {
    let records: Array<{ address: string }>;
    try {
      records = await dns.lookup(parsed.hostname, { all: true, verbatim: true });
    } catch (err) {
      throw new UpstreamSecurityError(
        `DNS resolution failed for '${parsed.hostname}': ${err instanceof Error ? err.message : String(err)}`,
        "DNS_LOOKUP_FAILED"
      );
    }
    if (records.length === 0 || records.some((r) => isBlockedIpAddress(r.address))) {
      throw new UpstreamSecurityError(
        `Blocked SSRF target IP resolved for '${parsed.hostname}'`,
        "SSRF_BLOCKED_IP"
      );
    }
  }

  const maxBytes = options.maxResponseBytes ?? 1_048_576;
  const timeoutMs = options.timeoutMs ?? 15_000;
  const fetchFn = options.fetchImpl ?? fetch;

  const headers: Record<string, string> = {
    "User-Agent": "@jayrabari/context-gateway/0.3.0",
    ...(options.headers ?? {}),
  };

  const res = await fetchFn(parsed.toString(), {
    method: options.method ?? "GET",
    headers,
    body: options.body,
    redirect: "error",
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (res.status >= 300 && res.status < 400) {
    throw new UpstreamSecurityError("HTTP redirects are blocked for upstream requests", "REDIRECT_BLOCKED");
  }

  // Stream response with strict byte cap (do not trust Content-Length alone)
  let text = "";
  if (res.body) {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel().catch(() => {});
            throw new UpstreamSecurityError(
              `Upstream response exceeded byte cap (${maxBytes} bytes)`,
              "RESPONSE_TOO_LARGE"
            );
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    text = new TextDecoder("utf-8", { fatal: false }).decode(merged);
  } else {
    text = await res.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new UpstreamSecurityError(
        `Upstream response exceeded byte cap (${maxBytes} bytes)`,
        "RESPONSE_TOO_LARGE"
      );
    }
  }

  return {
    status: res.status,
    ok: res.ok,
    headers: res.headers,
    text,
    json<T = unknown>(): T {
      return JSON.parse(text) as T;
    },
  };
}

/**
 * Builds a Basic or Bearer Authorization header safely.
 * If token contains ":" (e.g. "email:api_token" or "agent@co.com/token:api_token"),
 * encodes as Basic Auth; otherwise sends as Bearer token.
 */
export function buildBasicOrBearerAuth(token: string): string {
  const trimmed = token.trim();
  if (trimmed.startsWith("Basic ") || trimmed.startsWith("Bearer ")) {
    return trimmed;
  }
  if (trimmed.includes(":")) {
    return `Basic ${Buffer.from(trimmed, "utf8").toString("base64")}`;
  }
  return `Bearer ${trimmed}`;
}
