import crypto from "node:crypto";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import type { GatewayDatabase } from "../storage/db.js";
import type { SecretStore } from "../storage/secrets.js";
import { GatewayProviderRegistry } from "../upstream/registry.js";
import { handleApiRoute, readJsonBody, sendJson, type UiRouteContext } from "./routes.js";
import { AUTH_HTML, AUTH_JS, APP_JS, INDEX_HTML, STYLES_CSS } from "./web/assets.js";

const SESSION_COOKIE_NAME = "cg_session";

const STRICT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'self'",
].join("; ");

function constantTimeEquals(a: string, b: string): boolean {
  const hashA = crypto.createHash("sha256").update(a, "utf8").digest();
  const hashB = crypto.createHash("sha256").update(b, "utf8").digest();
  return crypto.timingSafeEqual(hashA, hashB) && a.length === b.length;
}

function parseCookies(header: string | undefined): Map<string, string> {
  const cookies = new Map<string, string>();
  if (!header) return cookies;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key) cookies.set(key, val);
  }
  return cookies;
}

function applySecurityHeaders(res: ServerResponse): void {
  res.setHeader("Content-Security-Policy", STRICT_CSP);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
}

function sendStatic(
  res: ServerResponse,
  status: number,
  contentType: string,
  body: string
): void {
  res.statusCode = status;
  res.setHeader("Content-Type", contentType);
  res.end(body);
}

export interface EphemeralUiServerOptions {
  gatewayDb: GatewayDatabase;
  secretStore: SecretStore;
  idleTimeoutMs?: number;
  maxSessionLifetimeMs?: number;
  initialWorkspacePath?: string;
  upstreamTransportFactory?: UiRouteContext["upstreamTransportFactory"];
  onClosed?: () => void;
}

export interface EphemeralUiServerHandle {
  port: number;
  origin: string;
  authUrl: string;
  bootstrapToken: string;
  close: () => Promise<void>;
}

/**
 * Ephemeral hardened Mapping UI server bound strictly to 127.0.0.1:0 with:
 * - 256-bit cryptographic bootstrap token exchanged once for an HttpOnly SameSite=Strict cookie
 * - Strict Host + Origin + Sec-Fetch-Site DNS-rebinding & CSRF checks (403 Forbidden on mismatch)
 * - Strict CSP (default-src 'self', zero inline scripts)
 * - Automatic idle watchdog + absolute session lifetime cap + clean Save & Shut Down
 */
export async function startEphemeralUiServer(
  options: EphemeralUiServerOptions
): Promise<EphemeralUiServerHandle> {
  let activeBootstrapToken: string | null = crypto.randomBytes(32).toString("hex");
  const initialBootstrapToken = activeBootstrapToken;
  const sessionToken = crypto.randomBytes(32).toString("hex");
  const idleTimeoutMs = options.idleTimeoutMs ?? 5 * 60 * 1000;
  const maxSessionLifetimeMs = options.maxSessionLifetimeMs ?? 30 * 60 * 1000;

  const providerRegistry = new GatewayProviderRegistry(options.secretStore, "ui");

  let actualPort = 0;
  let expectedHost = "";
  let expectedOrigin = "";
  let closed = false;
  let idleTimer: NodeJS.Timeout | null = null;
  let maxLifetimeTimer: NodeJS.Timeout | null = null;

  let server: http.Server;

  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
    if (maxLifetimeTimer) {
      clearTimeout(maxLifetimeTimer);
      maxLifetimeTimer = null;
    }
    await providerRegistry.close().catch(() => {});
    await new Promise<void>((resolve) => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    });
    options.onClosed?.();
  };

  const resetIdleTimer = () => {
    if (idleTimeoutMs <= 0 || closed) return;
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      void close();
    }, idleTimeoutMs);
    idleTimer.unref?.();
  };

  const handleRequest = async (req: IncomingMessage, res: ServerResponse) => {
    applySecurityHeaders(res);

    // 1. Strict Host header check (DNS rebinding protection)
    const hostHeader = req.headers.host;
    if (!hostHeader || hostHeader !== expectedHost) {
      sendJson(res, 403, { error: "Forbidden: invalid Host header" });
      return;
    }

    const method = req.method ?? "GET";
    const url = new URL(req.url ?? "/", expectedOrigin);

    // 2. Strict Origin + Sec-Fetch-Site check on mutating requests (CSRF protection)
    if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
      const originHeader = req.headers.origin;
      if (!originHeader || originHeader !== expectedOrigin) {
        sendJson(res, 403, { error: "Forbidden: invalid Origin header" });
        return;
      }
      const secFetchSite = req.headers["sec-fetch-site"];
      if (typeof secFetchSite === "string" && secFetchSite !== "same-origin" && secFetchSite !== "none") {
        sendJson(res, 403, { error: "Forbidden: cross-site request blocked" });
        return;
      }
    }

    // 3. Public bootstrap & static assets
    if (method === "GET" && url.pathname === "/auth") {
      sendStatic(res, 200, "text/html; charset=utf-8", AUTH_HTML);
      return;
    }
    if (method === "GET" && url.pathname === "/auth.js") {
      sendStatic(res, 200, "application/javascript; charset=utf-8", AUTH_JS);
      return;
    }
    if (method === "GET" && url.pathname === "/styles.css") {
      sendStatic(res, 200, "text/css; charset=utf-8", STYLES_CSS);
      return;
    }
    if (method === "GET" && url.pathname === "/app.js") {
      sendStatic(res, 200, "application/javascript; charset=utf-8", APP_JS);
      return;
    }

    // 4. Single-use bootstrap token -> HttpOnly SameSite=Strict session cookie
    if (method === "POST" && url.pathname === "/api/auth/exchange") {
      const body = (await readJsonBody(req)) as { token?: unknown };
      const provided = typeof body.token === "string" ? body.token : "";
      if (!activeBootstrapToken || !constantTimeEquals(provided, activeBootstrapToken)) {
        sendJson(res, 403, { error: "Invalid or already-consumed bootstrap token" });
        return;
      }
      activeBootstrapToken = null; // Single-use invalidation
      res.setHeader(
        "Set-Cookie",
        `${SESSION_COOKIE_NAME}=${sessionToken}; HttpOnly; SameSite=Strict; Path=/`
      );
      resetIdleTimer();
      sendJson(res, 200, { ok: true });
      return;
    }

    // 5. Require authenticated session cookie for SPA index and all other API endpoints
    const cookies = parseCookies(req.headers.cookie);
    const cookieVal = cookies.get(SESSION_COOKIE_NAME) ?? "";
    const authed = Boolean(cookieVal) && constantTimeEquals(cookieVal, sessionToken);

    if (!authed) {
      if (url.pathname.startsWith("/api/")) {
        sendJson(res, 401, { error: "Unauthorized" });
      } else {
        res.statusCode = 302;
        res.setHeader("Location", "/auth");
        res.end();
      }
      return;
    }

    resetIdleTimer();

    if (method === "GET" && url.pathname === "/") {
      sendStatic(res, 200, "text/html; charset=utf-8", INDEX_HTML);
      return;
    }

    if (url.pathname.startsWith("/api/")) {
      try {
        await handleApiRoute(req, res, url, {
          gatewayDb: options.gatewayDb,
          secretStore: options.secretStore,
          providerRegistry,
          initialWorkspacePath: options.initialWorkspacePath,
          idleTimeoutMs,
          upstreamTransportFactory: options.upstreamTransportFactory,
          onShutdownRequested: () => {
            void close();
          },
        });
      } catch (err) {
        sendJson(res, 400, {
          error: err instanceof Error ? err.message : "Bad request",
        });
      }
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  };

  server = http.createServer((req, res) => {
    void handleRequest(req, res).catch(() => {
      if (!res.headersSent) {
        sendJson(res, 500, { error: "Internal server error" });
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("Unexpected server address"));
        return;
      }
      actualPort = addr.port;
      expectedHost = `127.0.0.1:${actualPort}`;
      expectedOrigin = `http://${expectedHost}`;
      resolve();
    });
  });

  resetIdleTimer();
  if (maxSessionLifetimeMs > 0) {
    maxLifetimeTimer = setTimeout(() => {
      void close();
    }, maxSessionLifetimeMs);
    maxLifetimeTimer.unref?.();
  }

  return {
    port: actualPort,
    origin: expectedOrigin,
    authUrl: `${expectedOrigin}/auth#token=${initialBootstrapToken}`,
    bootstrapToken: initialBootstrapToken,
    close,
  };
}
