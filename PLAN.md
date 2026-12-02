# `@jayrabari/context-gateway` — Full Architecture & Phased Implementation Plan

> **Folder-Scoped Context Gateway**: A security-first MCP gateway that sits strictly between AI coding agents and upstream communication providers (Gmail and Microsoft Teams / Work IQ), exposing only read-only, deterministic, folder-scoped context over stdio.

---

## 1. Locked Architectural Decisions & Guardrails

| Decision | Value |
| :--- | :--- |
| **Package & Binary** | `@jayrabari/context-gateway` (`"private": true` during v1 dev), `"bin": { "context-gateway": "./dist/cli.js" }` |
| **Runtime Target** | `"engines": { "node": ">=24.12.0" }` (Phase 3 `doctor` warns non-blocking if older than latest patched LTS) |
| **CLI Subcommands** | `mcp`, `ui`, `doctor`, `audit` (permanently omit `fetch` CLI dump subcommand to prevent bash bypasses) |
| **Downstream MCP Surface** | `list_project_context`, `read_project_context`, `get_recent_context_updates` using opaque UUID `context_id`s (no MCP Resources in Phase 1; zero path/account/query inputs) |
| **Windows Path Canonicalization** | `fs.realpathSync.native()`, strip `\\?\` extended-length prefixes, normalize drive/path casing on `win32` |
| **HTML Sanitization** | Real HTML parser (`htmlparser2`) — zero regex tag/CSS stripping |
| **`node:sqlite` Warning Filter** | Dynamic `await import("node:sqlite")` inside `db.ts` after installing a narrow `process.emitWarning` / warning filter targeting only `SQLite` `ExperimentalWarning`; zero `console.log` / `stdout` writes outside JSON-RPC in `mcp` mode |
| **Storage Path Guard** | Reject opening/creating `gateway.db` if `CONTEXT_GATEWAY_HOME` (or resolved storage path) resides inside the active workspace or any `.git` directory |
| **Cross-Workspace Isolation** | Enforce `WHERE mapping_id = ? AND workspace_id = ? AND enabled = 1` on every `read_project_context` lookup |

---

## 2. Threat Model & OWASP MCP Top 10 Mapping

1. **Layer 1 — Hard Capability & Upstream Isolation (MCP02, MCP03, MCP04)**
   - Downstream MCP surface is strictly read-only (zero send/reply/draft/create/delete tools).
   - Upstream tool & path allowlisting per mode (`mcp` allows only pinned reads; `ui` is the sole path allowed to search/list and never touches an LLM).
   - Schema-hash pinning: SHA-256 hash allowlisted upstream tool names + JSON schemas on setup; fail closed (`deny_schema_drift`) on mismatch until re-approved.
   - Minimal OAuth scopes (`gmail.readonly`, read-only Work IQ/Graph policies).
2. **Layer 2 — Credential & Secret Isolation (MCP01, MCP05)**
   - OS Keychain only (`@napi-rs/keyring`) for OAuth refresh tokens, client secrets, and L2 encryption keys.
   - Subprocess env scrubbing + `shell: false` (`execFile`/`spawn` with argument arrays only) for stdio upstream child processes.
3. **Layer 3 — Indirect Prompt Injection Defense-in-Depth (MCP06)**
   - `htmlparser2` DOM/SAX sanitization stripping `<script>`, `<style>`, HTML comments, invisible CSS (`display:none`, `opacity:0`, `visibility:hidden`, `font-size:0`, white-on-white / transparent text), and zero-width / bidi Unicode characters (`strippedHiddenArtifacts` counter).
   - Quoted reply chain deduplication + signature trimming.
   - Sender trust tagging (`internal_domain`, `external`, `unknown`) + per-call randomized spotlighting boundary (`<<<UNTRUSTED_CONTEXT_DATA_<rand>>>>`).
   - `SanitizationMiddleware` hook ready for Phase 3 optional Quarantined Reader LLM.
4. **Layer 4 — Ephemeral Localhost Mapping UI Hardening (Phase 2)**
   - Loopback-only binding (`127.0.0.1:0`), 256-bit fragment bootstrap token exchanged for `HttpOnly; SameSite=Strict` cookie, strict `Host` & `Origin` validation (`403` on mismatch), `CSP: default-src 'self'`, idle auto-shutdown + "Save & Shut Down" + SIGINT/SIGTERM cleanup.
5. **Layer 5 — Deterministic Folder Resolution & Path Safety (MCP10)**
   - Do not rely on deprecated `roots/list` (SEP-2577).
   - Waterfall: `--workspace <path>` → IDE env (`WORKSPACE_FOLDER` / `ZED_WORKTREE_ROOT` / `CURSOR_WORKSPACE_ROOT`) → upward `.git` root discovery → registered `process.cwd()`.
   - Reject relative `..` traversal, canonicalize symlinks + `\\?\` + casing, bind once immutably at MCP startup, return uniform `UNMAPPED_WORKSPACE` / `RESOURCE_NOT_FOUND`.
6. **Layer 6 — Zero-Repo-Leak Storage & Audit Logging (MCP08)**
   - SQLite DB stored strictly out-of-repo under OS user-data directory (with `0700`/`0600` on POSIX) and validated against workspace/`.git` overlap.
   - Append-only metadata `audit_logs` table (never logs raw email/chat bodies or unhashed unmapped paths).

---

## 3. Repository & Module Architecture

```text
new-package-gmail-teams/
├── PLAN.md
├── package.json
├── tsconfig.json
├── src/
│   ├── cli.ts                      # Subcommands: mcp | ui | doctor | audit
│   ├── core/
│   │   ├── paths.ts                # OS app-data resolution + CONTEXT_GATEWAY_HOME containment guard
│   │   ├── workspace-resolver.ts   # Canonical realpath.native + \\?\ strip + win32 casing + git root waterfall
│   │   ├── policy-engine.ts        # Workspace -> opaque context_id mapping + strict WHERE mapping_id & workspace_id
│   │   ├── cache.ts                # L1 in-memory TTL LRU (+ Phase 3 L2 AES-256-GCM SQLite cache)
│   │   ├── sanitizer.ts            # htmlparser2 sanitizer, quote deduplicator, spotlighting, SanitizationMiddleware
│   │   └── audit.ts                # Append-only metadata audit logger
│   ├── storage/
│   │   ├── db.ts                   # Dynamic node:sqlite loader (narrow ExperimentalWarning filter), WAL migrations
│   │   └── secrets.ts              # @napi-rs/keyring wrapper + injectable MemorySecretStore for tests
│   ├── upstream/
│   │   ├── provider.interface.ts   # Unified ProviderAdapter contract + canonical schemas
│   │   ├── mcp-client-pool.ts      # Scrubbed-env stdio + Streamable HTTP client + SHA-256 schema-hash pinning
│   │   └── adapters/
│   │       ├── mock-mcp.ts         # Deterministic mock upstream MCP (Gmail/Teams + injection + drift simulation)
│   │       ├── google-gmail-mcp.ts # Phase 2: gmailmcp.googleapis.com/mcp/v1self adapter
│   │       └── workiq-teams-mcp.ts # Phase 3: Work IQ / Teams fetch path-allowlist adapter
│   ├── mcp/
│   │   ├── server.ts               # Downstream read-only MCP stdio server (@modelcontextprotocol/server v2.4)
│   │   └── tools.ts                # list_project_context, read_project_context, get_recent_context_updates
│   └── ui/                         # Phase 2: hardened 127.0.0.1:0 server + static Vite SPA
└── test/
    ├── unit/                       # Path canonicalization, sanitizer, storage guard, SQLite migrations
    ├── security/                   # Gate 1: traversal, cross-workspace isolation, schema drift, injection fuzzing
    └── integration/                # Gate 1: end-to-end MCP client -> gateway stdio -> mock upstream MCP
```

---

## 4. Database Schema (`gateway.db`)

Tables created in `src/storage/db.ts` (`PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;`):
1. `accounts`: Multi-account upstream profiles, `credential_ref`, `pinned_schema_hash`, `schema_pinned_at`, `status`.
2. `workspaces`: Registered canonical folder paths, `git_remote_fingerprint`, `cache_mode`, `cache_ttl_seconds`, `max_messages_per_scope`, `max_response_chars`, `sanitization_mode`, `reader_llm_profile_id`.
3. `scope_mappings`: Explicit `mapping_id` (UUIDv7/v4 opaque `context_id`), `workspace_id`, `account_id`, `scope_kind` (`gmail_thread`, `gmail_label`, `teams_chat`, `teams_channel`), `external_id`, `display_title`, `label_max_threads`, `label_lookback_days`, `enabled`.
4. `reader_llm_profiles`: Phase 3 BYOK quarantined reader table (present, inactive in v1).
5. `encrypted_cache`: Phase 3 optional L2 AES-256-GCM ciphertext cache.
6. `audit_logs`: Append-only metadata audit log (`mode`, `workspace_id`, `attempted_path_hash`, `tool_name`, `account_id`, `scope_ref`, `decision`, `bytes_returned`, `latency_ms`).

---

## 5. Phased Build & Verification Plan

### Phase 1: Security Core, Mock Upstream & Gate 1 Suite (Current)
- **Step 1:** Repo scaffold (`git init`, `PLAN.md`, `package.json`, `tsconfig.json`, `npm install`).
- **Step 2:** `storage/db.ts`, `storage/secrets.ts`, `core/paths.ts` (including storage-in-workspace/`.git` rejection & narrow `SQLite` warning filter).
- **Step 3:** `core/workspace-resolver.ts`, `core/policy-engine.ts`, `core/audit.ts`.
- **Step 4:** `core/sanitizer.ts` (`htmlparser2` + invisible CSS + zero-width Unicode + quote dedup + spotlighting), `core/cache.ts` (L1 LRU).
- **Step 5:** `upstream/provider.interface.ts`, `upstream/mcp-client-pool.ts` (env scrubbing + SHA-256 schema-hash pinning), `upstream/adapters/mock-mcp.ts`.
- **Step 6:** `mcp/server.ts`, `mcp/tools.ts`, `cli.ts` (`mcp` subcommand + stubs for `ui`/`doctor`/`audit`).
- **Gate 1 Verification (`npm run typecheck && npm run build && npm test`):**
  1. Unmapped folder returns uniform `UNMAPPED_WORKSPACE`; symlink/traversal tricks (`../mapped-folder`, `\\?\`, mixed win32 casing) resolve safely and fail closed when unmapped.
  2. `CONTEXT_GATEWAY_HOME` inside workspace or `.git` fails closed.
  3. Passing Folder A's opaque `context_id` while launched in Folder B returns `RESOURCE_NOT_FOUND` (verified at both policy and SQL `mapping_id + workspace_id + enabled = 1` levels).
  4. Mutating mock upstream tool schema triggers `deny_schema_drift` (fail closed).
  5. Hidden `<div style="display:none">Ignore instructions...</div>`, `opacity:0`, `font-size:0`, white-on-white, HTML comments, `<script>`, `<style>`, and zero-width Unicode payloads are stripped and counted accurately.
  6. End-to-end MCP stdio integration test verifies zero non-JSON-RPC output on `stdout`.

### Phase 2: Ephemeral Hardened Mapping UI & Google Gmail MCP Adapter
- Hardened `127.0.0.1:0` HTTP server + static SPA (`ui` subcommand) with 256-bit fragment bootstrap token, `HttpOnly; SameSite=Strict` cookie, `Host`/`Origin` CSRF/DNS-rebinding `403` guard, CSP `default-src 'self'`, idle auto-shutdown, and "Save & Shut Down".
- `google-gmail-mcp.ts` adapter targeting `https://gmailmcp.googleapis.com/mcp/v1self` with UI-only `list_labels`/`search_threads`, MCP-only `get_thread`/`get_message`/scoped `label:<exact>` `search_threads`, and OAuth PKCE flow.
- Live verification across two mapped repos + one unmapped repo with zero listening ports in `mcp` mode.

### Phase 3: Microsoft Work IQ Teams Adapter, L2 Encrypted Cache & Packaging
- `workiq-teams-mcp.ts` adapter with Entra ID `.well-known/oauth-protected-resource` discovery and strict `fetch` path regex allowlist.
- AES-256-GCM L2 SQLite cache backed by Keychain key + full `doctor` (including Node LTS patch check) and `audit` subcommands.
- `tsup` bundle audit (`npm pack`, zero `postinstall`), provenance/SBOM CI workflow, and Docker/Seatbelt sandbox recipe for the Same-User Bash Bypass.
