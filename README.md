# @jayrabari/context-gateway

A local-only, security-first **Folder-Scoped MCP Context Gateway** (v0.3.0) that sits between your AI coding agents (Cursor, Claude Code, Zed, etc.) and **17 upstream service integrations** across **29 scope kinds** with zero extra npm dependencies.

Instead of handing coding agents raw upstream tools (dozens of tools per service, massive schema bloat, cross-project bleed, and unguarded write access), `context-gateway` immutably binds each coding session to its active project folder, exposes only the exact conversations, issues, PRs, docs, calendars, or incidents mapped to that folder, sanitizes prompt-injection payloads deterministically, and enforces granular **Read Only**, **Draft Only**, and **Write Gated (Human Approval)** access policies.

## Supported Integrations (17 Providers, 29 Scope Kinds)

Run `context-gateway providers --pretty` at any time to inspect the full capability matrix, endpoint templates, minimal OAuth/token scopes, and scope ID formats.

| Category | Providers | Scope Kinds | Capabilities |
| :--- | :--- | :--- | :--- |
| **Email & Chat** | `gmail_mcp`, `gmail_direct`, `workiq_teams_mcp`, `graph_teams_direct`, `slack_rest`, `discord_rest` | `gmail_thread`, `gmail_label`, `teams_chat`, `teams_channel`, `slack_channel`, `slack_thread`, `discord_channel`, `discord_thread` | Read, Draft (Gmail only), Write Gated |
| **Trackers & Code** | `linear_graphql`, `github_rest`, `jira_rest` | `linear_project`, `linear_issue`, `github_repo_issues`, `github_issue`, `github_pr`, `jira_project`, `jira_issue` | Read, Write Gated (comments) |
| **Docs & Wikis** | `notion_rest`, `confluence_rest`, `google_drive_rest` | `notion_page`, `notion_database`, `confluence_space`, `confluence_page`, `gdrive_folder`, `gdrive_doc` | Read, Write Gated (comments; Drive read-only) |
| **Calendar & Incidents** | `google_calendar_rest`, `sentry_rest`, `pagerduty_rest`, `zendesk_rest` | `gcal_calendar`, `gcal_event_series`, `sentry_project`, `sentry_issue`, `pagerduty_service`, `pagerduty_incident`, `zendesk_view`, `zendesk_ticket` | Read (Calendar, Sentry read-only; PagerDuty notes; Zendesk internal notes only) |
| **Demo Sandbox** | `mock_mcp` | All core demo scopes (`gmail_thread`, `teams_channel`, `slack_channel`, `linear_issue`, `github_pr`, `notion_page`, `sentry_issue`, `zendesk_ticket`) | Read, Draft, Write Gated |

## Security Guarantees

1. **Zero Open Ports in MCP Mode (`mcp`)**: Runs strictly over stdio JSON-RPC with pure stdout (all logs go to stderr). No HTTP server runs during coding sessions.
2. **Opaque Downstream Tool Surface**:
   - Read-only and unmapped workspaces expose **only 3 read-only tools**: `list_project_context`, `read_project_context`, and `get_recent_context_updates`.
   - Zero `folder_path`, `workspace`, `account_id`, or `search_query` parameters are accepted from the agent.
   - `draft_only` workspaces additionally expose `create_project_draft` (only on providers that support drafts, never sends messages).
   - `write_gated` workspaces additionally expose `queue_project_reply` (queues a SHA-256 hashed pending action for human approval in the local UI; agents can never send directly).
3. **Granular Policy Lattice & Provider Capability Guardrails**:
   - Effective access mode per mapped scope is `min(workspace.max_access_mode, mapping.access_mode)` across `read_only < draft_only < write_gated`, intersected with each provider's hard capability matrix.
   - Enforces recipient domain allowlists, per-mapping recipient allowlists, external-recipient blocks, body byte caps, and sliding-window daily rate limits.
   - Provider-specific safety locks: Discord forces `allowed_mentions: { parse: [] }`, Zendesk hardcodes `public: false` internal notes and escapes Liquid `{{` tags, PagerDuty only posts incident notes (never triggers/resolves), Confluence escapes HTML in comments, Google Drive refuses binary MIME inline dumps, and Sentry/Google Calendar are strictly read-only.
   - Tracks session external taint: if the agent reads untrusted external messages before queueing a reply, the approval queue highlights an explicit external-taint warning.
4. **Centralized SSRF & Network Hardening (`safeUpstreamFetch`)**:
   - Every direct REST/GraphQL call enforces HTTPS-only, port 443, zero embedded URL credentials, anchored per-provider hostname allowlist regexes, DNS resolution IP blocking (loopback, RFC1918, CGNAT, link-local, `169.254.169.254`, IPv6 ULA/link-local, IPv4-mapped `::ffff:*`), `redirect: "error"`, strict `AbortSignal.timeout`, and streaming byte caps.
   - All `externalId` values are validated against strict per-scope regexes before any URL or GraphQL variable is constructed.
5. **Uniform Fail-Closed Isolation**:
   - Every `context_id` is a random UUID enforced with `WHERE mapping_id = ? AND workspace_id = ? AND enabled = 1`.
   - Unmapped workspaces always return `UNMAPPED_WORKSPACE`. Unknown or cross-workspace IDs return identical `RESOURCE_NOT_FOUND`.
   - Canonical path resolution rejects traversal (`..`), dangling symlinks, Windows `\\?\` prefixes, and refuses to open `gateway.db` inside the active workspace or any `.git` directory.
6. **Deterministic Prompt-Injection Sanitization**:
   - Parser-based (`htmlparser2`) stripping of hidden CSS (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, white-on-white, off-screen positioning), `<script>`/`<style>`, HTML comments, and invisible Unicode/BiDi control characters with artifact counters.
   - Quoted-reply deduplication, internal/external sender trust tagging, and fresh randomized spotlighting fences (`<<<UNTRUSTED_CONTEXT_DATA_<hex>>>>`) applied on every response (including cache hits).
7. **Upstream Hardening, Keychain Secrets & Hardened Pure-Black UI**:
   - SHA-256 schema pinning (`accounts.pinned_schema_hash`) fails closed with `deny_schema_drift` on upstream MCP tool rug-pulls.
   - OAuth tokens, PATs, and optional L2 AES-256-GCM SQLite cache keys live strictly in OS Keychain via `@napi-rs/keyring`.
   - Metadata-only append-only `audit_logs` protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers (zero raw message bodies stored).
   - Ephemeral Mapping UI (`127.0.0.1:0`) uses a pure `#000000` black canvas with vibrant secondary accents, single-use 256-bit URL fragment token exchanged for an `HttpOnly; SameSite=Strict` cookie, `Host`/`Origin`/`Sec-Fetch-Site` enforcement, strict `Content-Security-Policy: default-src 'self'` with zero `innerHTML`, and auto-exit on idle timeout or **Save & Shut Down**.

## Requirements

- Node.js `>= 24.12.0` (uses built-in `node:sqlite`)

## Quick Start

```bash
npm install
npm run build
```

### 1. Inspect All 17 Providers from the CLI

```bash
context-gateway providers --pretty
```

### 2. Launch the Ephemeral Mapping UI

```bash
npx @jayrabari/context-gateway ui --workspace /path/to/your/repo
```

In the local browser UI (`127.0.0.1`), you can:
- Click **Load Demo Sandbox** to immediately test Gmail, Teams, Slack, Linear, GitHub, Notion, Sentry, and Zendesk demo scopes, prompt-injection sanitization preview, and write approvals without needing live credentials.
- Connect any of the **17 providers** via the grouped provider selector with auto-filled endpoint templates, auth hints, live capability badges (`READ`, `DRAFT`, `WRITE GATED`), and dynamic scope pickers.
- Register project folders, set folder access ceilings (`Read Only`, `Draft Only`, `Write Gated`), and configure allowed recipient domains.
- Use **1-Click Search & Map** to discover and bind scopes across MCP and direct REST/GraphQL providers without ever exposing search tools to AI agents.
- Click **Preview Agent View** to inspect the exact sanitized, spotlighted text and token estimate an agent will receive.
- Review and approve or reject queued writes in the **Write Approvals** tab, copy ready-to-paste IDE configs in **IDE Config**, and inspect metadata-only **Audit Log** events.
- Click **Save & Shut Down** when finished so zero local ports remain open.

### 3. Generate IDE Configuration

```bash
context-gateway config --client cursor --workspace /path/to/your/repo
context-gateway config --client claude-code --workspace /path/to/your/repo
context-gateway config --client zed --workspace /path/to/your/repo
```

### 4. Run Headless MCP Server (Invoked by Your IDE)

```bash
context-gateway mcp --workspace /path/to/your/repo
```

### 5. Health Diagnostics & Audit Inspection

```bash
context-gateway doctor --pretty
context-gateway audit --limit 25 --pretty
```

## Threat Model Note: Same-User Bash Boundary

An MCP server cannot sandbox a host coding agent's own local bash tool. If an agent has unrestricted shell access as the same OS user, it could read local config files directly outside MCP. For strict containment against prompt-injected agents, run your coding agent inside an OS sandbox or container (Docker, macOS Seatbelt, or Linux bubblewrap) isolated from `~/.config/context-gateway` and OS Keychain while running `context-gateway mcp` on the host side over stdio.

## Development & Verification

```bash
npm run typecheck
npm run build
npm test
```

The test suite covers 5 security gates (35 tests across 8 files): path traversal, symlink escape, in-repo DB rejection, cross-workspace ID isolation, schema rug-pull detection, HTML/CSS/Unicode sanitization, pure JSON-RPC stdout, ephemeral UI CSRF/Host/cookie hardening, L2 AES-256-GCM AAD/tamper resistance, granular read/draft/write-gated policy and approval execution, SSRF/IP-blocking defenses, SQLite Migration v3, and all 14 direct REST/GraphQL provider adapters.

## License

MIT
