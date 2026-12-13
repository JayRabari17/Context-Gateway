# `@jayrabari/context-gateway`

A security-first, **folder-scoped context gateway** sitting strictly between AI coding agents and upstream communication providers (Google Gmail MCP and Microsoft Work IQ / Teams MCP).

## Key Guarantees

- **Strict Read-Only Surface:** Downstream MCP exposes only `list_project_context`, `read_project_context`, and `get_recent_context_updates` using opaque `context_id` UUIDs-zero write/send/reply/delete tools and zero path/account/search parameters.
- **Exclusive Upstream Isolation:** Upstream Gmail/Work IQ servers are never registered directly with the coding agent. All upstream calls pass code-level tool/path allowlists and SHA-256 schema-hash pinning (`deny_schema_drift` on mismatch).
- **OS Keychain & Out-of-Repo Storage:** OAuth tokens and optional AES-256-GCM L2 cache keys live strictly in the OS keychain (`@napi-rs/keyring`), never in repo files. Metadata lives in `gateway.db` (`node:sqlite` WAL mode) outside git repositories.
- **Prompt Injection Defense:** `htmlparser2`-based HTML/CSS sanitizer strips `<script>`, `<style>`, comments, invisible CSS (`display:none`, `opacity:0`, `font-size:0`, white-on-white), zero-width/bidi Unicode, deduplicates quoted reply chains, tags internal vs. external senders, and wraps payloads in randomized spotlighting boundaries.
- **Zero-Daemon Ephemeral Mapping UI:** `context-gateway ui` binds strictly to `127.0.0.1:0` with a 256-bit single-use bootstrap token, `HttpOnly; SameSite=Strict` cookie, `Host`/`Origin` DNS-rebinding & CSRF checks, `CSP: default-src 'self'`, and idle auto-shutdown.

## Quick Start

```bash
# 1. Launch the ephemeral local Mapping UI to connect Gmail / Teams and pin folders
context-gateway ui

# 2. Verify storage, keychain, Node LTS baseline, and schema pins
context-gateway doctor

# 3. Inspect metadata-only audit logs
context-gateway audit --limit 25
```

### Register in Zed / Claude Code / Cursor

Configure your coding agent to spawn `context-gateway mcp` over stdio (never register upstream Gmail/Work IQ directly):

```json
{
  "context_servers": {
    "context-gateway": {
      "command": "context-gateway",
      "args": ["mcp", "--workspace", "${ZED_WORKTREE_ROOT}"]
    }
  }
}
```

> **Note on Bash-Capable Agents:** See [docs/sandbox-recipes.md](docs/sandbox-recipes.md) for OS-level containment (Seatbelt, `bubblewrap`, Docker/DevContainer) to prevent a prompt-injected agent with shell access from reading host user-data directories directly.

## Workspace and privacy

This is an independent source repository. The Portfolio workspace Git root uses the history and remote that were previously in `JA/`. It excludes this source folder. Commit code and implementation decisions here.

The workspace keeps durable documentation in `../project-context/context-gateway/`. Update that copy when a security or architecture decision changes.

Never copy `.env` files, OAuth tokens, API keys, `gateway.db`, or user context data into the workspace repository. Use placeholder values in examples.
