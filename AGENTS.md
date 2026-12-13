# Context Gateway Agent Rules

## Runtime and package

- Use Node.js `>= 24.12.0`.
- Keep the package private during v1 development.

## Security decisions

- Expose only `list_project_context`, `read_project_context`, and `get_recent_context_updates` to downstream MCP clients.
- Keep the downstream surface read-only. Do not add send, write, delete, or `fetch` CLI tools.
- Never register upstream Gmail or Work IQ MCP servers directly with coding agents.
- Pin upstream schemas with SHA-256 hashes and deny schema drift.
- Store OAuth tokens and encryption keys in the OS keychain.
- Store `gateway.db` outside workspaces and `.git` directories.
- Use `htmlparser2` for HTML and CSS sanitization. Do not strip markup with regular expressions.
- Keep MCP stdout limited to JSON-RPC messages.
- Bind the mapping UI to `127.0.0.1` on an ephemeral port. Use the single-use bootstrap token and request checks described in `PLAN.md`.

## Workspace and Git

- This folder is an independent source repository. Commit code changes here.
- The Portfolio workspace Git root uses JA's history and remote. It excludes this source folder.
- Keep durable documentation in sync with `../project-context/context-gateway/`.
- Never copy `.env` files, OAuth tokens, API keys, `gateway.db`, or user context data into the workspace repository. Use placeholders in examples.
