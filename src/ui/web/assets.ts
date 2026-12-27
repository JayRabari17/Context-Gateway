/**
 * Self-contained static assets for the ephemeral 127.0.0.1 Mapping UI.
 * Served with strict CSP (`default-src 'self'`), zero inline scripts, zero innerHTML,
 * and zero external CDN requests.
 */

export const AUTH_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Context Gateway - Authenticating</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body class="auth-body">
  <main class="auth-card">
    <h1>Context Gateway</h1>
    <p id="auth-status">Exchanging single-use local session token...</p>
  </main>
  <script src="/auth.js"></script>
</body>
</html>`;

export const AUTH_JS = `(async function () {
  const statusEl = document.getElementById("auth-status");
  try {
    const hash = window.location.hash || "";
    const match = /token=([a-f0-9]+)/i.exec(hash);
    if (!match || !match[1]) {
      statusEl.textContent = "Missing bootstrap token. Please launch via 'context-gateway ui'.";
      return;
    }
    const token = match[1];
    // Immediately scrub token from URL bar / browser history
    window.history.replaceState(null, "", "/auth");
    const res = await fetch("/api/auth/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      statusEl.textContent = err.error || "Bootstrap token invalid or already used.";
      return;
    }
    window.location.replace("/");
  } catch (e) {
    statusEl.textContent = "Failed to initialize local session.";
  }
})();`;

export const INDEX_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Context Gateway - Folder-Scoped Mapping UI</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <header class="topbar">
    <div class="brand-block">
      <div class="brand-row">
        <span class="brand-mark" aria-hidden="true">CG</span>
        <h1>Context Gateway</h1>
        <span class="pill pill-safe"><span class="live-dot" aria-hidden="true"></span>127.0.0.1 Ephemeral</span>
        <span class="pill pill-muted">Zero Ports in MCP Mode</span>
      </div>
      <p class="subtitle">Folder-scoped context gateway across 17 services with granular Read / Draft / Write-Gated policies</p>
    </div>
    <div class="topbar-actions">
      <button id="demo-btn" class="btn btn-secondary" type="button">Load Demo Sandbox</button>
      <button id="shutdown-btn" class="btn btn-danger" type="button">Save &amp; Shut Down</button>
    </div>
  </header>

  <nav class="tabbar" role="tablist">
    <button class="tab active" data-tab="workspaces" type="button">Workspaces &amp; Scopes</button>
    <button class="tab" data-tab="accounts" type="button">Accounts &amp; Pins</button>
    <button class="tab" data-tab="approvals" type="button">Write Approvals <span id="approvals-badge" class="badge hidden">0</span></button>
    <button class="tab" data-tab="ide" type="button">IDE Config</button>
    <button class="tab" data-tab="audit" type="button">Audit Log</button>
  </nav>

  <main class="container">
    <div id="toast" class="toast hidden" role="status"></div>

    <!-- TAB 1: Workspaces & Scopes -->
    <section id="tab-workspaces" class="tab-panel active">
      <div class="split-layout">
        <div class="sidebar-col">
          <div class="card">
            <h2>Project Folders</h2>
            <div id="workspaces-list" class="list"></div>
          </div>

          <div class="card">
            <h3>Register New Folder</h3>
            <form id="workspace-form" class="form-stack">
              <label class="field-label">Folder Path
                <input name="canonicalPath" id="ws-path-input" placeholder="/path/to/your/repo" required />
              </label>
              <label class="field-label">Display Label
                <input name="label" placeholder="ACME Payments API" required />
              </label>
              <div class="form-row-2">
                <label class="field-label">Folder Access Ceiling
                  <select name="maxAccessMode">
                    <option value="read_only">Read Only (Safest)</option>
                    <option value="draft_only">Draft Only</option>
                    <option value="write_gated">Write Gated (Human Approval)</option>
                  </select>
                </label>
                <label class="field-label">Cache Mode
                  <select name="cacheMode">
                    <option value="memory">Memory (L1 TTL)</option>
                    <option value="encrypted_disk">Encrypted SQLite (L2)</option>
                    <option value="none">Live Only (None)</option>
                  </select>
                </label>
              </div>
              <label class="field-label">Allowed Recipient Domains (comma-separated)
                <input name="allowedRecipientDomains" placeholder="internal.dev, company.com" />
              </label>
              <button class="btn btn-primary" type="submit">Register Project Folder</button>
            </form>
          </div>
        </div>

        <div class="main-col">
          <div id="selected-workspace-empty" class="card empty-state">
            <h2>Select or Register a Project Folder</h2>
            <p class="hint">Choose a folder on the left, or click <strong>Load Demo Sandbox</strong> in the top bar to test Gmail threads, Teams chats, Teams channels, prompt-injection sanitization preview, and write approvals immediately.</p>
          </div>

          <div id="selected-workspace-detail" class="hidden">
            <div class="card">
              <div class="card-header-row">
                <div>
                  <h2 id="ws-detail-title">Workspace</h2>
                  <p id="ws-detail-path" class="mono-path"></p>
                </div>
                <span id="ws-detail-ceiling-badge" class="pill">read_only</span>
              </div>

              <form id="ws-policy-form" class="policy-bar">
                <label class="field-label">Max Access Mode
                  <select id="ws-policy-mode" name="maxAccessMode">
                    <option value="read_only">Read Only</option>
                    <option value="draft_only">Draft Only</option>
                    <option value="write_gated">Write Gated (Approval Queue)</option>
                  </select>
                </label>
                <label class="field-label">Allowed Domains
                  <input id="ws-policy-domains" name="allowedRecipientDomains" placeholder="internal.dev" />
                </label>
                <label class="field-label">Cache
                  <select id="ws-policy-cache" name="cacheMode">
                    <option value="memory">Memory</option>
                    <option value="encrypted_disk">Encrypted Disk</option>
                    <option value="none">None</option>
                  </select>
                </label>
                <label class="checkbox-label">
                  <input id="ws-policy-external" name="allowExternalRecipients" type="checkbox" />
                  Allow external recipients
                </label>
                <button class="btn btn-primary" type="submit">Save Folder Policy</button>
              </form>
            </div>

            <div class="card">
              <h3>1-Click Search &amp; Map Conversations</h3>
              <p class="hint">Search connected Gmail or Teams accounts right here in the local UI. Agents never get search access.</p>
              <form id="search-upstream-form" class="search-bar">
                <select id="search-account-select" required></select>
                <input id="search-query-input" placeholder="Filter by keyword, label, or channel (optional)..." />
                <select id="search-default-mode">
                  <option value="read_only">Map as Read Only</option>
                  <option value="draft_only">Map as Draft Only</option>
                  <option value="write_gated">Map as Write Gated</option>
                </select>
                <button class="btn btn-primary" type="submit">Search Conversations</button>
              </form>
              <div id="search-results-list" class="list"></div>
            </div>

            <div class="card">
              <div class="card-header-row">
                <h3>Mapped Scopes for This Folder</h3>
                <span id="ws-mappings-count" class="pill pill-muted">0 scopes</span>
              </div>
              <div id="mappings-list" class="list"></div>

              <details class="manual-details">
                <summary>Add Scope Manually by ID</summary>
                <form id="mapping-form" class="form-grid">
                  <select name="accountId" id="mapping-account-select" required></select>
                  <select name="scopeKind" id="mapping-scope-kind-select">
                    <option value="gmail_thread">Gmail Thread</option>
                    <option value="gmail_label">Gmail Label</option>
                    <option value="teams_chat">Teams Chat</option>
                    <option value="teams_channel">Teams Channel</option>
                  </select>
                  <input name="externalId" id="mapping-external-id-input" placeholder="External ID" required />
                  <input name="displayTitle" placeholder="Display Title" required />
                  <select name="accessMode">
                    <option value="read_only">Read Only</option>
                    <option value="draft_only">Draft Only</option>
                    <option value="write_gated">Write Gated</option>
                  </select>
                  <input name="allowedRecipients" placeholder="Allowed emails (comma-separated, optional)" />
                  <button class="btn btn-secondary" type="submit">Bind Manual Scope</button>
                </form>
              </details>
            </div>

            <div id="preview-card" class="card hidden">
              <div class="card-header-row">
                <div>
                  <h3 id="preview-title">Sanitized Agent Context Preview</h3>
                  <div id="preview-stats" class="stats-row"></div>
                </div>
                <button id="preview-close-btn" class="btn btn-secondary" type="button">Close Preview</button>
              </div>
              <pre id="preview-body" class="code-box"></pre>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- TAB 2: Accounts & Schema Pins -->
    <section id="tab-accounts" class="tab-panel">
      <div class="card">
        <h2>Connected Upstream Accounts</h2>
        <p class="hint">Tokens are stored exclusively in your OS Keychain. Pin each account's SHA-256 tool schema hash to block upstream rug-pull attacks.</p>
        <form id="account-form" class="form-grid">
          <input name="accountId" placeholder="Account slug (e.g. gmail:work, teams:corp)" required />
          <input name="displayName" placeholder="Display name" required />
          <select id="account-provider-select" name="providerType">
            <option value="gmail_mcp">Google Gmail MCP</option>
            <option value="workiq_teams_mcp">Microsoft Work IQ / Teams MCP</option>
            <option value="mock_mcp">Offline Demo / Mock MCP</option>
          </select>
          <select id="account-transport-select" name="transportType">
            <option value="streamable_http">Streamable HTTP</option>
            <option value="stdio">Local Stdio MCP</option>
          </select>
          <input id="account-endpoint-input" name="endpointOrCmd" value="https://gmailmcp.googleapis.com/mcp/v1self" required />
          <input id="account-token-input" name="accessToken" type="password" placeholder="OAuth Bearer Token (stored in OS Keychain)" />
          <button class="btn btn-primary" type="submit">Save Account</button>
        </form>
        <div id="provider-meta-bar" class="stats-row" style="margin-bottom: 0.9rem;"></div>
        <div id="accounts-list" class="list"></div>
      </div>
    </section>

    <!-- TAB 3: Write Approval Queue -->
    <section id="tab-approvals" class="tab-panel">
      <div class="card">
        <h2>Pending Write Approvals</h2>
        <p class="hint">Agents calling <code>queue_project_reply</code> on a <strong>Write Gated</strong> scope can never send directly. Every message waits here with its SHA-256 digest and external-taint indicator until you explicitly approve or reject it.</p>
        <div id="approvals-list" class="list"></div>
      </div>
    </section>

    <!-- TAB 4: IDE Config Snippets -->
    <section id="tab-ide" class="tab-panel">
      <div class="card">
        <h2>Ready-to-Paste IDE MCP Configuration</h2>
        <p class="hint">Select a registered folder to generate its exact stdio MCP configuration. Never register raw Gmail or Teams MCP servers directly in your IDE.</p>
        <div class="ide-controls">
          <select id="ide-workspace-select"></select>
          <div class="ide-client-tabs">
            <button class="btn btn-secondary ide-client-btn active" data-client="cursor" type="button">Cursor</button>
            <button class="btn btn-secondary ide-client-btn" data-client="claudeCode" type="button">Claude Code</button>
            <button class="btn btn-secondary ide-client-btn" data-client="zed" type="button">Zed</button>
          </div>
          <button id="copy-snippet-btn" class="btn btn-primary" type="button">Copy Snippet</button>
        </div>
        <pre id="ide-snippet-box" class="code-box"></pre>
      </div>
    </section>

    <!-- TAB 5: Audit Log -->
    <section id="tab-audit" class="tab-panel">
      <div class="card">
        <div class="card-header-row">
          <h2>Metadata-Only Audit Log</h2>
          <div class="audit-controls">
            <select id="audit-decision-filter">
              <option value="all">All Decisions</option>
              <option value="allow">allow</option>
              <option value="allow_draft">allow_draft</option>
              <option value="queue_write">queue_write</option>
              <option value="approve_write">approve_write</option>
              <option value="reject_write">reject_write</option>
              <option value="deny_unmapped">deny_unmapped</option>
              <option value="deny_scope">deny_scope</option>
              <option value="deny_schema_drift">deny_schema_drift</option>
              <option value="deny_write_policy">deny_write_policy</option>
              <option value="deny_recipient">deny_recipient</option>
              <option value="ui_mutation">ui_mutation</option>
            </select>
            <button id="audit-refresh-btn" class="btn btn-secondary" type="button">Refresh</button>
          </div>
        </div>
        <div id="audit-list" class="list"></div>
      </div>
    </section>
  </main>

  <script src="/app.js"></script>
</body>
</html>`;

export const STYLES_CSS = `*, *::before, *::after { box-sizing: border-box; }
:root {
  --bg: #000000;
  --surface: #050506;
  --surface-elevated: #0a0a0d;
  --surface-hover: #111116;
  --surface-code: #000000;
  --border: #1c1c24;
  --border-strong: #2d2d3a;
  --text: #f4f4f5;
  --text-secondary: #a1a1aa;
  --muted: #71717a;
  --accent: #fafafa;
  --accent-fg: #09090b;
  --safe-bg: rgba(16, 185, 129, 0.15);
  --safe-border: rgba(52, 211, 153, 0.45);
  --safe-fg: #34d399;
  --draft-bg: rgba(56, 189, 248, 0.15);
  --draft-border: rgba(56, 189, 248, 0.48);
  --draft-fg: #38bdf8;
  --warn-bg: rgba(245, 158, 11, 0.16);
  --warn-border: rgba(251, 191, 36, 0.48);
  --warn-fg: #fbbf24;
  --danger-bg: rgba(244, 63, 94, 0.16);
  --danger-border: rgba(251, 113, 133, 0.48);
  --danger-fg: #fb7185;
  --font-sans: "Inter", "SF Pro Display", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --font-mono: "JetBrains Mono", "SF Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --radius-card: 10px;
  --radius-control: 7px;
  --ease: cubic-bezier(0.2, 0.8, 0.2, 1);
}

html {
  color-scheme: dark;
  background: var(--bg);
}

body {
  margin: 0;
  font-family: var(--font-sans);
  font-feature-settings: "cv02", "cv03", "cv04", "cv11";
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
  background-color: var(--bg);
  color: var(--text);
  line-height: 1.5;
  min-height: 100vh;
}

::selection {
  background: rgba(250, 250, 250, 0.18);
  color: #ffffff;
}

* {
  scrollbar-width: thin;
  scrollbar-color: #27272a transparent;
}
::-webkit-scrollbar { width: 7px; height: 7px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: #27272a; border-radius: 999px; }
::-webkit-scrollbar-thumb:hover { background: #3f3f46; }

@keyframes fadeSlideIn {
  from { opacity: 0; transform: translateY(4px); }
  to { opacity: 1; transform: translateY(0); }
}

.auth-body {
  display: grid;
  place-items: center;
  min-height: 100vh;
  padding: 1.5rem;
}
.auth-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 2.25rem 2.5rem;
  max-width: 440px;
  width: 100%;
  text-align: center;
  box-shadow: 0 24px 64px rgba(0, 0, 0, 0.75);
}
.auth-card h1 {
  margin: 0 0 0.5rem;
  font-size: 1.2rem;
  letter-spacing: -0.025em;
  font-weight: 600;
}
.auth-card p {
  margin: 0;
  color: var(--text-secondary);
  font-size: 0.875rem;
}

.topbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1.25rem;
  padding: 1rem 1.75rem;
  background: rgba(0, 0, 0, 0.96);
  backdrop-filter: blur(12px);
  border-bottom: 1px solid var(--border);
  flex-wrap: wrap;
}
.brand-block { display: flex; flex-direction: column; gap: 0.25rem; }
.brand-row { display: flex; align-items: center; gap: 0.65rem; flex-wrap: wrap; }
.brand-mark {
  width: 22px;
  height: 22px;
  border-radius: 6px;
  background: var(--accent);
  color: var(--accent-fg);
  display: inline-grid;
  place-items: center;
  font-family: var(--font-mono);
  font-size: 0.7rem;
  font-weight: 800;
  letter-spacing: -0.04em;
  flex-shrink: 0;
}
.topbar h1 {
  margin: 0;
  font-size: 1.05rem;
  font-weight: 600;
  letter-spacing: -0.025em;
  color: var(--text);
}
.subtitle {
  margin: 0;
  color: var(--muted);
  font-size: 0.8rem;
  letter-spacing: -0.005em;
}
.topbar-actions { display: flex; gap: 0.5rem; align-items: center; }

.tabbar {
  display: flex;
  gap: 0.25rem;
  padding: 0 1.75rem;
  background: var(--bg);
  border-bottom: 1px solid var(--border);
  overflow-x: auto;
  overflow-y: hidden;
}
.tab {
  position: relative;
  background: transparent;
  color: var(--muted);
  border: none;
  border-bottom: 1.5px solid transparent;
  margin-bottom: -1px;
  padding: 0.78rem 0.95rem;
  font-family: var(--font-sans);
  font-weight: 500;
  font-size: 0.83rem;
  letter-spacing: -0.01em;
  cursor: pointer;
  white-space: nowrap;
  transition: color 140ms var(--ease), border-color 140ms var(--ease);
}
.tab:hover { color: var(--text-secondary); }
.tab.active {
  color: var(--text);
  border-bottom-color: #38bdf8;
}
.tab-panel { display: none; }
.tab-panel.active {
  display: block;
  animation: fadeSlideIn 160ms var(--ease);
}

.badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  margin-left: 0.4rem;
  background: var(--warn-bg);
  border: 1px solid var(--warn-border);
  color: var(--warn-fg);
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: 0.68rem;
  font-weight: 600;
  min-width: 1.25rem;
  height: 1.15rem;
  padding: 0 0.35rem;
  border-radius: 999px;
}

.container {
  max-width: 1280px;
  margin: 1.5rem auto;
  padding: 0 1.5rem 2.5rem;
}
.split-layout {
  display: grid;
  grid-template-columns: 350px 1fr;
  gap: 1.15rem;
  align-items: start;
}
@media (max-width: 920px) { .split-layout { grid-template-columns: 1fr; } }

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-card);
  padding: 1.25rem 1.35rem;
  margin-bottom: 1rem;
}
.card h2, .card h3 {
  margin: 0 0 0.4rem;
  font-size: 0.95rem;
  font-weight: 600;
  letter-spacing: -0.02em;
  color: var(--text);
}
.card-header-row {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 0.75rem;
  margin-bottom: 0.9rem;
  flex-wrap: wrap;
}
.hint {
  margin: 0 0 0.95rem;
  color: var(--text-secondary);
  font-size: 0.82rem;
  line-height: 1.5;
}
.hint code {
  font-family: var(--font-mono);
  font-size: 0.76rem;
  background: var(--surface-elevated);
  border: 1px solid var(--border);
  padding: 0.1rem 0.35rem;
  border-radius: 4px;
  color: var(--text);
}
.mono-path {
  font-family: var(--font-mono);
  font-size: 0.76rem;
  color: var(--muted);
  margin: 0.15rem 0 0;
  word-break: break-all;
}

.form-stack { display: flex; flex-direction: column; gap: 0.75rem; }
.form-row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 0.6rem; align-items: end; }
.form-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 0.65rem;
  margin-bottom: 0.95rem;
}
.policy-bar {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 0.7rem;
  align-items: end;
  padding-top: 0.2rem;
}
.search-bar {
  display: grid;
  grid-template-columns: 185px 1fr 165px auto;
  gap: 0.55rem;
  margin-bottom: 0.9rem;
}
@media (max-width: 820px) { .search-bar { grid-template-columns: 1fr; } }

.field-label {
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
  font-size: 0.7rem;
  font-weight: 500;
  text-transform: uppercase;
  letter-spacing: 0.055em;
  color: var(--muted);
}
.checkbox-label {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  font-size: 0.8rem;
  color: var(--text-secondary);
  padding: 0.5rem 0;
  cursor: pointer;
}

input, select {
  background: var(--surface-elevated);
  color: var(--text);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-control);
  padding: 0.52rem 0.7rem;
  font-family: var(--font-sans);
  font-size: 0.83rem;
  width: 100%;
  outline: none;
  transition: border-color 140ms var(--ease), background-color 140ms var(--ease), box-shadow 140ms var(--ease);
}
input::placeholder { color: #52525b; }
input:hover, select:hover { border-color: #3a3a46; }
input:focus, select:focus {
  border-color: rgba(250, 250, 250, 0.55);
  background: #121216;
  box-shadow: 0 0 0 2px var(--bg), 0 0 0 3.5px rgba(250, 250, 250, 0.22);
}
input[type="checkbox"] {
  width: 15px;
  height: 15px;
  accent-color: var(--accent);
  cursor: pointer;
}

.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 0.4rem;
  border: 1px solid transparent;
  border-radius: var(--radius-control);
  padding: 0.52rem 0.95rem;
  font-family: var(--font-sans);
  font-weight: 500;
  font-size: 0.81rem;
  letter-spacing: -0.01em;
  cursor: pointer;
  white-space: nowrap;
  transition: background-color 140ms var(--ease), border-color 140ms var(--ease), color 140ms var(--ease), transform 100ms var(--ease);
}
.btn:active { transform: translateY(0.5px); }
.btn:focus-visible {
  outline: none;
  box-shadow: 0 0 0 2px var(--bg), 0 0 0 3.5px rgba(250, 250, 250, 0.35);
}
.btn-primary {
  background: var(--accent);
  color: var(--accent-fg);
  font-weight: 600;
}
.btn-primary:hover { background: #e4e4e7; }

.btn-secondary {
  background: var(--surface-elevated);
  color: var(--text);
  border-color: var(--border-strong);
}
.btn-secondary:hover {
  background: var(--surface-hover);
  border-color: #3f3f4b;
}
.btn-secondary.active {
  background: rgba(250, 250, 250, 0.1);
  border-color: #38bdf8;
  color: #38bdf8;
}

.btn-danger {
  background: var(--danger-bg);
  color: var(--danger-fg);
  border-color: var(--danger-border);
}
.btn-danger:hover {
  background: rgba(244, 63, 94, 0.18);
  border-color: rgba(244, 63, 94, 0.48);
  color: #fecdd3;
}

.btn-ok {
  background: var(--safe-bg);
  color: var(--safe-fg);
  border-color: var(--safe-border);
}
.btn-ok:hover {
  background: rgba(16, 185, 129, 0.18);
  border-color: rgba(16, 185, 129, 0.48);
  color: #a7f3d0;
}

.btn-sm { padding: 0.34rem 0.68rem; font-size: 0.76rem; }

.list { display: flex; flex-direction: column; gap: 0.5rem; }
.item {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.85rem;
  background: var(--surface-elevated);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.72rem 0.9rem;
  font-size: 0.83rem;
  flex-wrap: wrap;
  transition: border-color 140ms var(--ease), background-color 140ms var(--ease);
}
.item:hover { border-color: var(--border-strong); }
.item-selectable { cursor: pointer; position: relative; }
.item-selectable.selected {
  border-color: rgba(56, 189, 248, 0.42);
  background: #0b0d12;
  box-shadow: inset 2px 0 0 #38bdf8;
}
.item-main { display: flex; flex-direction: column; gap: 0.25rem; min-width: 200px; flex: 1; }
.item-title-row { display: flex; align-items: center; gap: 0.48rem; flex-wrap: wrap; }
.item-title-row strong { font-weight: 600; letter-spacing: -0.015em; color: var(--text); }
.item-meta {
  color: var(--muted);
  font-size: 0.74rem;
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  word-break: break-word;
}
.item-actions { display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; }

.pill {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: 0.68rem;
  font-weight: 500;
  letter-spacing: 0.01em;
  padding: 0.16rem 0.52rem;
  border-radius: 999px;
  border: 1px solid transparent;
}
.pill-safe { background: var(--safe-bg); color: var(--safe-fg); border-color: var(--safe-border); }
.pill-draft { background: var(--draft-bg); color: var(--draft-fg); border-color: var(--draft-border); }
.pill-gated { background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-border); }
.pill-danger { background: var(--danger-bg); color: var(--danger-fg); border-color: var(--danger-border); }
.pill-muted { background: #121216; color: var(--text-secondary); border-color: #24242c; }

.live-dot {
  width: 6px;
  height: 6px;
  border-radius: 999px;
  background: #34d399;
  box-shadow: 0 0 8px rgba(52, 211, 153, 0.7);
}

.taint-banner {
  background: var(--warn-bg);
  border: 1px solid var(--warn-border);
  color: var(--warn-fg);
  border-radius: var(--radius-control);
  padding: 0.55rem 0.8rem;
  font-size: 0.78rem;
  line-height: 1.45;
  margin-top: 0.45rem;
}

.code-box {
  background: var(--surface-code);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1rem 1.1rem;
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: 0.78rem;
  line-height: 1.6;
  color: #e4e4e7;
  overflow-x: auto;
  max-height: 440px;
  white-space: pre-wrap;
  word-break: break-word;
  margin: 0.6rem 0 0;
}

.stats-row { display: flex; gap: 0.45rem; flex-wrap: wrap; margin-top: 0.35rem; }
.ide-controls { display: flex; gap: 0.6rem; align-items: center; flex-wrap: wrap; margin-bottom: 0.8rem; }
.ide-controls select { max-width: 340px; }
.ide-client-tabs { display: flex; gap: 0.35rem; }
.audit-controls { display: flex; gap: 0.5rem; align-items: center; }
.audit-controls select { width: auto; }

.manual-details { margin-top: 1rem; border-top: 1px solid var(--border); padding-top: 0.8rem; }
.manual-details summary {
  cursor: pointer;
  color: var(--muted);
  font-size: 0.8rem;
  font-weight: 500;
  margin-bottom: 0.7rem;
  user-select: none;
  transition: color 140ms var(--ease);
}
.manual-details summary:hover { color: var(--text-secondary); }

.inline-select {
  width: auto;
  padding: 0.3rem 0.55rem;
  font-size: 0.76rem;
  background: var(--surface);
}

.toast {
  position: sticky;
  top: 0.85rem;
  z-index: 20;
  padding: 0.72rem 1rem;
  border-radius: 8px;
  background: #111115;
  border: 1px solid rgba(250, 250, 250, 0.25);
  color: var(--text);
  margin-bottom: 1rem;
  font-size: 0.83rem;
  box-shadow: 0 12px 32px rgba(0, 0, 0, 0.75);
  animation: fadeSlideIn 140ms var(--ease);
}
.toast.error {
  background: #17090c;
  border-color: var(--danger-border);
  color: var(--danger-fg);
}

.hidden { display: none; }
.empty-state { text-align: center; padding: 3rem 1.75rem; }
`;

export const APP_JS = `(function () {
  const toastEl = document.getElementById("toast");
  let state = { accounts: [], workspaces: [], mappings: [], pendingWrites: [], auditLogs: [], initialWorkspacePath: "" };
  let selectedWorkspaceId = null;
  let activeIdeClient = "cursor";
  let lastSnippets = { cursor: "", claudeCode: "", zed: "" };
  let lastUserActivityMs = Date.now();

  ["click", "keydown", "mousemove", "input"].forEach((ev) => {
    window.addEventListener(ev, () => { lastUserActivityMs = Date.now(); }, { passive: true });
  });

  function showToast(msg, isError) {
    toastEl.textContent = msg;
    toastEl.className = isError ? "toast error" : "toast";
    setTimeout(() => { toastEl.className = "toast hidden"; }, 4500);
  }

  async function api(path, options) {
    const res = await fetch(path, options);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "Request failed (" + res.status + ")");
    return data;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function modePillClass(mode) {
    if (mode === "write_gated") return "pill pill-gated";
    if (mode === "draft_only") return "pill pill-draft";
    return "pill pill-safe";
  }

  function modeLabel(mode) {
    if (mode === "write_gated") return "Write Gated";
    if (mode === "draft_only") return "Draft Only";
    return "Read Only";
  }

  function decisionPillClass(decision) {
    if (decision.startsWith("deny_") || decision === "error" || decision === "reject_write") return "pill pill-danger";
    if (decision === "queue_write") return "pill pill-gated";
    if (decision === "allow_draft" || decision === "approve_write") return "pill pill-draft";
    return "pill pill-safe";
  }

  function parseCsvList(raw) {
    return (raw || "").split(",").map((s) => s.trim()).filter(Boolean);
  }

  function parseJsonList(raw) {
    try {
      const arr = JSON.parse(raw || "[]");
      return Array.isArray(arr) ? arr : [];
    } catch {
      return [];
    }
  }

  // --- Tabs ---
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      const panel = document.getElementById("tab-" + target);
      if (panel) panel.classList.add("active");
      if (target === "ide") void refreshIdeSnippets();
    });
  });

  function renderWorkspaces() {
    const list = document.getElementById("workspaces-list");
    list.replaceChildren();

    const wsPathInput = document.getElementById("ws-path-input");
    if (wsPathInput && !wsPathInput.value && state.initialWorkspacePath) {
      wsPathInput.value = state.initialWorkspacePath;
    }

    if (state.workspaces.length === 0) {
      list.appendChild(el("p", "hint", "No project folders registered yet."));
      selectedWorkspaceId = null;
    } else {
      if (!selectedWorkspaceId || !state.workspaces.some((w) => w.workspace_id === selectedWorkspaceId)) {
        selectedWorkspaceId = state.workspaces[0].workspace_id;
      }
      for (const w of state.workspaces) {
        const isSel = w.workspace_id === selectedWorkspaceId;
        const row = el("div", "item item-selectable" + (isSel ? " selected" : ""));
        row.addEventListener("click", () => {
          selectedWorkspaceId = w.workspace_id;
          renderWorkspaces();
          renderWorkspaceDetail();
        });

        const main = el("div", "item-main");
        const titleRow = el("div", "item-title-row");
        titleRow.appendChild(el("strong", "", w.label));
        titleRow.appendChild(el("span", modePillClass(w.max_access_mode), modeLabel(w.max_access_mode)));
        main.appendChild(titleRow);
        main.appendChild(el("span", "item-meta", w.canonical_path));

        const delBtn = el("button", "btn btn-danger btn-sm", "Remove");
        delBtn.type = "button";
        delBtn.addEventListener("click", async (ev) => {
          ev.stopPropagation();
          await api("/api/workspaces/" + encodeURIComponent(w.workspace_id), { method: "DELETE" });
          showToast("Removed workspace " + w.label);
          await refresh();
        });

        row.appendChild(main);
        row.appendChild(delBtn);
        list.appendChild(row);
      }
    }

    const ideWsSelect = document.getElementById("ide-workspace-select");
    ideWsSelect.replaceChildren();
    for (const w of state.workspaces) {
      const opt = document.createElement("option");
      opt.value = w.workspace_id;
      opt.textContent = w.label + " (" + w.canonical_path + ")";
      if (w.workspace_id === selectedWorkspaceId) opt.selected = true;
      ideWsSelect.appendChild(opt);
    }
  }

  function renderWorkspaceDetail() {
    const emptyEl = document.getElementById("selected-workspace-empty");
    const detailEl = document.getElementById("selected-workspace-detail");
    const ws = state.workspaces.find((w) => w.workspace_id === selectedWorkspaceId);

    if (!ws) {
      emptyEl.classList.remove("hidden");
      detailEl.classList.add("hidden");
      return;
    }
    emptyEl.classList.add("hidden");
    detailEl.classList.remove("hidden");

    document.getElementById("ws-detail-title").textContent = ws.label;
    document.getElementById("ws-detail-path").textContent = ws.canonical_path;
    const badge = document.getElementById("ws-detail-ceiling-badge");
    badge.textContent = "Ceiling: " + modeLabel(ws.max_access_mode);
    badge.className = modePillClass(ws.max_access_mode);

    document.getElementById("ws-policy-mode").value = ws.max_access_mode || "read_only";
    document.getElementById("ws-policy-domains").value = parseJsonList(ws.allowed_recipient_domains_json).join(", ");
    document.getElementById("ws-policy-cache").value = ws.cache_mode || "memory";
    document.getElementById("ws-policy-external").checked = Boolean(ws.allow_external_recipients);

    // Populate account dropdowns
    const searchAcctSelect = document.getElementById("search-account-select");
    const manualAcctSelect = document.getElementById("mapping-account-select");
    const prevSearchAcct = searchAcctSelect.value;
    searchAcctSelect.replaceChildren();
    manualAcctSelect.replaceChildren();
    for (const a of state.accounts) {
      const opt1 = document.createElement("option");
      opt1.value = a.account_id;
      opt1.textContent = a.account_id + " (" + a.provider_type + ")";
      if (a.account_id === prevSearchAcct) opt1.selected = true;
      searchAcctSelect.appendChild(opt1);

      const opt2 = opt1.cloneNode(true);
      manualAcctSelect.appendChild(opt2);
    }

    // Filter mappings to selected workspace
    const wsMappings = state.mappings.filter((m) => m.workspace_id === ws.workspace_id);
    document.getElementById("ws-mappings-count").textContent = wsMappings.length + " scope(s)";

    const mapList = document.getElementById("mappings-list");
    mapList.replaceChildren();
    if (wsMappings.length === 0) {
      mapList.appendChild(el("p", "hint", "No conversations mapped to this folder yet. Use Search Conversations above to bind threads, labels, chats, or channels."));
      return;
    }

    for (const m of wsMappings) {
      const row = el("div", "item");
      const main = el("div", "item-main");
      const titleRow = el("div", "item-title-row");
      titleRow.appendChild(el("span", "pill pill-muted", m.scope_kind));
      titleRow.appendChild(el("strong", "", m.display_title));
      titleRow.appendChild(el("span", modePillClass(m.access_mode), modeLabel(m.access_mode)));
      main.appendChild(titleRow);

      const recipients = parseJsonList(m.allowed_recipients_json);
      const recStr = recipients.length > 0 ? " | allowlist: " + recipients.join(", ") : "";
      main.appendChild(el("span", "item-meta", m.external_id + " via " + m.account_id + recStr));

      const actions = el("div", "item-actions");
      const modeSelect = document.createElement("select");
      modeSelect.className = "inline-select";
      [["read_only", "Read Only"], ["draft_only", "Draft Only"], ["write_gated", "Write Gated"]].forEach(([val, lbl]) => {
        const opt = document.createElement("option");
        opt.value = val;
        opt.textContent = lbl;
        if (m.access_mode === val) opt.selected = true;
        modeSelect.appendChild(opt);
      });
      modeSelect.addEventListener("change", async () => {
        try {
          await api("/api/mappings/" + encodeURIComponent(m.mapping_id), {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ accessMode: modeSelect.value }),
          });
          showToast("Updated access mode for " + m.display_title);
          await refresh();
        } catch (err) {
          showToast(err.message, true);
        }
      });

      const previewBtn = el("button", "btn btn-secondary btn-sm", "Preview Agent View");
      previewBtn.type = "button";
      previewBtn.addEventListener("click", async () => {
        try {
          const data = await api("/api/preview", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ workspaceId: ws.workspace_id, contextId: m.mapping_id }),
          });
          const card = document.getElementById("preview-card");
          card.classList.remove("hidden");
          document.getElementById("preview-title").textContent = "Agent Preview: " + data.title;
          const stats = document.getElementById("preview-stats");
          stats.replaceChildren();
          stats.appendChild(el("span", "pill pill-muted", data.messageCount + " message(s)"));
          stats.appendChild(el("span", "pill pill-muted", "~" + data.estimatedTokens + " tokens"));
          stats.appendChild(
            el(
              "span",
              data.strippedHiddenArtifacts > 0 ? "pill pill-gated" : "pill pill-safe",
              data.strippedHiddenArtifacts + " hidden injection artifact(s) stripped"
            )
          );
          document.getElementById("preview-body").textContent = data.previewText;
          card.scrollIntoView({ behavior: "smooth", block: "nearest" });
        } catch (err) {
          showToast(err.message, true);
        }
      });

      const delBtn = el("button", "btn btn-danger btn-sm", "Unmap");
      delBtn.type = "button";
      delBtn.addEventListener("click", async () => {
        await api("/api/mappings/" + encodeURIComponent(m.mapping_id), { method: "DELETE" });
        showToast("Unmapped " + m.display_title);
        await refresh();
      });

      actions.appendChild(modeSelect);
      actions.appendChild(previewBtn);
      actions.appendChild(delBtn);
      row.appendChild(main);
      row.appendChild(actions);
      mapList.appendChild(row);
    }
  }

  function renderAccounts() {
    const list = document.getElementById("accounts-list");
    list.replaceChildren();
    if (state.accounts.length === 0) {
      list.appendChild(el("p", "hint", "No accounts connected yet. Add a Gmail, Teams, or Demo Mock account above."));
      return;
    }

    for (const a of state.accounts) {
      const row = el("div", "item");
      const main = el("div", "item-main");
      const titleRow = el("div", "item-title-row");
      titleRow.appendChild(el("strong", "", a.account_id));
      titleRow.appendChild(el("span", "pill pill-muted", a.provider_type));
      titleRow.appendChild(
        el(
          "span",
          a.pinned_schema_hash ? "pill pill-safe" : "pill pill-danger",
          a.pinned_schema_hash ? "Pinned: " + a.pinned_schema_hash.slice(0, 12) : "UNPINNED"
        )
      );
      main.appendChild(titleRow);
      main.appendChild(el("span", "item-meta", a.display_name + " | " + a.endpoint_or_cmd));

      const actions = el("div", "item-actions");
      const pinBtn = el("button", "btn btn-secondary btn-sm", "Pin Schema");
      pinBtn.type = "button";
      pinBtn.addEventListener("click", async () => {
        try {
          const res = await api("/api/accounts/" + encodeURIComponent(a.account_id) + "/pin", { method: "POST" });
          showToast("Pinned schema SHA-256: " + res.pinnedSchemaHash.slice(0, 16) + "...");
          await refresh();
        } catch (err) {
          showToast(err.message, true);
        }
      });

      const delBtn = el("button", "btn btn-danger btn-sm", "Remove");
      delBtn.type = "button";
      delBtn.addEventListener("click", async () => {
        try {
          await api("/api/accounts/" + encodeURIComponent(a.account_id), { method: "DELETE" });
          showToast("Removed account " + a.account_id);
          await refresh();
        } catch (err) {
          showToast(err.message, true);
        }
      });

      actions.appendChild(pinBtn);
      actions.appendChild(delBtn);
      row.appendChild(main);
      row.appendChild(actions);
      list.appendChild(row);
    }
  }

  function renderApprovals() {
    const pendingList = state.pendingWrites || [];
    const openPending = pendingList.filter((p) => p.status === "pending");
    const badge = document.getElementById("approvals-badge");
    if (openPending.length > 0) {
      badge.textContent = String(openPending.length);
      badge.classList.remove("hidden");
    } else {
      badge.classList.add("hidden");
    }

    const list = document.getElementById("approvals-list");
    list.replaceChildren();
    if (pendingList.length === 0) {
      list.appendChild(el("p", "hint", "No queued write actions. When an agent calls queue_project_reply on a Write Gated scope, it will appear here for review."));
      return;
    }

    for (const p of pendingList) {
      const row = el("div", "item");
      const main = el("div", "item-main");
      const titleRow = el("div", "item-title-row");
      titleRow.appendChild(el("span", "pill pill-muted", p.action_kind));
      titleRow.appendChild(el("strong", "", p.subject || "(No Subject)"));
      const stClass = p.status === "pending" ? "pill pill-gated" : p.status === "executed" ? "pill pill-safe" : "pill pill-danger";
      titleRow.appendChild(el("span", stClass, p.status.toUpperCase()));
      main.appendChild(titleRow);

      const recs = parseJsonList(p.recipients_json);
      main.appendChild(
        el(
          "span",
          "item-meta",
          "Account: " + p.account_id + (recs.length ? " | To: " + recs.join(", ") : "") + " | SHA-256: " + p.body_sha256.slice(0, 16) + "..."
        )
      );
      main.appendChild(el("pre", "code-box", p.body_text));

      if (p.source_taint_level === "external_context_read") {
        main.appendChild(
          el(
            "div",
            "taint-banner",
            "WARNING: Agent read untrusted external context in this session before queueing this message. Verify recipients and content carefully before approving."
          )
        );
      }

      const actions = el("div", "item-actions");
      if (p.status === "pending") {
        const approveBtn = el("button", "btn btn-ok btn-sm", "Approve & Dispatch");
        approveBtn.type = "button";
        approveBtn.addEventListener("click", async () => {
          try {
            await api("/api/approvals/" + encodeURIComponent(p.action_id) + "/approve", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({}),
            });
            showToast("Approved and dispatched action " + p.action_id.slice(0, 8));
            await refresh();
          } catch (err) {
            showToast(err.message, true);
          }
        });

        const rejectBtn = el("button", "btn btn-danger btn-sm", "Reject");
        rejectBtn.type = "button";
        rejectBtn.addEventListener("click", async () => {
          try {
            await api("/api/approvals/" + encodeURIComponent(p.action_id) + "/reject", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({}),
            });
            showToast("Rejected action " + p.action_id.slice(0, 8));
            await refresh();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actions.appendChild(approveBtn);
        actions.appendChild(rejectBtn);
      }

      row.appendChild(main);
      row.appendChild(actions);
      list.appendChild(row);
    }
  }

  function renderAudit() {
    const filter = document.getElementById("audit-decision-filter").value;
    const list = document.getElementById("audit-list");
    list.replaceChildren();
    const rows = (state.auditLogs || []).filter((r) => filter === "all" || r.decision === filter);
    if (rows.length === 0) {
      list.appendChild(el("p", "hint", "No matching audit entries."));
      return;
    }
    for (const log of rows) {
      const row = el("div", "item");
      const main = el("div", "item-main");
      const titleRow = el("div", "item-title-row");
      titleRow.appendChild(el("span", decisionPillClass(log.decision), log.decision));
      titleRow.appendChild(el("strong", "", log.tool_name));
      titleRow.appendChild(el("span", "pill pill-muted", log.mode));
      main.appendChild(titleRow);
      main.appendChild(
        el(
          "span",
          "item-meta",
          log.ts + " | account=" + (log.account_id || "-") + " | scope=" + (log.scope_ref || "-") + " | " + log.bytes_returned + "B | " + log.latency_ms + "ms"
        )
      );
      row.appendChild(main);
      list.appendChild(row);
    }
  }

  async function refreshIdeSnippets() {
    const wsId = document.getElementById("ide-workspace-select").value || selectedWorkspaceId || "";
    const data = await api("/api/config-snippets?workspaceId=" + encodeURIComponent(wsId));
    lastSnippets = data.snippets || { cursor: "", claudeCode: "", zed: "" };
    document.getElementById("ide-snippet-box").textContent = lastSnippets[activeIdeClient] || "";
  }

  async function refresh() {
    state = await api("/api/state");
    renderWorkspaces();
    renderWorkspaceDetail();
    renderProviderCatalog();
    renderAccounts();
    syncManualScopeOptions();
    renderApprovals();
    renderAudit();
  }

  // --- Event Listeners ---
  document.getElementById("demo-btn").addEventListener("click", async () => {
    try {
      const res = await api("/api/demo/bootstrap", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      selectedWorkspaceId = res.workspaceId;
      showToast("Loaded Demo Sandbox (mock:demo pinned, 3 scopes mapped, 1 approval queued)");
      await refresh();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  let catalogRendered = false;

  function pill(text, cls) {
    return el("span", "pill " + (cls || ""), text);
  }

  function applyProviderPreset(providerType) {
    const entry = (state.catalog || []).find((c) => c.providerType === providerType);
    if (!entry) return;
    const ep = document.getElementById("account-endpoint-input");
    const tr = document.getElementById("account-transport-select");
    const tok = document.getElementById("account-token-input");
    const meta = document.getElementById("provider-meta-bar");
    if (ep) ep.value = entry.endpointTemplate;
    if (tr) tr.value = entry.transportDefault;
    if (tok) tok.placeholder = entry.authHint;
    if (meta) {
      meta.replaceChildren();
      meta.appendChild(pill("Read", "pill-safe"));
      if (entry.capabilities.draft) meta.appendChild(pill("Draft", "pill-draft"));
      if (entry.capabilities.writeGated) meta.appendChild(pill("Write Gated", "pill-gated"));
      if (!entry.capabilities.draft && !entry.capabilities.writeGated) {
        meta.appendChild(pill("Read-Only Locked", "pill-muted"));
      }
      meta.appendChild(pill("Scopes: " + entry.minimalScopes, "pill-muted"));
    }
  }

  function renderProviderCatalog() {
    const sel = document.getElementById("account-provider-select");
    if (!sel || !Array.isArray(state.catalog) || state.catalog.length === 0 || catalogRendered) return;
    catalogRendered = true;
    const prev = sel.value || "gmail_mcp";
    sel.replaceChildren();
    const groups = new Map();
    state.catalog.forEach((entry) => {
      if (!groups.has(entry.categoryLabel)) groups.set(entry.categoryLabel, []);
      groups.get(entry.categoryLabel).push(entry);
    });
    groups.forEach((entries, label) => {
      const og = document.createElement("optgroup");
      og.label = label;
      entries.forEach((entry) => {
        const opt = document.createElement("option");
        opt.value = entry.providerType;
        opt.textContent = entry.displayName;
        og.appendChild(opt);
      });
      sel.appendChild(og);
    });
    sel.value = prev;
    applyProviderPreset(sel.value);
  }

  function syncManualScopeOptions() {
    const acctSel = document.getElementById("mapping-account-select");
    const scopeSel = document.getElementById("mapping-scope-kind-select");
    const extInput = document.getElementById("mapping-external-id-input");
    if (!acctSel || !scopeSel) return;
    const acct = (state.accounts || []).find((a) => a.account_id === acctSel.value);
    const entry = acct && (state.catalog || []).find((c) => c.providerType === acct.provider_type);
    if (!entry || !Array.isArray(entry.scopes) || entry.scopes.length === 0) return;
    const prev = scopeSel.value;
    scopeSel.replaceChildren();
    entry.scopes.forEach((s) => {
      const opt = document.createElement("option");
      opt.value = s.kind;
      opt.textContent = s.label;
      scopeSel.appendChild(opt);
    });
    if (entry.scopes.some((s) => s.kind === prev)) scopeSel.value = prev;
    const chosen = entry.scopes.find((s) => s.kind === scopeSel.value) || entry.scopes[0];
    if (extInput && chosen) extInput.placeholder = chosen.placeholder;
  }

  document.getElementById("account-provider-select").addEventListener("change", (ev) => {
    applyProviderPreset(ev.target.value);
  });
  document.getElementById("mapping-account-select").addEventListener("change", syncManualScopeOptions);
  document.getElementById("mapping-scope-kind-select").addEventListener("change", () => {
    const acctSel = document.getElementById("mapping-account-select");
    const scopeSel = document.getElementById("mapping-scope-kind-select");
    const extInput = document.getElementById("mapping-external-id-input");
    const acct = (state.accounts || []).find((a) => a.account_id === acctSel.value);
    const entry = acct && (state.catalog || []).find((c) => c.providerType === acct.provider_type);
    const chosen = entry && entry.scopes.find((s) => s.kind === scopeSel.value);
    if (extInput && chosen) extInput.placeholder = chosen.placeholder;
  });

  document.getElementById("account-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api("/api/accounts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.fromEntries(fd.entries())),
      });
      e.target.reset();
      showToast("Account saved securely to OS Keychain");
      await refresh();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("workspace-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const raw = Object.fromEntries(fd.entries());
    try {
      const res = await api("/api/workspaces", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          canonicalPath: raw.canonicalPath,
          label: raw.label,
          maxAccessMode: raw.maxAccessMode,
          cacheMode: raw.cacheMode,
          allowedRecipientDomains: parseCsvList(raw.allowedRecipientDomains),
        }),
      });
      selectedWorkspaceId = res.workspaceId;
      e.target.reset();
      showToast("Project folder registered");
      await refresh();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("ws-policy-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!selectedWorkspaceId) return;
    try {
      await api("/api/workspaces/" + encodeURIComponent(selectedWorkspaceId), {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          maxAccessMode: document.getElementById("ws-policy-mode").value,
          allowedRecipientDomains: parseCsvList(document.getElementById("ws-policy-domains").value),
          cacheMode: document.getElementById("ws-policy-cache").value,
          allowExternalRecipients: document.getElementById("ws-policy-external").checked,
        }),
      });
      showToast("Updated folder access policy");
      await refresh();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("search-upstream-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const accountId = document.getElementById("search-account-select").value;
    const q = document.getElementById("search-query-input").value;
    const defaultMode = document.getElementById("search-default-mode").value;
    if (!accountId || !selectedWorkspaceId) {
      showToast("Connect an account and select a folder first.", true);
      return;
    }
    try {
      const data = await api(
        "/api/upstream/search?accountId=" + encodeURIComponent(accountId) + "&q=" + encodeURIComponent(q)
      );
      const list = document.getElementById("search-results-list");
      list.replaceChildren();
      const items = data.items || [];
      if (items.length === 0) {
        list.appendChild(el("p", "hint", "No matching conversations found."));
        return;
      }
      for (const it of items) {
        const row = el("div", "item");
        const main = el("div", "item-main");
        const titleRow = el("div", "item-title-row");
        titleRow.appendChild(el("span", "pill pill-muted", it.scopeKind));
        titleRow.appendChild(el("strong", "", it.title));
        main.appendChild(titleRow);
        main.appendChild(el("span", "item-meta", it.externalId));

        const mapBtn = el("button", "btn btn-primary btn-sm", "+ Map to Folder");
        mapBtn.type = "button";
        mapBtn.addEventListener("click", async () => {
          try {
            await api("/api/mappings", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                workspaceId: selectedWorkspaceId,
                accountId,
                scopeKind: it.scopeKind,
                externalId: it.externalId,
                displayTitle: it.title,
                accessMode: defaultMode,
              }),
            });
            showToast("Mapped '" + it.title + "' (" + modeLabel(defaultMode) + ")");
            await refresh();
          } catch (err) {
            showToast(err.message, true);
          }
        });

        row.appendChild(main);
        row.appendChild(mapBtn);
        list.appendChild(row);
      }
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("mapping-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!selectedWorkspaceId) return;
    const fd = new FormData(e.target);
    const raw = Object.fromEntries(fd.entries());
    try {
      await api("/api/mappings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          workspaceId: selectedWorkspaceId,
          accountId: raw.accountId,
          scopeKind: raw.scopeKind,
          externalId: raw.externalId,
          displayTitle: raw.displayTitle,
          accessMode: raw.accessMode,
          allowedRecipients: parseCsvList(raw.allowedRecipients),
        }),
      });
      e.target.reset();
      showToast("Mapped scope to folder");
      await refresh();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("preview-close-btn").addEventListener("click", () => {
    document.getElementById("preview-card").classList.add("hidden");
  });

  document.getElementById("ide-workspace-select").addEventListener("change", () => {
    void refreshIdeSnippets();
  });

  document.querySelectorAll(".ide-client-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".ide-client-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeIdeClient = btn.getAttribute("data-client") || "cursor";
      document.getElementById("ide-snippet-box").textContent = lastSnippets[activeIdeClient] || "";
    });
  });

  document.getElementById("copy-snippet-btn").addEventListener("click", async () => {
    const text = document.getElementById("ide-snippet-box").textContent || "";
    try {
      await navigator.clipboard.writeText(text);
      showToast("Copied IDE config snippet to clipboard");
    } catch {
      showToast("Select and copy the snippet manually (clipboard blocked)", true);
    }
  });

  document.getElementById("audit-decision-filter").addEventListener("change", renderAudit);
  document.getElementById("audit-refresh-btn").addEventListener("click", () => void refresh());

  document.getElementById("shutdown-btn").addEventListener("click", async () => {
    try {
      await api("/api/shutdown", { method: "POST" });
      document.body.replaceChildren(
        el("main", "auth-card", "Context Gateway Mapping UI has shut down cleanly. You may close this tab.")
      );
      document.body.className = "auth-body";
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Activity-gated heartbeat: only keep session alive if user interacted within last 60s
  setInterval(() => {
    if (Date.now() - lastUserActivityMs < 60000) {
      fetch("/api/heartbeat", { method: "POST" }).catch(() => {});
    }
  }, 60000);

  refresh().catch((err) => showToast(err.message, true));
})();`;
