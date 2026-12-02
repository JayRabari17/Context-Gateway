export const AUTH_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Context Gateway — Authenticating</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <main class="container">
    <section class="card">
      <h1>Context Gateway</h1>
      <p id="status">Exchanging ephemeral bootstrap token…</p>
    </section>
  </main>
  <script src="/auth.js" defer></script>
</body>
</html>
`;

export const AUTH_JS = `(async function () {
  const statusEl = document.getElementById("status");
  const hash = window.location.hash || "";
  const params = new URLSearchParams(hash.startsWith("#") ? hash.slice(1) : hash);
  const token = params.get("token");

  // Strip secret token from browser URL bar & history immediately
  if (window.history && window.history.replaceState) {
    window.history.replaceState(null, "", "/auth");
  }

  if (!token) {
    statusEl.textContent = "Missing bootstrap token. Launch via 'context-gateway ui'.";
    return;
  }

  try {
    const res = await fetch("/api/auth/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    if (!res.ok) {
      statusEl.textContent = "Authentication rejected (" + res.status + ").";
      return;
    }
    window.location.replace("/");
  } catch (err) {
    statusEl.textContent = "Bootstrap exchange failed.";
  }
})();
`;

export const INDEX_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Context Gateway — Folder Mapping UI</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <header class="topbar">
    <div>
      <h1>Context Gateway</h1>
      <p class="subtitle">Ephemeral 127.0.0.1 Mapping Control Plane</p>
    </div>
    <div class="topbar-actions">
      <span id="watchdog-badge" class="badge">Idle auto-exit active</span>
      <button id="shutdown-btn" class="btn btn-danger">Save &amp; Shut Down</button>
    </div>
  </header>

  <main class="grid">
    <section class="card">
      <h2>1. Upstream Accounts &amp; Schema Pins</h2>
      <form id="account-form" class="form-stack">
        <input name="accountId" placeholder="Account slug (e.g. gmail:work, teams:corp)" required />
        <select name="providerType">
          <option value="gmail_mcp">Google Gmail MCP (gmail_mcp)</option>
          <option value="workiq_teams_mcp">Microsoft Work IQ Teams MCP (workiq_teams_mcp)</option>
        </select>
        <select name="transportType">
          <option value="streamable_http">Streamable HTTP</option>
          <option value="stdio">Stdio (local MCP)</option>
        </select>
        <input name="endpointOrCmd" placeholder="Endpoint URL or command" value="https://gmailmcp.googleapis.com/mcp/v1self" required />
        <input name="displayName" placeholder="Display name" required />
        <input name="accessToken" type="password" placeholder="Bearer / OAuth token (stored in OS Keychain)" />
        <button type="submit" class="btn">Save Account</button>
      </form>
      <div id="accounts-list" class="list"></div>
    </section>

    <section class="card">
      <h2>2. Registered Project Workspaces</h2>
      <form id="workspace-form" class="form-stack">
        <input name="canonicalPath" placeholder="Project folder path (e.g. C:\\Projects\\acme-api)" required />
        <input name="label" placeholder="Workspace label" required />
        <select name="cacheMode">
          <option value="memory">Memory L1 Cache (default)</option>
          <option value="encrypted_disk">Encrypted Disk L2 (AES-256-GCM)</option>
          <option value="none">No Cache</option>
        </select>
        <button type="submit" class="btn">Register Workspace</button>
      </form>
      <div id="workspaces-list" class="list"></div>
    </section>

    <section class="card wide">
      <h2>3. Folder-to-Conversation Mappings</h2>
      <form id="mapping-form" class="form-inline">
        <select name="workspaceId" id="map-workspace" required></select>
        <select name="accountId" id="map-account" required></select>
        <select name="scopeKind">
          <option value="gmail_thread">Gmail Thread</option>
          <option value="gmail_label">Gmail Label</option>
          <option value="teams_chat">Teams Chat</option>
          <option value="teams_channel">Teams Channel (teamId:channelId)</option>
        </select>
        <input name="externalId" placeholder="External ID (threadId, label, chatId)" required />
        <input name="displayTitle" placeholder="Display title" required />
        <button type="submit" class="btn">Bind Scope</button>
      </form>
      <div id="mappings-list" class="list"></div>
    </section>

    <section class="card wide">
      <h2>4. Recent Audit Logs (Metadata Only)</h2>
      <div id="audit-list" class="list mono"></div>
    </section>
  </main>

  <div id="toast" class="toast" hidden></div>
  <script src="/app.js" defer></script>
</body>
</html>
`;

export const APP_JS = `(function () {
  const toastEl = document.getElementById("toast");

  function showToast(msg, isError) {
    toastEl.textContent = msg;
    toastEl.className = isError ? "toast toast-err" : "toast";
    toastEl.hidden = false;
    setTimeout(() => {
      toastEl.hidden = true;
    }, 3500);
  }

  async function api(path, options) {
    const res = await fetch(path, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(options && options.headers ? options.headers : {}),
      },
    });
    if (res.status === 401) {
      window.location.replace("/auth");
      throw new Error("Unauthorized");
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || "Request failed (" + res.status + ")");
    }
    return data;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  async function refresh() {
    const state = await api("/api/state");

    const accountsEl = document.getElementById("accounts-list");
    const mapAcctEl = document.getElementById("map-account");
    accountsEl.replaceChildren();
    mapAcctEl.replaceChildren();
    for (const a of state.accounts) {
      const row = el("div", "row");
      const info = el("span", "", a.account_id + " (" + a.provider_type + ") — pin: " + (a.pinned_schema_hash ? a.pinned_schema_hash.slice(0, 12) + "…" : "unpinned"));
      const del = el("button", "btn btn-sm", "Remove");
      del.onclick = async () => {
        try {
          await api("/api/accounts/" + encodeURIComponent(a.account_id), { method: "DELETE" });
          await refresh();
        } catch (e) {
          showToast(e.message, true);
        }
      };
      row.append(info, del);
      accountsEl.appendChild(row);

      const opt = document.createElement("option");
      opt.value = a.account_id;
      opt.textContent = a.account_id + " (" + a.display_name + ")";
      mapAcctEl.appendChild(opt);
    }

    const workspacesEl = document.getElementById("workspaces-list");
    const mapWsEl = document.getElementById("map-workspace");
    workspacesEl.replaceChildren();
    mapWsEl.replaceChildren();
    for (const w of state.workspaces) {
      const row = el("div", "row");
      const info = el("span", "", w.label + " — " + w.canonical_path + " [" + w.cache_mode + "]");
      const del = el("button", "btn btn-sm", "Remove");
      del.onclick = async () => {
        try {
          await api("/api/workspaces/" + encodeURIComponent(w.workspace_id), { method: "DELETE" });
          await refresh();
        } catch (e) {
          showToast(e.message, true);
        }
      };
      row.append(info, del);
      workspacesEl.appendChild(row);

      const opt = document.createElement("option");
      opt.value = w.workspace_id;
      opt.textContent = w.label + " (" + w.canonical_path + ")";
      mapWsEl.appendChild(opt);
    }

    const mappingsEl = document.getElementById("mappings-list");
    mappingsEl.replaceChildren();
    for (const m of state.mappings) {
      const row = el("div", "row");
      const info = el(
        "span",
        "",
        "[" + m.scope_kind + "] " + m.display_title + " (" + m.external_id + ") -> " + m.account_id
      );
      const del = el("button", "btn btn-sm", "Unbind");
      del.onclick = async () => {
        try {
          await api("/api/mappings/" + encodeURIComponent(m.mapping_id), { method: "DELETE" });
          await refresh();
        } catch (e) {
          showToast(e.message, true);
        }
      };
      row.append(info, del);
      mappingsEl.appendChild(row);
    }

    const auditEl = document.getElementById("audit-list");
    auditEl.replaceChildren();
    for (const log of state.auditLogs) {
      const row = el(
        "div",
        "row",
        log.ts + " | " + log.mode + " | " + log.tool_name + " | " + log.decision + " | " + log.bytes_returned + "B"
      );
      auditEl.appendChild(row);
    }
  }

  document.getElementById("account-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api("/api/accounts", {
        method: "POST",
        body: JSON.stringify(Object.fromEntries(fd.entries())),
      });
      e.target.reset();
      showToast("Account saved securely to OS Keychain.", false);
      await refresh();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("workspace-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api("/api/workspaces", {
        method: "POST",
        body: JSON.stringify(Object.fromEntries(fd.entries())),
      });
      e.target.reset();
      showToast("Workspace registered.", false);
      await refresh();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("mapping-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api("/api/mappings", {
        method: "POST",
        body: JSON.stringify(Object.fromEntries(fd.entries())),
      });
      e.target.reset();
      showToast("Scope mapping bound.", false);
      await refresh();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("shutdown-btn").addEventListener("click", async () => {
    try {
      await api("/api/shutdown", { method: "POST", body: "{}" });
      document.body.textContent = "Context Gateway Mapping UI shut down cleanly. You may close this tab.";
    } catch (err) {
      showToast(err.message, true);
    }
  });

  setInterval(() => {
    api("/api/heartbeat", { method: "POST", body: "{}" }).catch(() => {});
  }, 60000);

  refresh().catch((err) => showToast(err.message, true));
})();
`;

export const STYLES_CSS = `
:root { color-scheme: dark; font-family: system-ui, -apple-system, sans-serif; }
body { margin: 0; background: #0d1117; color: #e6edf3; }
.topbar { display: flex; justify-content: space-between; align-items: center; padding: 16px 24px; border-bottom: 1px solid #30363d; background: #161b22; }
.topbar h1 { margin: 0; font-size: 18px; }
.subtitle { margin: 2px 0 0; font-size: 12px; color: #8b949e; }
.topbar-actions { display: flex; gap: 12px; align-items: center; }
.badge { font-size: 12px; padding: 4px 8px; border-radius: 999px; background: #1f6feb22; color: #58a6ff; border: 1px solid #1f6feb55; }
.container { max-width: 480px; margin: 64px auto; padding: 0 16px; }
.grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; padding: 20px 24px; max-width: 1200px; margin: 0 auto; }
.card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }
.card.wide { grid-column: 1 / -1; }
.card h2 { margin: 0 0 12px; font-size: 15px; }
.form-stack { display: flex; flex-direction: column; gap: 8px; margin-bottom: 12px; }
.form-inline { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
input, select { background: #0d1117; color: #e6edf3; border: 1px solid #30363d; border-radius: 6px; padding: 7px 10px; font-size: 13px; }
.btn { background: #238636; color: #fff; border: 0; border-radius: 6px; padding: 8px 12px; cursor: pointer; font-size: 13px; font-weight: 600; }
.btn-danger { background: #da3633; }
.btn-sm { background: #30363d; padding: 4px 8px; font-size: 12px; }
.list { display: flex; flex-direction: column; gap: 6px; max-height: 260px; overflow-y: auto; }
.row { display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 6px 8px; background: #0d1117; border: 1px solid #21262d; border-radius: 6px; font-size: 12px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.toast { position: fixed; bottom: 16px; right: 16px; padding: 10px 14px; border-radius: 6px; background: #238636; color: #fff; font-size: 13px; }
.toast-err { background: #da3633; }
`;
