# Sandboxing Recipes: Neutralizing the Same-User Bash Bypass

An MCP server cannot sandbox a coding agent's own bash/terminal tool. If a coding agent runs directly as your host user with unrestricted shell access, a prompt-injected agent could attempt to read `~/.config/context-gateway/gateway.db`, invoke `context-gateway` with another `--workspace`, or inspect sibling repositories.

**Containment Rule:** Run the coding agent inside an OS sandbox or container that mounts **only the active project repository** and cannot access `~/.config/context-gateway` (`%LOCALAPPDATA%\context-gateway`), the OS keychain, or sibling repos—while `context-gateway mcp` runs on the host side of the stdio pipe (or inside a separate privileged broker).

---

## 1. Linux (`bubblewrap`)

```bash
bwrap \
  --ro-bind /usr /usr \
  --ro-bind /bin /bin \
  --ro-bind /lib /lib \
  --ro-bind /lib64 /lib64 \
  --dev /dev \
  --proc /proc \
  --tmpfs /tmp \
  --bind "$PWD" "$PWD" \
  --chdir "$PWD" \
  --unshare-pid \
  --die-with-parent \
  -- <your-coding-agent>
```

Notice `$HOME/.config/context-gateway` and sibling project folders are not bound into the agent's namespace.

---

## 2. macOS (`sandbox-exec` Seatbelt Profile)

Save as `agent-sandbox.sb`:

```scheme
(version 1)
(allow default)
(deny file-read* file-write*
  (subpath (string-append (param "HOME") "/.config/context-gateway"))
  (subpath (string-append (param "HOME") "/Library/Keychains"))
  (subpath (string-append (param "HOME") "/Documents/other-repos")))
```

Launch the agent inside that profile while keeping `context-gateway mcp` on the host side of the stdio transport.

---

## 3. Docker / DevContainer

Mount **only** the single active project directory into the container:

```yaml
services:
  dev-agent:
    image: mcr.microsoft.com/devcontainers/typescript-node:24
    volumes:
      - .:/workspace:cached
    working_dir: /workspace
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
```

Keep `gateway.db` and OS Keychain credentials strictly on the host machine; expose only the host-spawned stdio MCP pipe to the container.
