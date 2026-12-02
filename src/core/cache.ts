import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { SecretStore } from "../storage/secrets.js";

export interface L1CacheEntry<T> {
  value: T;
  expiresAtMs: number;
}

/**
 * Workspace-scoped L1 in-memory LRU cache with strict TTL expiration.
 * Keys must always be prefixed with `workspaceId` so entries never cross
 * workspace boundaries.
 */
export class L1MemoryCache<T = unknown> {
  private readonly store = new Map<string, L1CacheEntry<T>>();
  private readonly maxEntries: number;

  constructor(maxEntries = 256) {
    this.maxEntries = maxEntries;
  }

  static buildKey(workspaceId: string, contextId: string, suffix = ""): string {
    return `${workspaceId}:${contextId}:${suffix}`;
  }

  get(key: string, nowMs = Date.now()): T | undefined {
    const entry = this.store.get(key);
    if (!entry) return undefined;
    if (nowMs >= entry.expiresAtMs) {
      this.store.delete(key);
      return undefined;
    }
    this.store.delete(key);
    this.store.set(key, entry);
    return entry.value;
  }

  set(key: string, value: T, ttlSeconds: number, nowMs = Date.now()): void {
    if (ttlSeconds <= 0) return;
    if (this.store.has(key)) {
      this.store.delete(key);
    } else if (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }
    this.store.set(key, {
      value,
      expiresAtMs: nowMs + ttlSeconds * 1000,
    });
  }

  clearWorkspace(workspaceId: string): void {
    const prefix = `${workspaceId}:`;
    for (const key of this.store.keys()) {
      if (key.startsWith(prefix)) {
        this.store.delete(key);
      }
    }
  }

  clearAll(): void {
    this.store.clear();
  }
}

const L2_KEY_REF = "l2_cache_master_key";

/**
 * Optional L2 AES-256-GCM encrypted SQLite cache (opt-in per workspace via `cache_mode = 'encrypted_disk'`).
 * Master encryption key lives strictly in OS Keychain (`SecretStore`).
 */
export class L2EncryptedSqliteCache {
  private cachedKey: Buffer | null = null;

  constructor(
    private readonly db: DatabaseSync,
    private readonly secretStore: SecretStore
  ) {}

  static buildCacheKey(
    workspaceId: string,
    accountId: string,
    scopeKind: string,
    externalId: string,
    querySuffix = ""
  ): string {
    return crypto
      .createHash("sha256")
      .update(`${workspaceId}\0${accountId}\0${scopeKind}\0${externalId}\0${querySuffix}`, "utf8")
      .digest("hex");
  }

  private async getOrCreateKey(): Promise<Buffer> {
    if (this.cachedKey) return this.cachedKey;
    const existing = await this.secretStore.getSecret(L2_KEY_REF);
    if (existing) {
      const decoded = Buffer.from(existing, "base64");
      if (decoded.length === 32) {
        this.cachedKey = decoded;
        return decoded;
      }
    }
    const fresh = crypto.randomBytes(32);
    await this.secretStore.setSecret(L2_KEY_REF, fresh.toString("base64"));
    this.cachedKey = fresh;
    return fresh;
  }

  async get(
    workspaceId: string,
    cacheKey: string,
    nowEpochSec = Math.floor(Date.now() / 1000)
  ): Promise<string | undefined> {
    const row = this.db
      .prepare(
        `SELECT iv_b64, auth_tag_b64, ciphertext_b64, expires_at
         FROM encrypted_cache
         WHERE cache_key = ? AND workspace_id = ?`
      )
      .get(cacheKey, workspaceId) as
      | {
          iv_b64: string;
          auth_tag_b64: string;
          ciphertext_b64: string;
          expires_at: number;
        }
      | undefined;

    if (!row) return undefined;
    if (nowEpochSec >= row.expires_at) {
      this.db
        .prepare("DELETE FROM encrypted_cache WHERE cache_key = ?")
        .run(cacheKey);
      return undefined;
    }

    const key = await this.getOrCreateKey();
    const iv = Buffer.from(row.iv_b64, "base64");
    const authTag = Buffer.from(row.auth_tag_b64, "base64");
    const ciphertext = Buffer.from(row.ciphertext_b64, "base64");

    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(Buffer.from(`${workspaceId}:${cacheKey}`, "utf8"));
    decipher.setAuthTag(authTag);

    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plaintext.toString("utf8");
  }

  async set(
    workspaceId: string,
    cacheKey: string,
    plaintext: string,
    ttlSeconds: number,
    nowEpochSec = Math.floor(Date.now() / 1000)
  ): Promise<void> {
    if (ttlSeconds <= 0) return;
    const key = await this.getOrCreateKey();
    const iv = crypto.randomBytes(12);

    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(Buffer.from(`${workspaceId}:${cacheKey}`, "utf8"));

    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const authTag = cipher.getAuthTag();
    const expiresAt = nowEpochSec + ttlSeconds;

    this.db
      .prepare(
        `INSERT INTO encrypted_cache (cache_key, workspace_id, iv_b64, auth_tag_b64, ciphertext_b64, expires_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(cache_key) DO UPDATE SET
           workspace_id = excluded.workspace_id,
           iv_b64 = excluded.iv_b64,
           auth_tag_b64 = excluded.auth_tag_b64,
           ciphertext_b64 = excluded.ciphertext_b64,
           expires_at = excluded.expires_at`
      )
      .run(
        cacheKey,
        workspaceId,
        iv.toString("base64"),
        authTag.toString("base64"),
        ciphertext.toString("base64"),
        expiresAt
      );
  }

  pruneExpired(nowEpochSec = Math.floor(Date.now() / 1000)): number {
    const res = this.db
      .prepare("DELETE FROM encrypted_cache WHERE expires_at <= ?")
      .run(nowEpochSec);
    return Number(res.changes ?? 0);
  }
}
