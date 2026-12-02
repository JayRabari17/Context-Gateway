import { AsyncEntry } from "@napi-rs/keyring";

export interface SecretStore {
  getSecret(ref: string): Promise<string | null>;
  setSecret(ref: string, value: string): Promise<void>;
  deleteSecret(ref: string): Promise<boolean>;
}

const DEFAULT_SERVICE = "com.jayrabari.context-gateway";

/**
 * OS Keychain-backed secret store via @napi-rs/keyring
 * (Windows Credential Manager, macOS Keychain, Linux Secret Service).
 */
export class KeyringSecretStore implements SecretStore {
  private readonly serviceName: string;

  constructor(serviceName = DEFAULT_SERVICE) {
    this.serviceName = serviceName;
  }

  private entry(ref: string): AsyncEntry {
    const options =
      process.platform === "linux" ? { linux: { store: "secret-service" as const } } : undefined;
    return new AsyncEntry(this.serviceName, ref, options);
  }

  async getSecret(ref: string): Promise<string | null> {
    return this.entry(ref).getPassword();
  }

  async setSecret(ref: string, value: string): Promise<void> {
    await this.entry(ref).setPassword(value);
  }

  async deleteSecret(ref: string): Promise<boolean> {
    return this.entry(ref).deleteCredential();
  }
}

/**
 * In-memory secret store for isolated unit & security tests.
 */
export class MemorySecretStore implements SecretStore {
  private readonly map = new Map<string, string>();

  async getSecret(ref: string): Promise<string | null> {
    return this.map.get(ref) ?? null;
  }

  async setSecret(ref: string, value: string): Promise<void> {
    this.map.set(ref, value);
  }

  async deleteSecret(ref: string): Promise<boolean> {
    return this.map.delete(ref);
  }
}
