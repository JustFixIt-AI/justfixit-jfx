/**
 * Denied Paths Configuration
 *
 * Loadable security policy for file operation restrictions.
 * Import this module and call `loadDeniedPathsConfig()` to override defaults.
 *
 * To customize: modify the default config below or load from an external
 * source at runtime via `loadDeniedPathsConfig()`.
 */

// ─── Types ───────────────────────────────────────────────────────

export interface DeniedPathsConfig {
  /** Paths that must NEVER be read, written, or deleted. */
  denied_paths: string[];

  /** Additional paths denied specifically for read operations (credentials, keys). */
  denied_read_paths: string[];

  /** File extension patterns denied for read operations (e.g., ".env", ".pem"). */
  denied_read_extensions: string[];

  /** Filename patterns denied for read operations (e.g., "id_rsa", "credentials.json"). */
  denied_read_filenames: string[];
}

// ─── Default Configuration ───────────────────────────────────────

export const defaultDeniedPathsConfig: DeniedPathsConfig = {
  denied_paths: [
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/boot",
    "/boot/grub",
    "/boot/efi",
    "/System/Library",
    "C:\\Windows\\System32\\config\\SAM",
    "C:\\Windows\\System32\\config\\SYSTEM",
    "C:\\Windows\\System32\\config\\SECURITY",
    "C:\\bootmgr",
    "C:\\Boot",
  ],

  denied_read_paths: [
    "~/.ssh",
    "/root/.ssh",
    "~/.gnupg",
    "~/.aws/credentials",
    "~/.aws/config",
    "~/.config/gcloud",
    "~/.kube/config",
    "~/.docker/config.json",
    "~/Library/Keychains",
    "/Library/Keychains",
    "C:\\Users\\*\\AppData\\Local\\Microsoft\\Credentials",
    "C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Credentials",
    "C:\\Users\\*\\.ssh",
    "C:\\Users\\*\\.aws\\credentials",
  ],

  denied_read_extensions: [
    ".env",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".keychain",
    ".keychain-db",
    ".jks",
  ],

  denied_read_filenames: [
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "credentials.json",
    "service-account.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
  ],
};

// ─── Runtime config (mutable singleton) ──────────────────────────

let activeConfig: DeniedPathsConfig = { ...defaultDeniedPathsConfig };

/**
 * Load a custom denied paths configuration, replacing the defaults.
 * Call this at startup to customize the security policy.
 */
export function loadDeniedPathsConfig(config: Partial<DeniedPathsConfig>): void {
  activeConfig = {
    denied_paths: config.denied_paths ?? defaultDeniedPathsConfig.denied_paths,
    denied_read_paths: config.denied_read_paths ?? defaultDeniedPathsConfig.denied_read_paths,
    denied_read_extensions:
      config.denied_read_extensions ?? defaultDeniedPathsConfig.denied_read_extensions,
    denied_read_filenames:
      config.denied_read_filenames ?? defaultDeniedPathsConfig.denied_read_filenames,
  };
}

/** Reset to default configuration (useful for testing). */
export function resetDeniedPathsConfig(): void {
  activeConfig = { ...defaultDeniedPathsConfig };
}

/** Get the currently active configuration. */
export function getDeniedPathsConfig(): Readonly<DeniedPathsConfig> {
  return activeConfig;
}
