const USERNAME_KV_PREFIX = "uname:";
const USERNAME_RE = /^[a-z0-9](?:[a-z0-9_-]{1,30}[a-z0-9])$/;

export function usernameKvKey(appId: string, normalizedUsername: string): string {
  return `${USERNAME_KV_PREFIX}${appId}:${normalizedUsername}`;
}

/**
 * Normalizes and validates a per-app username (`3`–`32` chars, lowercase letters/digits/`_`/`-`,
 * starting and ending with a letter or digit). Strips an optional leading `@`.
 */
export function normalizeUsername(raw: string): string {
  const clean = raw.trim().replace(/^@+/, "").toLowerCase();
  if (!clean) {
    throw new Error("Username is required");
  }
  if (clean.length < 3 || clean.length > 32) {
    throw new Error("Username must be between 3 and 32 characters");
  }
  if (!USERNAME_RE.test(clean)) {
    throw new Error(
      "Username may only contain letters, numbers, underscores, and hyphens (and must start and end with a letter or number)",
    );
  }
  return clean;
}
