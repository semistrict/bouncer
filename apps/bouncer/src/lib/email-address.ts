import { isBarePublicSuffix } from "./host-display";

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function isValidEmail(email: string): boolean {
  const normalized = normalizeEmail(email);
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized) && normalized.length <= 254;
}

/** The lowercase domain part of an email address, or `""` when there is none. */
export function emailDomain(email: string): string {
  const normalized = normalizeEmail(email);
  const at = normalized.lastIndexOf("@");
  return at > 0 ? normalized.slice(at + 1) : "";
}

const DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/**
 * `raw` as an email domain (lowercased, a leading `@` dropped), or null unless it is a
 * registrable domain such as `acme.com`: never a bare public suffix like `com` or `github.io`,
 * which would match every address under it.
 */
export function normalizeEmailDomain(raw: string): string | null {
  const domain = raw.trim().toLowerCase().replace(/^@+/, "");
  return DOMAIN_RE.test(domain) && !isBarePublicSuffix(domain) ? domain : null;
}
