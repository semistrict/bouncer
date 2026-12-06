import { emailDomain, isValidEmail, normalizeEmail, normalizeEmailDomain } from "./email-address";

/**
 * Bouncer's global waitlist bypass: entries the superadmin lists so that their users skip the
 * waitlist of every app on Bouncer. It is Bouncer's only allowlist (apps' policies once had
 * `allowed_domains`, now retired). Each entry is either
 * an email address (`alice@example.com`, that address only) or an email domain (`acme.com`,
 * every address at exactly that domain, not its subdomains).
 */

export type WaitlistBypassKind = "email" | "domain";

/** `raw` as a bypass entry (a lowercased email or registrable domain), or null if it is neither. */
export function normalizeWaitlistBypassEntry(raw: string): string | null {
  const value = raw.trim().replace(/^@+/, "");
  if (!value.includes("@")) return normalizeEmailDomain(value);
  const email = normalizeEmail(value);
  return isValidEmail(email) ? email : null;
}

export function waitlistBypassKind(entry: string): WaitlistBypassKind {
  return entry.includes("@") ? "email" : "domain";
}

/** Whether `email` is listed itself, or by its domain, among normalized `entries`. */
export function matchesWaitlistBypass(entries: readonly string[], email: string): boolean {
  const normalized = normalizeEmail(email);
  const domain = emailDomain(normalized);
  return domain !== "" && (entries.includes(normalized) || entries.includes(domain));
}
