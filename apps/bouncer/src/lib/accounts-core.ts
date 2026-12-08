import { sha256Base64Url } from "./crypto";
import { normalizeEmail } from "./email-address";
import { serializeClearedCookie, serializeCookie } from "./cookies";

/**
 * Several accounts signed in to one browser, each app using the one chosen for it (the pure parts;
 * accounts.ts reads and writes them).
 *
 * Every signed-in account has a cookie of its own, `bouncer_session_<userId>`, holding its session
 * token for that session's lifetime (a "remember me" session persists, any other ends with the
 * browser). One cookie per user: signing in again as someone replaces theirs. `bouncer_session`, the
 * single cookie from before several accounts, is read as one more account and moved under its new
 * name by the next change.
 *
 * `bouncer_accounts` remembers which account each context uses: Bouncer's own pages (the console,
 * scanning, invitations), and every OAuth client on its own, so choosing an account for one app
 * changes no other. A sign-in chooses the new account for where it continues: the app whose
 * authorization (or impersonation) asked for it, else Bouncer's own pages.
 */

export const SESSION_COOKIE_PREFIX = "bouncer_session_";
export const LEGACY_SESSION_COOKIE_NAME = "bouncer_session";
export const ACCOUNT_CHOICES_COOKIE_NAME = "bouncer_accounts";

/** Signing in to one more evicts the least recently used. */
export const MAX_SIGNED_IN_ACCOUNTS = 10;
/** The contexts remembered, most recently chosen first. */
export const MAX_ACCOUNT_CHOICES = 32;
/** How long the choices are kept: a choice is a preference, not a credential. */
export const ACCOUNT_CHOICES_MAX_AGE_SEC = 400 * 24 * 60 * 60;

/** User ids (`u_` + base64url) and context keys: safe in a cookie name and in `bouncer_accounts`. */
const ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export function sessionCookieName(userId: string): string {
  if (!ID_PATTERN.test(userId)) throw new Error("Invalid user id for a session cookie");
  return `${SESSION_COOKIE_PREFIX}${userId}`;
}

export interface SessionCookie {
  name: string;
  token: string;
  /** The user its name says it is for; null for the legacy cookie, known only once verified. */
  userId: string | null;
}

/** The session cookies among a request's cookies. */
export function readSessionCookies(cookies: Record<string, string>): SessionCookie[] {
  const found: SessionCookie[] = [];
  for (const [name, token] of Object.entries(cookies)) {
    if (!token) continue;
    if (name === LEGACY_SESSION_COOKIE_NAME) {
      found.push({ name, token, userId: null });
    } else if (name.startsWith(SESSION_COOKIE_PREFIX)) {
      const userId = name.slice(SESSION_COOKIE_PREFIX.length);
      if (ID_PATTERN.test(userId)) found.push({ name, token, userId });
    }
  }
  return found;
}

// --- Contexts and choices ---

/** Who uses an account: Bouncer's own pages, or one OAuth client (by `client_id`). */
export type AccountContext = { kind: "console" } | { kind: "client"; clientId: string };

export const CONSOLE_CONTEXT: AccountContext = { kind: "console" };

export function clientContext(clientId: string): AccountContext {
  return { kind: "client", clientId };
}

/** The context's key in `bouncer_accounts`: a client's is a hash, so the cookie stays small. */
export async function accountContextKey(context: AccountContext): Promise<string> {
  if (context.kind === "console") return "console";
  return `c${(await sha256Base64Url(`bouncer-account-context:${context.clientId}`)).slice(0, 16)}`;
}

/**
 * The context a sign-in continues to (`returnTo` is already a path on Bouncer): the client of an
 * authorization or impersonation request, else Bouncer's own pages.
 */
export function accountContextForReturnTo(returnTo: string): AccountContext {
  const url = new URL(returnTo, "https://bouncer.invalid");
  const clientId = url.searchParams.get("client_id");
  if ((url.pathname === "/authorize" || url.pathname === "/impersonate") && clientId) {
    return clientContext(clientId);
  }
  return CONSOLE_CONTEXT;
}

export interface AccountChoice {
  context: string;
  userId: string;
}

/** `bouncer_accounts`: `<context>:<userId>` pairs joined by `.`, most recent first. */
export function parseAccountChoices(value: string | undefined): AccountChoice[] {
  const choices: AccountChoice[] = [];
  const seen = new Set<string>();
  for (const entry of (value ?? "").split(".")) {
    const [context, userId, ...rest] = entry.split(":");
    if (rest.length > 0 || !context || !userId) continue;
    if (!ID_PATTERN.test(context) || !ID_PATTERN.test(userId) || seen.has(context)) continue;
    seen.add(context);
    choices.push({ context, userId });
    if (choices.length === MAX_ACCOUNT_CHOICES) break;
  }
  return choices;
}

export function serializeAccountChoices(choices: readonly AccountChoice[]): string {
  return choices.map((c) => `${c.context}:${c.userId}`).join(".");
}

export function chosenAccount(choices: readonly AccountChoice[], context: string): string | null {
  return choices.find((c) => c.context === context)?.userId ?? null;
}

/** `choices` with `userId` chosen for `context`, as the most recent choice. */
export function withAccountChoice(
  choices: readonly AccountChoice[],
  context: string,
  userId: string,
): AccountChoice[] {
  return [{ context, userId }, ...choices.filter((c) => c.context !== context)].slice(
    0,
    MAX_ACCOUNT_CHOICES,
  );
}

/** `choices` without any remembered account for `context`. */
export function withoutAccountChoice(
  choices: readonly AccountChoice[],
  context: string,
): AccountChoice[] {
  return choices.filter((c) => c.context !== context);
}

// --- Picking an account ---

export interface AccountLike {
  user: { id: string; email: string };
  session: { createdAt: number };
}

/**
 * The account a context uses, from the accounts signed in: the one the page asks for, else the one
 * the request's `login_hint` names, else the one chosen for the context. Without a choice, a lone
 * account. Otherwise Bouncer's own pages (`whenUnchosen: "newest"`) use the latest sign-in, and an
 * app (`"ask"`) gets null: the user chooses. An app whose chosen account was signed out asks too,
 * rather than moving to another account unannounced.
 */
export function pickAccount<A extends AccountLike>(
  accounts: readonly A[],
  params: {
    requested?: string | null;
    loginHint?: string | null;
    chosen: string | null;
    whenUnchosen: "newest" | "ask";
  },
): A | null {
  const byId = (id: string | null | undefined) =>
    (id && accounts.find((a) => a.user.id === id)) || null;
  const hinted = params.loginHint
    ? (accounts.find((a) => a.user.email === normalizeEmail(params.loginHint!)) ?? null)
    : null;
  const picked = byId(params.requested) ?? hinted ?? byId(params.chosen);
  if (picked) return picked;
  if (params.whenUnchosen === "ask") {
    return params.chosen === null && accounts.length === 1 ? accounts[0] : null;
  }
  return accounts.reduce<A | null>(
    (newest, a) => (newest && newest.session.createdAt >= a.session.createdAt ? newest : a),
    null,
  );
}

// --- Set-Cookie ---

export interface KeptSession {
  userId: string;
  token: string;
  rememberMe: boolean;
  expiresAt: number;
}

/**
 * The `Set-Cookie` values that turn the session cookies a request sent (`present`) into one cookie
 * per kept session: set where missing or different, cleared where no longer kept (signed out,
 * replaced, dead, or the legacy name).
 */
export function sessionCookieChanges(params: {
  present: readonly SessionCookie[];
  keep: readonly KeptSession[];
  now: number;
  secure: boolean;
}): string[] {
  const { secure } = params;
  const headers: string[] = [];
  const kept = new Set<string>();
  for (const s of params.keep) {
    const name = sessionCookieName(s.userId);
    kept.add(name);
    if (params.present.some((c) => c.name === name && c.token === s.token)) continue;
    headers.push(
      serializeCookie(name, s.token, {
        secure,
        // A "remember me" session's cookie lasts as long as the session; any other, the browser session.
        maxAgeSec: s.rememberMe ? (s.expiresAt - params.now) / 1000 : undefined,
      }),
    );
  }
  for (const c of params.present) {
    if (!kept.has(c.name)) headers.push(serializeClearedCookie(c.name, { secure }));
  }
  return headers;
}

export function accountChoicesCookieHeader(choices: readonly AccountChoice[], secure: boolean): string {
  return choices.length === 0
    ? serializeClearedCookie(ACCOUNT_CHOICES_COOKIE_NAME, { secure })
    : serializeCookie(ACCOUNT_CHOICES_COOKIE_NAME, serializeAccountChoices(choices), {
        secure,
        maxAgeSec: ACCOUNT_CHOICES_MAX_AGE_SEC,
      });
}
