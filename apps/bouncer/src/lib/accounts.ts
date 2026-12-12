import {
  ACCOUNT_CHOICES_COOKIE_NAME,
  type AccountChoice,
  type AccountContext,
  CONSOLE_CONTEXT,
  MAX_SIGNED_IN_ACCOUNTS,
  type SessionCookie,
  accountChoicesCookieHeader,
  accountContextKey,
  chosenAccount,
  parseAccountChoices,
  pickAccount,
  readSessionCookies,
  sessionCookieChanges,
  sessionCookieName,
  withAccountChoice,
  withoutAccountChoice,
} from "./accounts-core";
import { type RecordAuditLogInput, recordAuditLog } from "./audit";
import { isSecureRequest, parseCookieHeader } from "./cookies";
import {
  type AuthSession,
  type AuthUser,
  type SessionWithUser,
  revokeSessionById,
  verifySessionToken,
} from "./sessions";

/**
 * The accounts signed in to the browser that sent a request, and the one each context uses
 * (accounts-core.ts has the model). Read once per request; every change returns the `Set-Cookie`
 * values that make it, for the caller to send.
 */

export interface SignedInAccount extends SessionWithUser {
  /** The session's raw token, as its cookie holds it. */
  token: string;
}

/** What a page shows of an account it offers to choose. */
export interface AccountSummary {
  id: string;
  email: string;
  name: string | null;
}

export function accountSummary(account: SessionWithUser): AccountSummary {
  return { id: account.user.id, email: account.user.email, name: account.user.name };
}

export class BrowserAccounts {
  private verified: Promise<SignedInAccount[]> | null = null;

  private constructor(
    private readonly request: Request,
    private cookies: SessionCookie[],
    private choices: AccountChoice[],
  ) {}

  static fromRequest(request: Request): BrowserAccounts {
    const cookies = parseCookieHeader(request.headers.get("cookie"));
    return new BrowserAccounts(
      request,
      readSessionCookies(cookies),
      parseAccountChoices(cookies[ACCOUNT_CHOICES_COOKIE_NAME]),
    );
  }

  /** Whether the request carried any session cookie at all (signed in or not). */
  get sentSessionCookies(): boolean {
    return this.cookies.length > 0;
  }

  /**
   * Every account signed in, oldest sign-in first: each cookie whose session is live and belongs to
   * the user its name says. A user with two cookies (one under the legacy name) counts once.
   */
  all(): Promise<SignedInAccount[]> {
    this.verified ??= Promise.all(
      this.cookies.map(async (cookie): Promise<SignedInAccount | null> => {
        const verified = await verifySessionToken(cookie.token);
        if (!verified || (cookie.userId !== null && cookie.userId !== verified.user.id)) return null;
        return { ...verified, token: cookie.token };
      }),
    ).then((found) => {
      const byUser = new Map<string, SignedInAccount>();
      for (const account of found) {
        if (!account) continue;
        const other = byUser.get(account.user.id);
        if (!other || other.session.createdAt < account.session.createdAt) {
          byUser.set(account.user.id, account);
        }
      }
      return [...byUser.values()].sort((a, b) => a.session.createdAt - b.session.createdAt);
    });
    return this.verified;
  }

  /** The signed-in account of `userId`, if it is one. */
  async get(userId: string): Promise<SignedInAccount | null> {
    return (await this.all()).find((a) => a.user.id === userId) ?? null;
  }

  /**
   * The account `context` uses (accounts-core.ts `pickAccount`): `requested` is the one the page
   * asks for (the user picked it there), `loginHint` an authorization request's.
   */
  async resolve(
    context: AccountContext,
    options: { requested?: string | null; loginHint?: string | null } = {},
  ): Promise<SignedInAccount | null> {
    const [accounts, key] = await Promise.all([this.all(), accountContextKey(context)]);
    return pickAccount(accounts, {
      ...options,
      chosen: chosenAccount(this.choices, key),
      whenUnchosen: context.kind === "console" ? "newest" : "ask",
    });
  }

  /**
   * The account a page acting for `context` uses: exactly the one it showed (`account`, while it is
   * still signed in here), so a choice changed in another tab never redirects a decision; without
   * one, `context`'s.
   */
  async forPage(context: AccountContext, account?: string | null): Promise<SignedInAccount | null> {
    return account ? this.get(account) : this.resolve(context);
  }

  /**
   * Adds a session just created for `user` to this browser, chosen for `context`. It replaces the
   * user's earlier session here (revoked: no cookie reaches it any more), and past
   * `MAX_SIGNED_IN_ACCOUNTS` the least recently used account is signed out.
   */
  async add(
    added: { user: AuthUser; session: AuthSession; rawToken: string },
    context: AccountContext,
  ): Promise<string[]> {
    const accounts = await this.all();
    const others = accounts.filter((a) => a.user.id !== added.user.id);
    const evicted = [...others]
      .sort((a, b) => a.session.lastSeenAt - b.session.lastSeenAt)
      .slice(0, Math.max(0, others.length - (MAX_SIGNED_IN_ACCOUNTS - 1)));
    const retired = [...accounts.filter((a) => a.user.id === added.user.id), ...evicted];
    await Promise.all(retired.map((a) => revokeSessionById(a.user.id, a.session.id)));

    const keep: SignedInAccount[] = [
      ...others.filter((a) => !evicted.includes(a)),
      { user: added.user, session: added.session, token: added.rawToken },
    ];
    return [...this.keepSessions(keep), ...(await this.choose(context, added.user.id))];
  }

  /** Signs the accounts of `userIds` out of this browser: their sessions end, their cookies go. */
  async signOut(userIds: Iterable<string>): Promise<{ signedOut: SignedInAccount[]; setCookies: string[] }> {
    const leaving = new Set(userIds);
    const accounts = await this.all();
    const signedOut = accounts.filter((a) => leaving.has(a.user.id));
    await Promise.all(signedOut.map((a) => revokeSessionById(a.user.id, a.session.id)));
    const sessionCookies = this.keepSessions(accounts.filter((a) => !leaving.has(a.user.id)));
    // Forget a stale console choice so a later app sign-in as the signed-out account never jumps
    // Bouncer's own pages back to it; app choices stay so apps still ask rather than silently switch.
    const consoleKey = await accountContextKey(CONSOLE_CONTEXT);
    const consoleChosen = chosenAccount(this.choices, consoleKey);
    const choiceCookies =
      consoleChosen && leaving.has(consoleChosen) ? await this.forget(CONSOLE_CONTEXT) : [];
    return {
      signedOut,
      setCookies: [...sessionCookies, ...choiceCookies],
    };
  }

  /** Remembers that `context` uses the account of `userId` (which must be signed in here). */
  async choose(context: AccountContext, userId: string): Promise<string[]> {
    const key = await accountContextKey(context);
    if (chosenAccount(this.choices, key) === userId && this.choices[0]?.context === key) return [];
    this.choices = withAccountChoice(this.choices, key, userId);
    return [accountChoicesCookieHeader(this.choices, isSecureRequest(this.request))];
  }

  /** Forgets which account `context` used, without signing any account out of Bouncer. */
  async forget(context: AccountContext): Promise<string[]> {
    const key = await accountContextKey(context);
    if (chosenAccount(this.choices, key) === null) return [];
    this.choices = withoutAccountChoice(this.choices, key);
    return [accountChoicesCookieHeader(this.choices, isSecureRequest(this.request))];
  }

  /** Makes this browser hold exactly the sessions of `keep`, one cookie each. */
  private keepSessions(keep: SignedInAccount[]): string[] {
    const setCookies = sessionCookieChanges({
      present: this.cookies,
      keep: keep.map((a) => ({
        userId: a.user.id,
        token: a.token,
        rememberMe: a.session.rememberMe,
        expiresAt: a.session.expiresAt,
      })),
      now: Date.now(),
      secure: isSecureRequest(this.request),
    });
    this.cookies = keep.map((a) => ({
      name: sessionCookieName(a.user.id),
      token: a.token,
      userId: a.user.id,
    }));
    this.verified = Promise.resolve(
      [...keep].sort((a, b) => a.session.createdAt - b.session.createdAt),
    );
    return setCookies;
  }
}

/** The account Bouncer's own pages (the console, scanning, invitations) use, if any is signed in. */
export function getConsoleAccount(request: Request): Promise<SignedInAccount | null> {
  return BrowserAccounts.fromRequest(request).resolve(CONSOLE_CONTEXT);
}

/** Audits each account signed out of a browser; `metadata.via` says what signed it out. */
export async function recordSignOut(
  accounts: readonly SignedInAccount[],
  request: Request,
  metadata: RecordAuditLogInput["metadata"],
): Promise<void> {
  await Promise.all(
    accounts.map((a) =>
      recordAuditLog({
        action: "session.logout",
        category: "session",
        actor: { type: "user", id: a.user.id, email: a.user.email, label: a.user.email },
        target: { type: "session", id: a.session.id, label: a.user.email },
        request,
        metadata,
      }),
    ),
  );
}
