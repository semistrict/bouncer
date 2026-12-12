import { beforeEach, describe, expect, it } from "vitest";
import { installTestEnv } from "@/do/testing/harness";
import { BrowserAccounts } from "./accounts";
import {
  CONSOLE_CONTEXT,
  MAX_SIGNED_IN_ACCOUNTS,
  clientContext,
  sessionCookieName,
} from "./accounts-core";
import { upsertUserByEmail } from "./auth";
import { parseCookieHeader } from "./cookies";
import { type AuthUser, createSession, verifySessionToken } from "./sessions";

/**
 * A browser: the cookies Bouncer set on it, sent back with each request, as a browser keeps them
 * (a cleared cookie goes; any other replaces its namesake).
 */
class Browser {
  readonly jar = new Map<string, string>();

  request(): Request {
    const cookie = [...this.jar].map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("; ");
    return new Request("https://bouncer.example.com/", { headers: cookie ? { cookie } : {} });
  }

  accounts(): BrowserAccounts {
    return BrowserAccounts.fromRequest(this.request());
  }

  apply(setCookies: readonly string[]): void {
    for (const header of setCookies) {
      const [pair] = header.split(";");
      const [name, value] = Object.entries(parseCookieHeader(pair))[0];
      if (/Max-Age=0\b/.test(header)) this.jar.delete(name);
      else this.jar.set(name, value);
    }
  }

  async signIn(user: AuthUser, context = CONSOLE_CONTEXT): Promise<string> {
    const { session, rawToken } = await createSession({ user, rememberMe: false, authMethod: "email_code" });
    this.apply(await this.accounts().add({ user, session, rawToken }, context));
    return rawToken;
  }

  async emails(): Promise<string[]> {
    return (await this.accounts().all()).map((a) => a.user.email);
  }
}

const APP_A = clientContext("https://a.example.com");
const APP_B = clientContext("https://b.example.com");

describe("BrowserAccounts", () => {
  let alice: AuthUser;
  let bob: AuthUser;

  beforeEach(async () => {
    installTestEnv();
    alice = await upsertUserByEmail("alice@example.com");
    bob = await upsertUserByEmail("bob@example.com");
  });

  it("keeps several accounts signed in, each app using the one chosen for it", async () => {
    const browser = new Browser();
    await browser.signIn(alice);
    await browser.signIn(bob, APP_B);
    expect(await browser.emails()).toEqual(["alice@example.com", "bob@example.com"]);

    // A sign-in for app B chose bob there only; Bouncer's own pages kept alice.
    expect((await browser.accounts().resolve(CONSOLE_CONTEXT))?.user.id).toBe(alice.id);
    expect((await browser.accounts().resolve(APP_B))?.user.id).toBe(bob.id);
    // App A chose nobody yet: with two accounts, the user is asked.
    expect(await browser.accounts().resolve(APP_A)).toBeNull();

    browser.apply(await browser.accounts().choose(APP_A, alice.id));
    browser.apply(await browser.accounts().choose(CONSOLE_CONTEXT, bob.id));
    expect((await browser.accounts().resolve(APP_A))?.user.id).toBe(alice.id);
    expect((await browser.accounts().resolve(APP_B))?.user.id).toBe(bob.id);
    expect((await browser.accounts().resolve(CONSOLE_CONTEXT))?.user.id).toBe(bob.id);
  });

  it("replaces a user's earlier session when they sign in again, revoking it", async () => {
    const browser = new Browser();
    const first = await browser.signIn(alice);
    const second = await browser.signIn(alice);
    expect(await browser.emails()).toEqual(["alice@example.com"]);
    expect(browser.jar.get(sessionCookieName(alice.id))).toBe(second);
    expect(await verifySessionToken(first)).toBeNull();
  });

  it("signs one account out, leaving the others", async () => {
    const browser = new Browser();
    const aliceToken = await browser.signIn(alice);
    await browser.signIn(bob);
    const { signedOut, setCookies } = await browser.accounts().signOut([alice.id]);
    browser.apply(setCookies);
    expect(signedOut.map((a) => a.user.email)).toEqual(["alice@example.com"]);
    expect(await browser.emails()).toEqual(["bob@example.com"]);
    expect(await verifySessionToken(aliceToken)).toBeNull();
  });

  it("reads the single cookie from before several accounts, and moves it under its new name", async () => {
    const browser = new Browser();
    const { rawToken } = await createSession({ user: alice, rememberMe: true, authMethod: "email_link" });
    browser.jar.set("bouncer_session", rawToken);
    expect(await browser.emails()).toEqual(["alice@example.com"]);
    expect((await browser.accounts().resolve(APP_A))?.user.id).toBe(alice.id);

    await browser.signIn(bob);
    expect(browser.jar.has("bouncer_session")).toBe(false);
    expect(browser.jar.get(sessionCookieName(alice.id))).toBe(rawToken);
    expect(await browser.emails()).toEqual(["alice@example.com", "bob@example.com"]);
  });

  it("ignores a cookie whose name says another user, and clears dead ones at the next change", async () => {
    const browser = new Browser();
    const { rawToken } = await createSession({ user: alice, rememberMe: false, authMethod: "email_link" });
    browser.jar.set(sessionCookieName(bob.id), rawToken);
    browser.jar.set(sessionCookieName("u_dead"), "not-a-token");
    expect(await browser.emails()).toEqual([]);

    await browser.signIn(alice);
    expect([...browser.jar.keys()].filter((k) => k.startsWith("bouncer_session"))).toEqual([
      sessionCookieName(alice.id),
    ]);
  });

  it("signs the least recently used account out past the limit", async () => {
    const browser = new Browser();
    const users: AuthUser[] = [];
    for (let i = 0; i <= MAX_SIGNED_IN_ACCOUNTS; i++) {
      users.push(await upsertUserByEmail(`user${i}@example.com`));
      await browser.signIn(users[i]);
    }
    const emails = await browser.emails();
    expect(emails).toHaveLength(MAX_SIGNED_IN_ACCOUNTS);
    expect(emails).not.toContain("user0@example.com");
  });

  it("forgets an app's account choice without signing anyone out of Bouncer", async () => {
    const browser = new Browser();
    await browser.signIn(alice);
    await browser.signIn(bob, APP_B);
    expect((await browser.accounts().resolve(APP_B))?.user.id).toBe(bob.id);

    browser.apply(await browser.accounts().forget(APP_B));
    expect(await browser.emails()).toEqual(["alice@example.com", "bob@example.com"]);
    expect(await browser.accounts().resolve(APP_B)).toBeNull();
    expect((await browser.accounts().resolve(CONSOLE_CONTEXT))?.user.id).toBe(alice.id);
    // Forgetting an unchosen context is a no-op.
    expect(await browser.accounts().forget(APP_B)).toEqual([]);
  });

  it("uses exactly the account a page showed, while it is signed in", async () => {
    const browser = new Browser();
    await browser.signIn(alice);
    await browser.signIn(bob, APP_A);
    expect((await browser.accounts().forPage(APP_A, alice.id))?.user.id).toBe(alice.id);
    expect((await browser.accounts().forPage(APP_A))?.user.id).toBe(bob.id);
    expect(await browser.accounts().forPage(APP_A, "u_gone")).toBeNull();
  });

  it("forgets a stale console choice on sign-out without moving apps whose account signed out", async () => {
    const browser = new Browser();
    await browser.signIn(alice);
    await browser.signIn(bob);
    browser.apply(await browser.accounts().choose(APP_A, alice.id));
    browser.apply(await browser.accounts().choose(CONSOLE_CONTEXT, alice.id));

    // Signing alice out drops the console choice (now falls back to bob) while keeping APP_A's
    // choice so APP_A asks rather than silently moving to bob.
    const { setCookies } = await browser.accounts().signOut([alice.id]);
    browser.apply(setCookies);
    expect((await browser.accounts().resolve(CONSOLE_CONTEXT))?.user.id).toBe(bob.id);
    expect(await browser.accounts().resolve(APP_A)).toBeNull();

    // Signing alice back in for APP_A later must not hijack Bouncer's console away from bob.
    await browser.signIn(alice, APP_A);
    expect((await browser.accounts().resolve(APP_A))?.user.id).toBe(alice.id);
    // Console had no explicit choice after alice left; both bob (created earlier) and alice (newer) exist,
    // and crucially console:u_alice was cleared rather than lingering as a ghost choice.
    expect(browser.jar.get("bouncer_accounts") ?? "").not.toContain("console:");
  });
});
