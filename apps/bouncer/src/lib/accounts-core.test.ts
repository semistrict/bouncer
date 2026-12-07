import { describe, expect, it } from "vitest";
import {
  MAX_ACCOUNT_CHOICES,
  accountContextForReturnTo,
  accountContextKey,
  clientContext,
  parseAccountChoices,
  pickAccount,
  readSessionCookies,
  serializeAccountChoices,
  sessionCookieChanges,
  withAccountChoice,
} from "./accounts-core";

function account(id: string, email: string, createdAt: number) {
  return { user: { id, email }, session: { createdAt } };
}

const alice = account("u_alice", "alice@example.com", 1_000);
const bob = account("u_bob", "bob@example.com", 2_000);

describe("readSessionCookies", () => {
  it("reads one cookie per account and the legacy cookie, ignoring others and odd names", () => {
    expect(
      readSessionCookies({
        bouncer_session: "legacy",
        bouncer_session_u_alice: "a",
        "bouncer_session_u_b@d": "x",
        bouncer_session_u_empty: "",
        bouncer_accounts: "console:u_alice",
        other: "y",
      }),
    ).toEqual([
      { name: "bouncer_session", token: "legacy", userId: null },
      { name: "bouncer_session_u_alice", token: "a", userId: "u_alice" },
    ]);
  });
});

describe("account choices", () => {
  it("round-trips, most recent first, one per context", () => {
    let choices = withAccountChoice([], "console", "u_alice");
    choices = withAccountChoice(choices, "cAAAA", "u_bob");
    choices = withAccountChoice(choices, "console", "u_bob");
    expect(choices).toEqual([
      { context: "console", userId: "u_bob" },
      { context: "cAAAA", userId: "u_bob" },
    ]);
    expect(parseAccountChoices(serializeAccountChoices(choices))).toEqual(choices);
  });

  it("drops malformed and repeated entries", () => {
    expect(parseAccountChoices("console:u_a.bad.c1:u_b:x.console:u_c.c2:u b.c3:u_d")).toEqual([
      { context: "console", userId: "u_a" },
      { context: "c3", userId: "u_d" },
    ]);
    expect(parseAccountChoices(undefined)).toEqual([]);
  });

  it("keeps only the most recent choices", () => {
    let choices = withAccountChoice([], "c0", "u_x");
    for (let i = 1; i <= MAX_ACCOUNT_CHOICES + 5; i++) choices = withAccountChoice(choices, `c${i}`, "u_x");
    expect(choices).toHaveLength(MAX_ACCOUNT_CHOICES);
    expect(choices[0].context).toBe(`c${MAX_ACCOUNT_CHOICES + 5}`);
  });

  it("keys a client by a short hash of its client_id, apart from the console", async () => {
    const key = await accountContextKey(clientContext("https://app.example.com"));
    expect(key).toMatch(/^c[A-Za-z0-9_-]{16}$/);
    expect(await accountContextKey(clientContext("https://other.example.com"))).not.toBe(key);
    expect(await accountContextKey({ kind: "console" })).toBe("console");
  });
});

describe("accountContextForReturnTo", () => {
  it("continues to the client of an authorization or impersonation, else Bouncer's own pages", () => {
    expect(accountContextForReturnTo("/authorize?client_id=https%3A%2F%2Fapp.example.com&scope=openid")).toEqual(
      clientContext("https://app.example.com"),
    );
    expect(accountContextForReturnTo("/impersonate?client_id=bpa_x")).toEqual(clientContext("bpa_x"));
    expect(accountContextForReturnTo("/authorize")).toEqual({ kind: "console" });
    expect(accountContextForReturnTo("/device?code=ABCD-EFGH")).toEqual({ kind: "console" });
    expect(accountContextForReturnTo("/")).toEqual({ kind: "console" });
  });
});

describe("pickAccount", () => {
  const both = [alice, bob];

  it("prefers the account the page asks for, then the login hint, then the context's choice", () => {
    expect(pickAccount(both, { requested: "u_alice", loginHint: "bob@example.com", chosen: "u_bob", whenUnchosen: "ask" })).toBe(alice);
    expect(pickAccount(both, { loginHint: " Bob@Example.com ", chosen: "u_alice", whenUnchosen: "ask" })).toBe(bob);
    expect(pickAccount(both, { chosen: "u_alice", whenUnchosen: "ask" })).toBe(alice);
    // Asked-for accounts that are not signed in are passed over.
    expect(pickAccount(both, { requested: "u_gone", loginHint: "gone@example.com", chosen: "u_bob", whenUnchosen: "ask" })).toBe(bob);
  });

  it("lets an app use a lone account, and asks when there are several", () => {
    expect(pickAccount([alice], { chosen: null, whenUnchosen: "ask" })).toBe(alice);
    expect(pickAccount(both, { chosen: null, whenUnchosen: "ask" })).toBeNull();
    expect(pickAccount([], { chosen: null, whenUnchosen: "ask" })).toBeNull();
  });

  it("never moves an app whose account was signed out to another one", () => {
    expect(pickAccount([bob], { chosen: "u_alice", whenUnchosen: "ask" })).toBeNull();
  });

  it("gives Bouncer's own pages the latest sign-in when nothing (signed in) was chosen", () => {
    expect(pickAccount(both, { chosen: null, whenUnchosen: "newest" })).toBe(bob);
    expect(pickAccount([alice, bob], { chosen: "u_gone", whenUnchosen: "newest" })).toBe(bob);
    expect(pickAccount([], { chosen: null, whenUnchosen: "newest" })).toBeNull();
  });
});

describe("sessionCookieChanges", () => {
  const now = 1_000_000;
  const keepAlice = { userId: "u_alice", token: "ta", rememberMe: true, expiresAt: now + 60_000 };
  const keepBob = { userId: "u_bob", token: "tb", rememberMe: false, expiresAt: now + 60_000 };

  it("sets new cookies, leaves unchanged ones, and clears what is no longer kept", () => {
    const headers = sessionCookieChanges({
      present: [
        { name: "bouncer_session_u_alice", token: "ta", userId: "u_alice" },
        { name: "bouncer_session_u_carol", token: "tc", userId: "u_carol" },
      ],
      keep: [keepAlice, keepBob],
      now,
      secure: true,
    });
    expect(headers).toEqual([
      "bouncer_session_u_bob=tb; Path=/; HttpOnly; SameSite=Lax; Secure",
      "bouncer_session_u_carol=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    ]);
  });

  it("moves the legacy cookie under the account's own name, for as long as its session lasts", () => {
    const headers = sessionCookieChanges({
      present: [{ name: "bouncer_session", token: "ta", userId: null }],
      keep: [keepAlice],
      now,
      secure: false,
    });
    expect(headers).toEqual([
      "bouncer_session_u_alice=ta; Path=/; HttpOnly; SameSite=Lax; Max-Age=60",
      "bouncer_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    ]);
  });
});
