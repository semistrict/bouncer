import { describe, expect, it } from "vitest";
import {
  IMPERSONATION_FRESH_AUTH_MS,
  impersonationRequestError,
  type ImpersonationFacts,
  impersonatedTokenExp,
  impersonationRefusal,
  isEncryptedAppOrigin,
  isFreshEmailProof,
} from "./impersonation-core";

/** A user impersonation everything allows: an admin acting as a signed-in member, personal workspace. */
function userFacts(overrides: {
  policy?: boolean;
  origin?: boolean;
  actor?: Partial<ImpersonationFacts["actor"]>;
  target?: Partial<NonNullable<ImpersonationFacts["target"]>>;
  org?: ImpersonationFacts["org"];
} = {}): ImpersonationFacts {
  return {
    impersonationSupported: overrides.policy ?? true,
    encryptedOrigin: overrides.origin ?? true,
    actor: { userId: "u_admin", isAppAdmin: true, meetsMinAge: true, sessionLive: true, ...overrides.actor },
    kind: "user",
    target: {
      userId: "u_target",
      isAppAdmin: false,
      signedIn: true,
      allowed: true,
      personalSelectable: true,
      ...overrides.target,
    },
    org: overrides.org === undefined ? null : overrides.org,
  };
}

function orgFacts(overrides: Partial<ImpersonationFacts> = {}): ImpersonationFacts {
  return {
    impersonationSupported: true,
    encryptedOrigin: true,
    actor: { userId: "u_admin", isAppAdmin: true, meetsMinAge: true, sessionLive: true },
    kind: "org",
    org: { exists: true, targetActiveMember: false },
    ...overrides,
  };
}

describe("impersonationRefusal", () => {
  it("lets an app admin act as a signed-in member, personally or in one of their orgs", () => {
    expect(impersonationRefusal(userFacts())).toBeNull();
    expect(impersonationRefusal(userFacts({ org: { exists: true, targetActiveMember: true } }))).toBeNull();
  });

  it("refuses everything when the policy does not opt in, whoever asks", () => {
    expect(impersonationRefusal(userFacts({ policy: false }))).toBe("impersonation_disabled");
    expect(impersonationRefusal(orgFacts({ impersonationSupported: false }))).toBe("impersonation_disabled");
  });

  it("refuses anyone who is not an admin of the app: org admins, members and agents alike", () => {
    expect(impersonationRefusal(userFacts({ actor: { isAppAdmin: false } }))).toBe("actor_not_admin");
    expect(impersonationRefusal(orgFacts({ actor: { userId: "u_org_admin", isAppAdmin: false, meetsMinAge: true, sessionLive: true } }))).toBe(
      "actor_not_admin",
    );
  });

  it("refuses an actor under the app's minimum age", () => {
    expect(impersonationRefusal(userFacts({ actor: { meetsMinAge: false } }))).toBe("actor_not_allowed");
    expect(impersonationRefusal(orgFacts({ actor: { userId: "u_admin", isAppAdmin: true, meetsMinAge: false, sessionLive: true } }))).toBe(
      "actor_not_allowed",
    );
  });

  it("ends with the Bouncer session that started it", () => {
    expect(impersonationRefusal(userFacts({ actor: { sessionLive: false } }))).toBe("actor_signed_out");
  });

  it("refuses an app on plain http off loopback", () => {
    expect(impersonationRefusal(userFacts({ origin: false }))).toBe("insecure_origin");
  });

  it("never targets the actor, or any admin of the app (the superadmin included)", () => {
    expect(impersonationRefusal(userFacts({ target: { userId: "u_admin", isAppAdmin: true } }))).toBe("target_is_actor");
    expect(impersonationRefusal(userFacts({ target: { isAppAdmin: true } }))).toBe("target_is_admin");
  });

  it("only targets users who signed in to the app themselves and are allowed in it", () => {
    expect(impersonationRefusal(userFacts({ target: { signedIn: false } }))).toBe("target_not_signed_in");
    expect(impersonationRefusal(userFacts({ target: { allowed: false } }))).toBe("target_not_allowed");
  });

  it("only in an org of the app the target is an active member of", () => {
    expect(impersonationRefusal(userFacts({ org: { exists: false, targetActiveMember: false } }))).toBe("org_not_found");
    expect(impersonationRefusal(userFacts({ org: { exists: true, targetActiveMember: false } }))).toBe("target_not_in_org");
  });

  it("offers the personal workspace only when the target could select it themselves", () => {
    expect(impersonationRefusal(userFacts({ target: { personalSelectable: false } }))).toBe("workspace_not_selectable");
    expect(
      impersonationRefusal(userFacts({ target: { personalSelectable: false }, org: { exists: true, targetActiveMember: true } })),
    ).toBeNull();
  });

  it("lets an admin enter any existing org as themselves, member or not", () => {
    expect(impersonationRefusal(orgFacts())).toBeNull();
    expect(impersonationRefusal(orgFacts({ org: { exists: false, targetActiveMember: false } }))).toBe("org_not_found");
    expect(impersonationRefusal(orgFacts({ org: null }))).toBe("org_not_found");
  });
});

describe("isFreshEmailProof", () => {
  const now = 1_800_000_000_000;

  it("accepts only a recent magic link or emailed code in this browser", () => {
    expect(isFreshEmailProof({ authMethod: "email_link", createdAt: now - 1000 }, now)).toBe(true);
    expect(isFreshEmailProof({ authMethod: "email_code", createdAt: now - IMPERSONATION_FRESH_AUTH_MS }, now)).toBe(true);
  });

  it("refuses a stale proof, the polling handoff, scan-to-sign-in and sessions from before methods were recorded", () => {
    expect(isFreshEmailProof({ authMethod: "email_code", createdAt: now - IMPERSONATION_FRESH_AUTH_MS - 1 }, now)).toBe(false);
    expect(isFreshEmailProof({ authMethod: "email_poll", createdAt: now }, now)).toBe(false);
    expect(isFreshEmailProof({ authMethod: "transfer", createdAt: now }, now)).toBe(false);
    expect(isFreshEmailProof({ authMethod: null, createdAt: now }, now)).toBe(false);
  });
});

describe("isEncryptedAppOrigin", () => {
  it("is https, or loopback http", () => {
    expect(isEncryptedAppOrigin("https://app.example.com")).toBe(true);
    expect(isEncryptedAppOrigin("https://box.tail1234.ts.net")).toBe(true);
    expect(isEncryptedAppOrigin("http://localhost:8787")).toBe(true);
    expect(isEncryptedAppOrigin("http://127.0.0.1:3000")).toBe(true);
    expect(isEncryptedAppOrigin("http://10.0.0.5:8080")).toBe(false);
    expect(isEncryptedAppOrigin("http://app.internal")).toBe(false);
  });
});

describe("impersonatedTokenExp", () => {
  it("is ten minutes, never past the impersonation's end", () => {
    expect(impersonatedTokenExp(1000, 1_000_000 * 1000)).toBe(1600);
    expect(impersonatedTokenExp(1000, 1300 * 1000)).toBe(1300);
  });
});

describe("impersonationRequestError", () => {
  const valid = { scope: "openid offline_access", state: "s1", nonce: "n1" };

  it("accepts exactly the impersonation scope, with a state and a nonce", () => {
    expect(impersonationRequestError(valid)).toBeNull();
    expect(impersonationRequestError({ ...valid, scope: "offline_access openid" })).toBeNull();
  });

  it("refuses a resource, any other scope, and a missing state or nonce", () => {
    expect(impersonationRequestError({ ...valid, resource: "https://app.example.com/mcp" })?.code).toBe("invalid_target");
    expect(impersonationRequestError({ ...valid, scope: "openid" })?.code).toBe("invalid_scope");
    expect(impersonationRequestError({ ...valid, scope: "openid offline_access docs:write" })?.code).toBe("invalid_scope");
    expect(impersonationRequestError({ ...valid, state: "" })?.code).toBe("invalid_request");
    expect(impersonationRequestError({ scope: valid.scope, state: "s1" })?.code).toBe("invalid_request");
  });
});
