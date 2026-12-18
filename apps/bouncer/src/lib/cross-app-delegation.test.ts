import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { installTestEnv } from "@/do/testing/harness";
import { introspectAccessToken } from "./access-tokens";
import { type AppPolicy, DEFAULT_APP_POLICY } from "./app-policy";
import { getAppForOrigin } from "./apps";
import { base64UrlEncode, sha256Base64Url } from "./crypto";
import { getMembershipStub, getRegistryStub, getUserStub } from "./db";
import { canonicalizeJson } from "./device-keys-core";
import {
  ACCESS_TOKEN_TYPE,
  HANDOFF_CODE_TOKEN_TYPE,
  REFRESH_TOKEN_TYPE,
  exchangeAuthorizationCode,
  exchangeDeviceCode,
  exchangeHandoffCode,
  exchangeRefreshToken,
  exchangeToken,
  issueAuthorizationCode,
  resolveOidcClient,
  resolveUserInfoFromAccessToken,
  revokeToken,
  startDeviceAuthorization,
  validateAuthorizeRequest,
} from "./oidc";

const policies = new Map<string, AppPolicy>();
const appKeys = new Map<string, Array<{ kid: string; alg: "ML-DSA-65"; public_key: string }>>();

vi.mock("./app-manifest", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./app-manifest")>();
  const load = async (clientId: string) => ({
    clientId,
    origin: clientId,
    keys: appKeys.get(clientId) ?? [],
    policy: policies.get(clientId) ?? DEFAULT_APP_POLICY,
  });
  const findKey = async (clientId: string, kid: string) => {
    const manifest = await load(clientId);
    const key = manifest.keys.find((k) => k.kid === kid);
    return key ? { manifest, key } : null;
  };
  return {
    ...actual,
    loadAppManifest: vi.fn(load),
    tryLoadAppManifest: vi.fn(load),
    findAppKey: vi.fn(findKey),
  };
});

const ISSUER = "https://bouncer.semistrict.com";
const tokenReq = new Request(`${ISSUER}/oauth/token`, { method: "POST" });
const deviceReq = new Request(`${ISSUER}/oauth/device_authorization`, { method: "POST" });
const introspectReq = new Request(`${ISSUER}/oauth/introspect`, { method: "POST" });

let seq = 0;
let LOOPIN: string;
let BROWSISH: string;
let UNTRUSTED: string;

function decodeJwtPayload(jwt: string): Record<string, unknown> {
  const parts = jwt.split(".");
  expect(parts).toHaveLength(3);
  const padded = parts[1].replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(Buffer.from(padded, "base64").toString("utf8")) as Record<string, unknown>;
}

function decodeJwtHeader(jwt: string): Record<string, unknown> {
  const parts = jwt.split(".");
  const padded = parts[0].replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(Buffer.from(padded, "base64").toString("utf8")) as Record<string, unknown>;
}

/** Builds a valid ML-DSA-87 device_keys JSON string and signed device_proof JWS for `clientId`. */
async function createDeviceKeyBundle(clientId: string, seedByte = 7) {
  const seed = new Uint8Array(32).fill(seedByte);
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  const keysObj = {
    suite: "lp2",
    key_id: `k_${seedByte}`,
    sig: { alg: "ML-DSA-87", pub: base64UrlEncode(publicKey) },
  };
  const keysJson = JSON.stringify(keysObj);
  const canonical = canonicalizeJson(keysObj);
  const keysSha = await sha256Base64Url(canonical);
  const now = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(
    new TextEncoder().encode(JSON.stringify({ alg: "ML-DSA-87", typ: "bouncer-device-proof+jwt" })),
  );
  const payload = base64UrlEncode(
    new TextEncoder().encode(
      JSON.stringify({
        iss: clientId,
        aud: `${ISSUER}/oauth/device_authorization`,
        iat: now,
        exp: now + 60,
        jti: `jti_test_${++seq}_${Math.random().toString(36).slice(2, 12)}`,
        device_keys_sha256: keysSha,
      }),
    ),
  );
  const signingInput = new TextEncoder().encode(`${header}.${payload}`);
  const sig = ml_dsa87.sign(signingInput, secretKey);
  return {
    deviceKeys: keysJson,
    deviceProof: `${header}.${payload}.${base64UrlEncode(sig)}`,
  };
}

function publicClientAuth(clientId: string) {
  return {
    clientId,
    clientSecret: null,
    clientAssertion: null,
    authMethod: "none" as const,
  };
}

async function createUser(email: string, dob?: string) {
  const user = await getRegistryStub().upsertUserByEmail(email, {
    defaultName: "Alice Example",
    touchLogin: false,
  });
  if (dob) {
    await getUserStub(user.id).updateProfileDetails({
      firstName: "Alice",
      lastName: "Example",
      dateOfBirth: dob,
    });
  }
  return (await getUserStub(user.id).getProfile())!;
}

/** Completes a keyed device login for Loopin requesting delegated access to `additionalResources`. */
async function completeKeyedDeviceLogin(params: {
  email: string;
  dob?: string;
  additionalResources?: string[];
  seedByte?: number;
}) {
  const user = await createUser(params.email, params.dob);
  const { deviceKeys, deviceProof } = await createDeviceKeyBundle(LOOPIN, params.seedByte ?? 11);
  const started = await startDeviceAuthorization({
    request: deviceReq,
    clientAuth: publicClientAuth(LOOPIN),
    scope: "openid offline_access",
    deviceName: "Loopin Chrome Extension",
    deviceKeys,
    deviceProof,
    additionalResources: params.additionalResources,
  });
  expect(started.device_fingerprint).toMatch(/^[0-9a-f]{4}(-[0-9a-f]{4}){4}$/);

  const deviceCodeHash = await sha256Base64Url(started.device_code);
  const approved = await getRegistryStub().updateDeviceCodeStatus({
    deviceCodeHash,
    fromStatus: "pending",
    toStatus: "approved",
    userId: user.id,
    authTime: Math.floor(Date.now() / 1000),
    shareName: false,
    orgId: null,
  });
  expect(approved).toBe(true);

  const tokens = await exchangeDeviceCode({
    request: tokenReq,
    deviceCode: started.device_code,
    clientAuth: publicClientAuth(LOOPIN),
  });
  return { user, tokens };
}

beforeEach(() => {
  installTestEnv();
  policies.clear();
  appKeys.clear();
  const id = ++seq;
  LOOPIN = `https://loopin-${id}.example.com`;
  BROWSISH = `https://browsish-${id}.example.com`;
  UNTRUSTED = `https://untrusted-${id}.example.com`;

  policies.set(LOOPIN, {
    ...DEFAULT_APP_POLICY,
    name: "Loopin",
    nativeClients: true,
  });
  policies.set(BROWSISH, {
    ...DEFAULT_APP_POLICY,
    name: "Browsish",
    accessTokenFormat: "jwt",
    trustedClients: [LOOPIN],
    roles: { editor: ["sessions:handoff", "sessions:read"] },
  });
  policies.set(UNTRUSTED, {
    ...DEFAULT_APP_POLICY,
    name: "Other App",
    trustedClients: [],
  });
});

describe("cross-app delegation (trusted_clients + RFC 8693 token exchange)", () => {
  it("mints a target-app at+jwt from a single keyed device login with pairwise target sub & aud", async () => {
    const { user, tokens } = await completeKeyedDeviceLogin({
      email: "alice@example.com",
      additionalResources: [BROWSISH],
    });
    expect(tokens.id_token).toEqual(expect.any(String));
    expect(tokens.refresh_token).toEqual(expect.any(String));
    expect(tokens.device_cert).toEqual(expect.any(String));

    const loopinClaims = decodeJwtPayload(tokens.id_token!);
    expect(loopinClaims.aud).toBe(LOOPIN);
    expect(loopinClaims.device_id).toMatch(/^dev_/);

    // Exchange Loopin's refresh token for Browsish (origin audience)
    const exchanged = await exchangeToken({
      request: tokenReq,
      subjectToken: tokens.refresh_token!,
      subjectTokenType: REFRESH_TOKEN_TYPE,
      resource: BROWSISH,
      clientAuth: publicClientAuth(LOOPIN),
    });
    expect(exchanged.token_type).toBe("Bearer");
    expect(exchanged.issued_token_type).toBe(ACCESS_TOKEN_TYPE);
    expect(exchanged.expires_in).toBe(3600);

    const header = decodeJwtHeader(exchanged.access_token);
    expect(header.typ).toBe("at+jwt");
    const claims = decodeJwtPayload(exchanged.access_token);
    expect(claims.iss).toBe(ISSUER);
    expect(claims.aud).toBe(BROWSISH);
    expect(claims.client_id).toBe(LOOPIN);
    expect(claims.client_auth).toBe("none");
    expect(claims.app_role).toBe("member");
    expect(claims.role).toBe("member");
    expect(claims.sub).toMatch(/^usr_/);
    // Pairwise sub MUST be Browsish's, NOT Loopin's!
    expect(claims.sub).not.toBe(loopinClaims.sub);
    // Device ID is strictly scoped to Loopin and never leaks onto Browsish tokens.
    expect(claims.device_id).toBeUndefined();

    // Direct Browsish login for the same user produces the EXACT same pairwise sub.
    policies.set(BROWSISH, { ...policies.get(BROWSISH)!, nativeClients: true });
    const directCode = await issueAuthorizationCode({
      client: await resolveOidcClient(BROWSISH, `${BROWSISH}/callback`),
      user,
      redirectUri: `${BROWSISH}/callback`,
      scope: "openid",
      nonce: null,
      codeChallenge: await sha256Base64Url("verifier-0123456789012345678901234567890123456789"),
      authTimeSec: Math.floor(Date.now() / 1000),
      shareName: false,
    });
    // Loopback native exchange for direct Browsish login
    const directNativeCode = await issueAuthorizationCode({
      client: await resolveOidcClient(BROWSISH, "http://127.0.0.1:4321/cb"),
      user,
      redirectUri: "http://127.0.0.1:4321/cb",
      scope: "openid",
      nonce: null,
      codeChallenge: await sha256Base64Url("verifier-0123456789012345678901234567890123456789"),
      authTimeSec: Math.floor(Date.now() / 1000),
      shareName: false,
    });
    expect(directCode).toBeTruthy();
    const directTokens = await exchangeAuthorizationCode({
      request: tokenReq,
      code: directNativeCode,
      redirectUri: "http://127.0.0.1:4321/cb",
      codeVerifier: "verifier-0123456789012345678901234567890123456789",
      clientAuth: publicClientAuth(BROWSISH),
    });
    expect(decodeJwtPayload(directTokens.id_token!).sub).toBe(claims.sub);

    // Exchanging again for a sub-path resource on Browsish reuses the unrotated refresh token!
    const handoffToken = await exchangeToken({
      request: tokenReq,
      subjectToken: tokens.refresh_token!,
      subjectTokenType: REFRESH_TOKEN_TYPE,
      resource: `${BROWSISH}/api/handoff`,
      clientAuth: publicClientAuth(LOOPIN),
    });
    const handoffClaims = decodeJwtPayload(handoffToken.access_token);
    expect(handoffClaims.aud).toBe(`${BROWSISH}/api/handoff`);
    expect(handoffClaims.sub).toBe(claims.sub);
    expect(handoffClaims.client_id).toBe(LOOPIN);
  });

  it("respects opaque access_token_format, introspects only for target app, and stops when trust is revoked", async () => {
    policies.set(BROWSISH, {
      ...DEFAULT_APP_POLICY,
      name: "Browsish",
      accessTokenFormat: "opaque",
      trustedClients: [LOOPIN],
    });

    const { tokens } = await completeKeyedDeviceLogin({
      email: "opaque@example.com",
      additionalResources: [BROWSISH],
    });
    const exchanged = await exchangeToken({
      request: tokenReq,
      subjectToken: tokens.refresh_token!,
      subjectTokenType: REFRESH_TOKEN_TYPE,
      resource: BROWSISH,
      clientAuth: publicClientAuth(LOOPIN),
    });
    expect(exchanged.access_token).toMatch(/^bat_/);

    const browsishApp = await getAppForOrigin(BROWSISH);
    const loopinApp = await getAppForOrigin(LOOPIN);

    // Browsish introspects it natively as active
    const browsishIntro = await introspectAccessToken({
      request: introspectReq,
      token: exchanged.access_token,
      resource: BROWSISH,
      caller: { clientId: BROWSISH, appId: browsishApp.id },
    });
    expect(browsishIntro).toMatchObject({
      active: true,
      aud: BROWSISH,
      client_id: LOOPIN,
      app_role: "member",
    });

    // Loopin CANNOT introspect a Browsish-audience token
    const loopinIntro = await introspectAccessToken({
      request: introspectReq,
      token: exchanged.access_token,
      resource: BROWSISH,
      caller: { clientId: LOOPIN, appId: loopinApp.id },
    });
    expect(loopinIntro).toEqual({ active: false });

    // UserInfo returns Browsish claims while trusted
    const uiBefore = await resolveUserInfoFromAccessToken(exchanged.access_token, tokenReq);
    expect(uiBefore?.sub).toBe(browsishIntro.active ? browsishIntro.sub : "");

    // Now Browsish removes Loopin from trusted_clients
    policies.set(BROWSISH, {
      ...DEFAULT_APP_POLICY,
      name: "Browsish",
      accessTokenFormat: "opaque",
      trustedClients: [],
    });

    // Further token exchanges fail immediately
    await expect(
      exchangeToken({
        request: tokenReq,
        subjectToken: tokens.refresh_token!,
        subjectTokenType: REFRESH_TOKEN_TYPE,
        resource: BROWSISH,
        clientAuth: publicClientAuth(LOOPIN),
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_target" });

    // Already-minted opaque token stops introspecting as active AND userinfo rejects it!
    const browsishIntroAfter = await introspectAccessToken({
      request: introspectReq,
      token: exchanged.access_token,
      resource: BROWSISH,
      caller: { clientId: BROWSISH, appId: browsishApp.id },
    });
    expect(browsishIntroAfter).toEqual({ active: false });
    expect(await resolveUserInfoFromAccessToken(exchanged.access_token, tokenReq)).toBeNull();
  });

  it("refuses delegation when target app does not list requesting client in trusted_clients", async () => {
    const { deviceKeys, deviceProof } = await createDeviceKeyBundle(LOOPIN, 22);
    await expect(
      startDeviceAuthorization({
        request: deviceReq,
        clientAuth: publicClientAuth(LOOPIN),
        scope: "openid offline_access",
        deviceKeys,
        deviceProof,
        additionalResources: [UNTRUSTED],
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_target" });

    await expect(
      resolveOidcClient(LOOPIN, "http://127.0.0.1:4321/cb", null, [UNTRUSTED]),
    ).rejects.toMatchObject({ errorCode: "invalid_target" });
  });

  it("refuses token exchange for targets not authorized during sign-in", async () => {
    const { tokens } = await completeKeyedDeviceLogin({
      email: "noconsent@example.com",
      // Did NOT request BROWSISH in additionalResources
      additionalResources: [],
    });

    await expect(
      exchangeToken({
        request: tokenReq,
        subjectToken: tokens.refresh_token!,
        subjectTokenType: REFRESH_TOKEN_TYPE,
        resource: BROWSISH,
        clientAuth: publicClientAuth(LOOPIN),
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_target" });
  });

  it("enforces target app waitlist, waitlist_mode, admin roles, and min_age", async () => {
    // Browsish is waitlisted (mode: bouncer) and has an admin email + min_age 18
    policies.set(BROWSISH, {
      ...DEFAULT_APP_POLICY,
      name: "Browsish",
      accessTokenFormat: "jwt",
      trustedClients: [LOOPIN],
      waitlist: true,
      waitlistMode: "bouncer",
      admins: ["boss@example.com"],
      minAge: 18,
    });

    // 1. Unapproved user with no DOB -> interaction_required (age gate checked first)
    const unapprovedNoDob = await completeKeyedDeviceLogin({
      email: "queued@example.com",
      additionalResources: [BROWSISH],
      seedByte: 31,
    });
    await expect(
      exchangeToken({
        request: tokenReq,
        subjectToken: unapprovedNoDob.tokens.refresh_token!,
        subjectTokenType: REFRESH_TOKEN_TYPE,
        resource: BROWSISH,
        clientAuth: publicClientAuth(LOOPIN),
      }),
    ).rejects.toMatchObject({ errorCode: "interaction_required", status: 403 });

    // 2. Underage user -> access_denied
    const underage = await completeKeyedDeviceLogin({
      email: "kid@example.com",
      dob: "2015-05-01",
      additionalResources: [BROWSISH],
      seedByte: 32,
    });
    await expect(
      exchangeToken({
        request: tokenReq,
        subjectToken: underage.tokens.refresh_token!,
        subjectTokenType: REFRESH_TOKEN_TYPE,
        resource: BROWSISH,
        clientAuth: publicClientAuth(LOOPIN),
      }),
    ).rejects.toMatchObject({ errorCode: "access_denied", status: 403 });

    // 3. Adult unapproved user under waitlist_mode: "bouncer" -> access_denied (waitlisted)
    const adultWaitlisted = await completeKeyedDeviceLogin({
      email: "adult-queued@example.com",
      dob: "1990-01-01",
      additionalResources: [BROWSISH],
      seedByte: 33,
    });
    await expect(
      exchangeToken({
        request: tokenReq,
        subjectToken: adultWaitlisted.tokens.refresh_token!,
        subjectTokenType: REFRESH_TOKEN_TYPE,
        resource: BROWSISH,
        clientAuth: publicClientAuth(LOOPIN),
      }),
    ).rejects.toMatchObject({ errorCode: "access_denied", status: 403 });

    // 4. Switch Browsish to waitlist_mode: "app" -> mints waitlisted: true, app_role: member
    policies.set(BROWSISH, { ...policies.get(BROWSISH)!, waitlistMode: "app" });
    const waitlistedRes = await exchangeToken({
      request: tokenReq,
      subjectToken: adultWaitlisted.tokens.refresh_token!,
      subjectTokenType: REFRESH_TOKEN_TYPE,
      resource: BROWSISH,
      clientAuth: publicClientAuth(LOOPIN),
    });
    const waitlistedClaims = decodeJwtPayload(waitlistedRes.access_token);
    expect(waitlistedClaims.waitlisted).toBe(true);
    expect(waitlistedClaims.app_role).toBe("member");
    expect(waitlistedClaims.permissions).toEqual([]);

    // 5. Approve that user on Browsish -> waitlisted disappears
    const browsishApp = await getAppForOrigin(BROWSISH);
    await getMembershipStub(browsishApp.id, "adult-queued@example.com").setStatus("approved");
    const approvedRes = await exchangeToken({
      request: tokenReq,
      subjectToken: adultWaitlisted.tokens.refresh_token!,
      subjectTokenType: REFRESH_TOKEN_TYPE,
      resource: BROWSISH,
      clientAuth: publicClientAuth(LOOPIN),
    });
    const approvedClaims = decodeJwtPayload(approvedRes.access_token);
    expect(approvedClaims.waitlisted).toBeUndefined();
    expect(approvedClaims.app_role).toBe("member");

    // 6. Target app admin (member in Loopin, admin in Browsish!) gets app_role: "admin" on Browsish
    const adminLogin = await completeKeyedDeviceLogin({
      email: "boss@example.com",
      dob: "1985-06-15",
      additionalResources: [BROWSISH],
      seedByte: 34,
    });
    expect(decodeJwtPayload(adminLogin.tokens.id_token!).app_role).toBe("member");
    const adminBrowsish = await exchangeToken({
      request: tokenReq,
      subjectToken: adminLogin.tokens.refresh_token!,
      subjectTokenType: REFRESH_TOKEN_TYPE,
      resource: BROWSISH,
      clientAuth: publicClientAuth(LOOPIN),
    });
    const adminClaims = decodeJwtPayload(adminBrowsish.access_token);
    expect(adminClaims.app_role).toBe("admin");
    expect(adminClaims.role).toBe("admin");
    expect(adminClaims.waitlisted).toBeUndefined();
  });

  it("preserves additionalResources across refresh rotations and stops on grant/device revocation", async () => {
    const { user, tokens } = await completeKeyedDeviceLogin({
      email: "revoke@example.com",
      additionalResources: [BROWSISH],
      seedByte: 41,
    });
    const deviceId = decodeJwtPayload(tokens.id_token!).device_id as string;

    // Rotate primary Loopin refresh token
    const refreshed = await exchangeRefreshToken({
      request: tokenReq,
      refreshToken: tokens.refresh_token!,
      clientAuth: publicClientAuth(LOOPIN),
    });
    expect(refreshed.refresh_token).toBeTruthy();
    expect(refreshed.device_cert).toBeTruthy();

    // Rotated refresh token STILL works for Browsish token exchange!
    const exchanged = await exchangeToken({
      request: tokenReq,
      subjectToken: refreshed.refresh_token!,
      subjectTokenType: REFRESH_TOKEN_TYPE,
      resource: BROWSISH,
      clientAuth: publicClientAuth(LOOPIN),
    });
    expect(decodeJwtPayload(exchanged.access_token).aud).toBe(BROWSISH);

    // Removing the certified device on Loopin immediately blocks further Browsish exchanges!
    const loopinApp = await getAppForOrigin(LOOPIN);
    const revokedFamilies = await getUserStub(user.id).revokeDevice(loopinApp.id, deviceId);
    expect(revokedFamilies).toBe(1);

    await expect(
      exchangeToken({
        request: tokenReq,
        subjectToken: refreshed.refresh_token!,
        subjectTokenType: REFRESH_TOKEN_TYPE,
        resource: BROWSISH,
        clientAuth: publicClientAuth(LOOPIN),
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_grant" });

    // Also test explicit /oauth/revoke on a second login
    const second = await completeKeyedDeviceLogin({
      email: "revoke2@example.com",
      additionalResources: [BROWSISH],
      seedByte: 42,
    });
    await revokeToken(second.tokens.refresh_token!);
    await expect(
      exchangeToken({
        request: tokenReq,
        subjectToken: second.tokens.refresh_token!,
        subjectTokenType: REFRESH_TOKEN_TYPE,
        resource: BROWSISH,
        clientAuth: publicClientAuth(LOOPIN),
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_grant" });
  });

  it("never rotates the subject token: exchanges leave it unspent, and a rotation's overlap covers a stale reader", async () => {
    const { tokens } = await completeKeyedDeviceLogin({
      email: "unrotated@example.com",
      additionalResources: [BROWSISH],
      seedByte: 43,
    });
    const exchange = (subjectToken: string) =>
      exchangeToken({
        request: tokenReq,
        subjectToken,
        subjectTokenType: REFRESH_TOKEN_TYPE,
        resource: BROWSISH,
        clientAuth: publicClientAuth(LOOPIN),
      });
    await exchange(tokens.refresh_token!);
    await exchange(tokens.refresh_token!);

    // A minute later the token still rotates as unused: an exchange that had spent it would make
    // this refresh a replay past the 30-second overlap, revoking the family.
    vi.useFakeTimers({ now: Date.now() + 60_000, toFake: ["Date"] });
    try {
      const rotated = await exchangeRefreshToken({
        request: tokenReq,
        refreshToken: tokens.refresh_token!,
        clientAuth: publicClientAuth(LOOPIN),
      });
      // A web session read just before that rotation still presents the previous token: Bouncer
      // accepts it within the overlap...
      expect(decodeJwtPayload((await exchange(tokens.refresh_token!)).access_token).aud).toBe(BROWSISH);
      // ...and past it, refuses it as a replay and revokes the family, as a refresh would.
      vi.setSystemTime(Date.now() + 31_000);
      await expect(exchange(tokens.refresh_token!)).rejects.toMatchObject({ errorCode: "invalid_grant" });
      await expect(exchange(rotated.refresh_token!)).rejects.toMatchObject({ errorCode: "invalid_grant" });
    } finally {
      vi.useRealTimers();
    }
  });

  it("supports authorization_code flow with additional_resources and requires offline_access", async () => {
    const user = await createUser("web@example.com");
    const redirectUri = "http://127.0.0.1:4321/cb";
    const client = await resolveOidcClient(LOOPIN, redirectUri, null, [BROWSISH]);
    expect(client.additionalResources).toEqual([BROWSISH]);
    expect(client.delegatedTargets).toHaveLength(1);
    expect(client.delegatedTargets[0].app.origin).toBe(BROWSISH);

    // Missing offline_access fails validation
    const verifier = "pkce-verifier-0123456789012345678901234567890123456789";
    const challenge = await sha256Base64Url(verifier);
    expect(() =>
      validateAuthorizeRequest(
        {
          clientId: LOOPIN,
          redirectUri,
          responseType: "code",
          scope: "openid",
          state: null,
          nonce: null,
          codeChallenge: challenge,
          codeChallengeMethod: "S256",
          prompt: null,
          loginHint: null,
          maxAge: null,
          additionalResources: [BROWSISH],
        },
        client,
      ),
    ).toThrow(/offline_access/);

    // With offline_access succeeds and exchanges cleanly
    const { effectiveScope } = validateAuthorizeRequest(
      {
        clientId: LOOPIN,
        redirectUri,
        responseType: "code",
        scope: "openid offline_access",
        state: null,
        nonce: null,
        codeChallenge: challenge,
        codeChallengeMethod: "S256",
        prompt: null,
        loginHint: null,
        maxAge: null,
        additionalResources: [BROWSISH],
      },
      client,
    );
    const code = await issueAuthorizationCode({
      client,
      user,
      redirectUri,
      scope: effectiveScope,
      nonce: null,
      codeChallenge: challenge,
      authTimeSec: Math.floor(Date.now() / 1000),
      shareName: false,
    });
    const tokens = await exchangeAuthorizationCode({
      request: tokenReq,
      code,
      redirectUri,
      codeVerifier: verifier,
      clientAuth: publicClientAuth(LOOPIN),
    });
    const browsish = await exchangeToken({
      request: tokenReq,
      subjectToken: tokens.refresh_token!,
      subjectTokenType: REFRESH_TOKEN_TYPE,
      resource: BROWSISH,
      clientAuth: publicClientAuth(LOOPIN),
    });
    expect(decodeJwtPayload(browsish.access_token)).toMatchObject({
      aud: BROWSISH,
      client_id: LOOPIN,
    });
  });

  it("mints a single-use web session handoff code and redeems it with private_key_jwt and mutual delegation", async () => {
    const browsishSeed = new Uint8Array(32).fill(42);
    const browsishKeypair = ml_dsa65.keygen(browsishSeed);
    const browsishKid = "pq_browsish_test";
    appKeys.set(BROWSISH, [
      { kid: browsishKid, alg: "ML-DSA-65", public_key: base64UrlEncode(browsishKeypair.publicKey) },
    ]);

    const signClientAssertion = (clientId: string, secretKey: Uint8Array, kid: string) => {
      const now = Math.floor(Date.now() / 1000);
      const header = base64UrlEncode(
        new TextEncoder().encode(JSON.stringify({ alg: "ML-DSA-65", typ: "JWT", kid })),
      );
      const payload = base64UrlEncode(
        new TextEncoder().encode(
          JSON.stringify({
            iss: clientId,
            sub: clientId,
            aud: `${ISSUER}/oauth/token`,
            iat: now,
            exp: now + 60,
            jti: `jti_assert_${++seq}_${Math.random().toString(36).slice(2, 12)}`,
          }),
        ),
      );
      const sig = ml_dsa65.sign(new TextEncoder().encode(`${header}.${payload}`), secretKey);
      return `${header}.${payload}.${base64UrlEncode(sig)}`;
    };

    // Mutual trust: Browsish trusts Loopin (and requires name), Loopin trusts Browsish.
    policies.set(LOOPIN, {
      ...DEFAULT_APP_POLICY,
      nativeClients: true,
      requestName: false,
      trustedClients: [BROWSISH],
    });
    policies.set(BROWSISH, {
      ...DEFAULT_APP_POLICY,
      nativeClients: true,
      requestName: true,
      trustedClients: [LOOPIN],
    });

    const user = await createUser("handoff@example.com");
    await getUserStub(user.id).updateProfileDetails({ firstName: "Ada", lastName: "Lovelace" });

    // 1. User signs in to Loopin device flow with additional_resources=[BROWSISH] and nameConsent=true
    const { deviceKeys, deviceProof } = await createDeviceKeyBundle(LOOPIN, 51);
    const started = await startDeviceAuthorization({
      request: deviceReq,
      clientAuth: publicClientAuth(LOOPIN),
      scope: "openid offline_access",
      deviceName: "Chrome",
      deviceKeys,
      deviceProof,
      additionalResources: [BROWSISH],
    });
    const deviceCodeHash = await sha256Base64Url(started.device_code);
    await getRegistryStub().updateDeviceCodeStatus({
      deviceCodeHash,
      fromStatus: "pending",
      toStatus: "approved",
      userId: user.id,
      authTime: Math.floor(Date.now() / 1000),
      shareName: true,
    });
    const loopinTokens = await exchangeDeviceCode({
      request: tokenReq,
      deviceCode: started.device_code,
      clientAuth: publicClientAuth(LOOPIN),
    });
    // Loopin itself does not request name, so Loopin's own ID token omits name claims.
    expect(decodeJwtPayload(loopinTokens.id_token!).given_name).toBeUndefined();

    // 2. Loopin exchanges its refresh token for a short-lived Browsish web handoff code (bhc_...)
    const handoff = await exchangeToken({
      request: tokenReq,
      subjectToken: loopinTokens.refresh_token!,
      subjectTokenType: REFRESH_TOKEN_TYPE,
      requestedTokenType: HANDOFF_CODE_TOKEN_TYPE,
      resource: BROWSISH,
      clientAuth: publicClientAuth(LOOPIN),
    });
    expect(handoff.issued_token_type).toBe(HANDOFF_CODE_TOKEN_TYPE);
    expect(handoff.token_type).toBe("N_A");
    expect(handoff.access_token).toMatch(/^bhc_/);
    expect(handoff.expires_in).toBe(60);

    // 3. Public client cannot redeem a handoff code (private_key_jwt is required)
    await expect(
      exchangeHandoffCode({
        request: tokenReq,
        code: handoff.access_token,
        clientAuth: publicClientAuth(BROWSISH),
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_client" });

    // 4. Browsish redeems the handoff code with private_key_jwt and asks for mutual Loopin delegation
    const browsishSession = await exchangeHandoffCode({
      request: tokenReq,
      code: handoff.access_token,
      additionalResources: [LOOPIN, UNTRUSTED],
      clientAuth: {
        clientId: BROWSISH,
        clientSecret: null,
        authMethod: "private_key_jwt",
        clientAssertion: signClientAssertion(BROWSISH, browsishKeypair.secretKey, browsishKid),
      },
    });
    expect(browsishSession.id_token).toBeTruthy();
    expect(browsishSession.refresh_token).toBeTruthy();
    const browsishIdClaims = decodeJwtPayload(browsishSession.id_token!);
    expect(browsishIdClaims).toMatchObject({
      aud: BROWSISH,
      given_name: "Ada",
      family_name: "Lovelace",
      name: "Ada Lovelace",
    });

    // 5. Handoff code is strictly single-use
    await expect(
      exchangeHandoffCode({
        request: tokenReq,
        code: handoff.access_token,
        clientAuth: {
          clientId: BROWSISH,
          clientSecret: null,
          authMethod: "private_key_jwt",
          clientAssertion: signClientAssertion(BROWSISH, browsishKeypair.secretKey, browsishKid),
        },
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_grant" });

    // 6. Browsish's newly minted refresh token can immediately exchange back to Loopin (mutual trust),
    //    but NOT to UNTRUSTED!
    const backToLoopin = await exchangeToken({
      request: tokenReq,
      subjectToken: browsishSession.refresh_token!,
      subjectTokenType: REFRESH_TOKEN_TYPE,
      resource: LOOPIN,
      clientAuth: {
        clientId: BROWSISH,
        clientSecret: null,
        authMethod: "private_key_jwt",
        clientAssertion: signClientAssertion(BROWSISH, browsishKeypair.secretKey, browsishKid),
      },
    });
    expect(backToLoopin.access_token).toBeTruthy();

    await expect(
      exchangeToken({
        request: tokenReq,
        subjectToken: browsishSession.refresh_token!,
        subjectTokenType: REFRESH_TOKEN_TYPE,
        resource: UNTRUSTED,
        clientAuth: {
          clientId: BROWSISH,
          clientSecret: null,
          authMethod: "private_key_jwt",
          clientAssertion: signClientAssertion(BROWSISH, browsishKeypair.secretKey, browsishKid),
        },
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_target" });
  });
});
