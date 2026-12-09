import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  BouncerDeviceClient,
  BouncerError,
  claimsToUser,
  createTemporaryAccount,
  solvePowChallenge,
  verifyAccessTokenWithJwks,
  verifyIdTokenWithJwks,
} from "../src/index.js";
import { fakeBouncer, formOf, generateTestKeyPair, isolatedClient, json, signJwt } from "./helpers.js";

const ISSUER = "https://bouncer.example";
const ORIGIN = "https://myapp.example";

function leadingZeroBits(buf: Uint8Array): number {
  let count = 0;
  for (const byte of buf) {
    if (byte === 0) {
      count += 8;
      continue;
    }
    for (let bit = 7; bit >= 0; bit--) {
      if ((byte & (1 << bit)) === 0) count++;
      else return count;
    }
  }
  return count;
}

describe("temporary accounts policy config", () => {
  it("emits temporary_accounts and non-default ttl, token format, and pow options", () => {
    const client = isolatedClient({
      origin: ORIGIN,
      nativeClients: true,
      temporaryAccounts: true,
      temporaryAccountTtlSec: 1800,
      temporaryTokenFormat: "short",
      temporaryAccountPow: "optional",
    });
    expect(client.policy.temporary_accounts).toBe(true);
    expect(client.policy.temporary_account_ttl_seconds).toBe(1800);
    expect(client.policy.temporary_token_format).toBe("short");
    expect(client.policy.temporary_account_pow).toBe("optional");
  });

  it("omits temporary policy fields when equal to their defaults", () => {
    const client = isolatedClient({
      origin: ORIGIN,
      nativeClients: true,
      temporaryAccounts: true,
      temporaryAccountTtlSec: 3600,
      temporaryTokenFormat: "default",
      temporaryAccountPow: "required",
    });
    expect(client.policy.temporary_accounts).toBe(true);
    expect(client.policy.temporary_account_ttl_seconds).toBeUndefined();
    expect(client.policy.temporary_token_format).toBeUndefined();
    expect(client.policy.temporary_account_pow).toBeUndefined();
  });

  it("rejects invalid temporary account policy combinations", () => {
    expect(() =>
      isolatedClient({
        origin: ORIGIN,
        temporaryAccounts: true,
      }),
    ).toThrow("temporaryAccounts needs nativeClients: true");

    expect(() =>
      isolatedClient({
        origin: ORIGIN,
        nativeClients: true,
        temporaryAccountTtlSec: 600,
      }),
    ).toThrow("temporaryAccountTtlSec needs temporaryAccounts: true");

    expect(() =>
      isolatedClient({
        origin: ORIGIN,
        nativeClients: true,
        temporaryTokenFormat: "short",
      }),
    ).toThrow("temporaryTokenFormat needs temporaryAccounts: true");

    expect(() =>
      isolatedClient({
        origin: ORIGIN,
        nativeClients: true,
        temporaryAccountPow: "optional",
      }),
    ).toThrow("temporaryAccountPow needs temporaryAccounts: true");

    expect(() =>
      isolatedClient({
        origin: ORIGIN,
        nativeClients: true,
        temporaryAccounts: true,
        temporaryTokenFormat: "tiny" as "short",
      }),
    ).toThrow('temporaryTokenFormat must be "default" or "short"');

    expect(() =>
      isolatedClient({
        origin: ORIGIN,
        nativeClients: true,
        temporaryAccounts: true,
        temporaryAccountPow: "none" as "optional",
      }),
    ).toThrow('temporaryAccountPow must be "required" or "optional"');

    expect(() =>
      isolatedClient({
        origin: ORIGIN,
        nativeClients: true,
        temporaryAccounts: true,
        temporaryAccountTtlSec: 120,
      }),
    ).toThrow("temporaryAccountTtlSec must be an integer between 300 and 86400");

    expect(() =>
      isolatedClient({
        origin: ORIGIN,
        nativeClients: true,
        temporaryAccounts: true,
        temporaryAccountTtlSec: 90000,
      }),
    ).toThrow("temporaryAccountTtlSec must be an integer between 300 and 86400");
  });
});

describe("solvePowChallenge", () => {
  it("finds a valid SHA-256 solution with the requested leading zero bits", async () => {
    const salt = "test-salt-abc123";
    const solution = await solvePowChallenge(salt, 10);
    expect(solution.length).toBeGreaterThan(0);
    const digest = createHash("sha256").update(`${salt}:${solution}`).digest();
    expect(leadingZeroBits(digest)).toBeGreaterThanOrEqual(10);
  });

  it("rejects invalid difficulty and honors AbortSignal", async () => {
    await expect(solvePowChallenge("salt", -1)).rejects.toThrow(BouncerError);
    await expect(solvePowChallenge("salt", 25)).rejects.toThrow(BouncerError);
    const ac = new AbortController();
    ac.abort();
    await expect(solvePowChallenge("salt", 12, ac.signal)).rejects.toMatchObject({ code: "aborted" });
  });
});

describe("createTemporaryAccount & refreshAccessToken", () => {
  it("discovers endpoints, solves PoW, verifies id_token, and maps temporary BouncerUser", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair("k1");
    const now = Math.floor(Date.now() / 1000);
    const tempExp = now + 3600;
    const idToken = await signJwt(
      {
        iss: ISSUER,
        sub: "usr_temp123",
        aud: ORIGIN,
        iat: now,
        exp: tempExp,
        auth_time: now,
        client_auth: "none",
        app_role: "member",
        role: "admin",
        roles: ["admin"],
        permissions: ["org:manage"],
        org_id: "org_temp123",
        org_name: "Agent Preview",
        temporary: true,
        temporary_expires_at: tempExp,
      },
      privateKey,
      "k1",
      "JWT",
    );

    const { fetchImpl, requests } = fakeBouncer(ISSUER, {
      "GET /.well-known/openid-configuration": () =>
        json({
          issuer: ISSUER,
          authorization_endpoint: `${ISSUER}/oauth/authorize`,
          token_endpoint: `${ISSUER}/oauth/token`,
          userinfo_endpoint: `${ISSUER}/oauth/userinfo`,
          jwks_uri: `${ISSUER}/.well-known/jwks.json`,
          revocation_endpoint: `${ISSUER}/oauth/revoke`,
          temporary_account_challenge_endpoint: `${ISSUER}/oauth/temporary/challenge`,
          temporary_account_endpoint: `${ISSUER}/oauth/temporary`,
          response_types_supported: ["code"],
          subject_types_supported: ["pairwise"],
          id_token_signing_alg_values_supported: ["ML-DSA-65"],
          scopes_supported: ["openid", "offline_access"],
          token_endpoint_auth_methods_supported: ["none"],
          code_challenge_methods_supported: ["S256"],
          claims_supported: ["sub", "temporary", "temporary_expires_at"],
        }),
      "GET /.well-known/jwks.json": () => json({ keys: [publicJwk] }),
      "POST /oauth/temporary/challenge": (req) => {
        expect(JSON.parse(req.body)).toEqual({ client_id: ORIGIN });
        return json({
          challenge: "chal_signed_1",
          algorithm: "sha256",
          salt: "salt_1",
          difficulty: 8,
          expires_in: 300,
        });
      },
      "POST /oauth/temporary": (req) => {
        const body = JSON.parse(req.body) as Record<string, string>;
        expect(body.client_id).toBe(ORIGIN);
        expect(body.challenge).toBe("chal_signed_1");
        expect(body.workspace_name).toBe("Agent Preview");
        expect(body.agent_name).toBe("Test CLI");
        const digest = createHash("sha256").update(`salt_1:${body.solution}`).digest();
        expect(leadingZeroBits(digest)).toBeGreaterThanOrEqual(8);
        return json({
          access_token: "bat_temp_access",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "openid offline_access",
          id_token: idToken,
          refresh_token: "brt_temp_refresh",
          temporary: true,
          temporary_expires_at: tempExp,
          claim_url: `${ISSUER}/claim?token=claim_abc`,
          org_id: "org_temp123",
        });
      },
    });

    const result = await createTemporaryAccount({
      issuer: ISSUER,
      clientId: ORIGIN,
      workspaceName: "Agent Preview",
      agentName: "Test CLI",
      fetch: fetchImpl,
    });

    expect(result.accessToken).toBe("bat_temp_access");
    expect(result.refreshToken).toBe("brt_temp_refresh");
    expect(result.temporary).toBe(true);
    expect(result.temporaryExpiresAt).toBe(tempExp);
    expect(result.claimUrl).toBe(`${ISSUER}/claim?token=claim_abc`);
    expect(result.orgId).toBe("org_temp123");
    expect(result.user).toMatchObject({
      sub: "usr_temp123",
      appRole: "member",
      isAdmin: false,
      role: "admin",
      orgId: "org_temp123",
      orgName: "Agent Preview",
      temporary: true,
      temporaryExpiresAt: tempExp,
    });
    expect(requests.map((r) => `${r.method} ${new URL(r.url).pathname}`)).toEqual([
      "GET /.well-known/openid-configuration",
      "POST /oauth/temporary/challenge",
      "POST /oauth/temporary",
      "GET /.well-known/jwks.json",
    ]);
  });

  it("handles unclaimed personal-mode responses without id_token in createTemporaryAccount and refreshAccessToken", async () => {
    const now = Math.floor(Date.now() / 1000);
    const tempExp = now + 3600;
    const { fetchImpl } = fakeBouncer(ISSUER, {
      "GET /.well-known/openid-configuration": () => json({ error: "not_found" }, 404),
      "POST /oauth/temporary/challenge": () =>
        json({
          challenge: "chal_personal",
          algorithm: "sha256",
          salt: "salt_personal",
          difficulty: 4,
          expires_in: 300,
        }),
      "POST /oauth/temporary": () =>
        json({
          access_token: "bat_personal_1",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "openid offline_access",
          refresh_token: "brt_personal_1",
          temporary: true,
          temporary_expires_at: tempExp,
          claim_url: `${ISSUER}/claim?token=claim_personal`,
        }),
      "POST /oauth/token": (req) => {
        const form = formOf(req);
        expect(form.grant_type).toBe("refresh_token");
        expect(form.refresh_token).toBe("brt_personal_1");
        expect(form.resource).toBe(`${ORIGIN}/api`);
        return json({
          access_token: "bat_personal_2",
          token_type: "Bearer",
          expires_in: 3500,
          scope: "openid offline_access",
          refresh_token: "brt_personal_2",
        });
      },
    });

    const deviceClient = new BouncerDeviceClient({
      clientId: ORIGIN,
      issuer: ISSUER,
      fetch: fetchImpl,
    });
    const temp = await deviceClient.createTemporaryAccount({ resource: `${ORIGIN}/api` });
    expect(temp.accessToken).toBe("bat_personal_1");
    expect(temp.idToken).toBeUndefined();
    expect(temp.user).toBeUndefined();
    expect(temp.orgId).toBeUndefined();
    expect(temp.temporary).toBe(true);

    const refreshed = await deviceClient.refreshAccessToken({
      refreshToken: temp.refreshToken!,
      resource: `${ORIGIN}/api`,
    });
    expect(refreshed.accessToken).toBe("bat_personal_2");
    expect(refreshed.refreshToken).toBe("brt_personal_2");
    expect(refreshed.idToken).toBeUndefined();
    expect(refreshed.user).toBeUndefined();
  });

  it("enforces temporary_expires_at in JWT verifiers and clamps appRole on temporary users", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair("k2");
    const now = Math.floor(Date.now() / 1000);
    const expiredTempId = await signJwt(
      {
        iss: ISSUER,
        sub: "usr_t",
        aud: ORIGIN,
        iat: now - 500,
        exp: now + 3000,
        app_role: "admin",
        role: "admin",
        temporary: true,
        temporary_expires_at: now - 120,
      },
      privateKey,
      "k2",
      "JWT",
    );
    await expect(
      verifyIdTokenWithJwks(expiredTempId, { keys: [publicJwk] }, { issuer: ISSUER, audience: ORIGIN, nowSec: now }),
    ).rejects.toMatchObject({ code: "token_expired" });

    const expiredTempAt = await signJwt(
      {
        iss: ISSUER,
        sub: "usr_t",
        aud: `${ORIGIN}/api`,
        client_id: ORIGIN,
        scope: "openid",
        actor_type: "user",
        iat: now - 500,
        exp: now + 3000,
        app_role: "member",
        role: "admin",
        temporary: true,
        temporary_expires_at: now - 120,
      },
      privateKey,
      "k2",
      "at+jwt",
    );
    await expect(
      verifyAccessTokenWithJwks(
        expiredTempAt,
        { keys: [publicJwk] },
        { issuer: ISSUER, resource: `${ORIGIN}/api`, nowSec: now },
      ),
    ).rejects.toMatchObject({ code: "token_expired" });

    const user = claimsToUser({
      iss: ISSUER,
      sub: "usr_t",
      aud: ORIGIN,
      iat: now,
      exp: now + 600,
      app_role: "admin",
      role: "admin",
      roles: ["admin"],
      temporary: true,
      temporary_expires_at: now + 600,
    });
    expect(user.appRole).toBe("member");
    expect(user.isAdmin).toBe(false);
    expect(user.temporary).toBe(true);
    expect(user.temporaryExpiresAt).toBe(now + 600);
  });

  it("provisionTemporaryAccount authenticates with app token, forwards Bouncer-Client-IP, and works without PoW", async () => {
    const SEED = new Uint8Array(32).fill(9);
    const tempExp = Math.floor(Date.now() / 1000) + 86400;
    let tempCalls = 0;

    const { fetchImpl, requests } = fakeBouncer(ISSUER, {
      "POST /oauth/token": (_req, call) =>
        json({ access_token: `bapp_${call}`, token_type: "Bearer", expires_in: 600 }),
      "POST /oauth/temporary": (req) => {
        tempCalls++;
        if (tempCalls === 1) {
          // Simulate expired cached app token -> client refreshes app token & retries once.
          return json({ error: "invalid_client", error_description: "expired" }, 401);
        }
        expect(req.headers.get("Authorization")).toBe("Bearer bapp_2");
        expect(req.headers.get("Bouncer-Client-IP")).toBe("203.0.113.55");
        expect(JSON.parse(req.body)).toEqual({
          client_id: ORIGIN,
          scope: "api",
          resource: `${ORIGIN}/api`,
          workspace_name: "Curl Space",
          agent_name: "curl",
          token_format: "short",
        });
        return json({
          access_token: "7K3M9P2Q4R8V",
          token_type: "Bearer",
          expires_in: 86400,
          scope: "api",
          temporary: true,
          temporary_expires_at: tempExp,
          claim_url: `${ISSUER}/claim?token=9W4X2Y6Z8A3B`,
          org_id: "org_short1",
        });
      },
    });

    const client = isolatedClient({
      issuer: ISSUER,
      origin: ORIGIN,
      originKey: { seed: SEED },
      orgs: true,
      nativeClients: true,
      temporaryAccounts: true,
      temporaryTokenFormat: "short",
      temporaryAccountPow: "optional",
      fetch: fetchImpl,
    });

    const res = await client.provisionTemporaryAccount({
      clientIp: "203.0.113.55",
      scope: "api",
      resource: `${ORIGIN}/api`,
      workspaceName: "Curl Space",
      agentName: "curl",
      tokenFormat: "short",
    });

    expect(res).toEqual({
      accessToken: "7K3M9P2Q4R8V",
      tokenType: "Bearer",
      expiresIn: 86400,
      scope: "api",
      temporary: true,
      temporaryExpiresAt: tempExp,
      claimUrl: `${ISSUER}/claim?token=9W4X2Y6Z8A3B`,
      orgId: "org_short1",
    });
    expect(requests.some((r) => r.url.includes("/oauth/temporary/challenge"))).toBe(false);

    // Keyless native client cannot call provisionTemporaryAccount (requires originKey).
    const native = isolatedClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });
    await expect(native.provisionTemporaryAccount()).rejects.toMatchObject({
      code: "invalid_config",
    });
  });
});
