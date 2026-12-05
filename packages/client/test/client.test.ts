import { describe, expect, it, vi } from "vitest";
import {
  BouncerClient,
  BouncerError,
  PQ_AUTH_SCHEME,
  computeBouncerPolicy,
  createBouncerClientCache,
  fetchJwks,
  generateOriginKeyPair,
  hashAdminEmail,
  hashAllowedDomain,
  signAppAuthToken,
  verifyAccessToken,
  verifyAccessTokenWithJwks,
  verifyAppAuthToken,
  verifyIdTokenWithJwks,
} from "../src/index.js";
import { generateTestKeyPair, isolatedClient, requestUrl, signJwt } from "./helpers.js";

describe("@bouncer/client", () => {
  it("computes deterministic origin-salted admin hashes and canonical policy_hash", async () => {
    const h1 = await hashAdminEmail("https://app.example.com", "Alice@Example.com ");
    const h2 = await hashAdminEmail("https://app.example.com", "alice@example.com");
    const hOtherOrigin = await hashAdminEmail("https://other.example.com", "alice@example.com");

    expect(h1).toBe(h2);
    expect(h1).not.toBe(hOtherOrigin);

    const p1 = await computeBouncerPolicy({
      origin: "https://app.example.com",
      waitlist: true,
      admins: ["bob@example.com", "alice@example.com", "ALICE@example.com"],
    });
    const p2 = await computeBouncerPolicy({
      origin: "https://app.example.com",
      waitlist: true,
      admins: ["alice@example.com", "bob@example.com"],
    });

    expect(p1.policyHash).toBe(p2.policyHash);
    expect(p1.encoded).toBe(p2.encoded);
    expect(p1.policy.admin_hashes).toHaveLength(2);
    // Plaintext admin emails must never appear in the encoded bouncer_policy
    expect(p1.canonicalJson).not.toContain("alice@example.com");
    expect(p1.encoded).not.toContain("alice");
  });

  it("registers config via POST /oauth/config, caches config_id in memory, and puts config_id in authorize URL", async () => {
    let configCalls = 0;
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://bouncer.semistrict.com/oauth/config") {
        configCalls++;
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        expect(body.origin).toBe("https://demo.example.com");
        expect(body.waitlist).toBe(true);
        expect(body.admins).toEqual(["admin@example.com"]);
        return new Response(JSON.stringify({ config_id: "cfg_cached_1", created: true }), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    };

    const client = isolatedClient({
      origin: "https://demo.example.com",
      redirectUri: "https://demo.example.com/callback",
      waitlist: true,
      admins: ["admin@example.com"],
      offlineAccess: true,
      fetch: mockFetch,
    });

    const auth1 = await client.createAuthorizationUrl();
    const auth2 = await client.createAuthorizationUrl();
    expect(configCalls).toBe(1); // cached in memory!
    expect(auth1.configId).toBe("cfg_cached_1");
    expect(auth2.configId).toBe("cfg_cached_1");

    const u = new URL(auth1.url);
    expect(u.origin).toBe("https://bouncer.semistrict.com");
    expect(u.pathname).toBe("/oauth/authorize");
    expect(u.searchParams.get("client_id")).toBe("https://demo.example.com");
    expect(u.searchParams.get("redirect_uri")).toBe("https://demo.example.com/callback");
    expect(u.searchParams.get("scope")).toBe("openid offline_access");
    expect(u.searchParams.get("code_challenge_method")).toBe("S256");
    expect(u.searchParams.get("nonce")).toBeNull();
    expect(u.searchParams.get("config_id")).toBe("cfg_cached_1");
    expect(auth1.url).not.toContain("admin@example.com");
  });

  it("auto-verifies ML-DSA-65 id_token and config_id inside exchangeCode, refresh, and pollDeviceLogin", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const issuer = "https://bouncer.test";
    const origin = "https://myapp.example.com";
    const configId = "cfg_app_1";

    let deviceAttempts = 0;
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === `${issuer}/oauth/config`) {
        return new Response(JSON.stringify({ config_id: configId, created: false }), {
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url === `${issuer}/.well-known/jwks.json`) {
        return new Response(JSON.stringify({ keys: [publicJwk] }), {
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url === `${issuer}/oauth/device_authorization`) {
        return new Response(
          JSON.stringify({
            device_code: "dev_123",
            user_code: "ABCD-EFGH",
            verification_uri: `${issuer}/device`,
            verification_uri_complete: `${issuer}/device?code=ABCD-EFGH`,
            expires_in: 600,
            interval: 1,
          }),
          { headers: { "Content-Type": "application/json" } },
        );
      }
      if (url === `${issuer}/oauth/token`) {
        const body = new URLSearchParams(String(init?.body ?? ""));
        const grantType = body.get("grant_type");
        const now = Math.floor(Date.now() / 1000);

        if (grantType === "urn:ietf:params:oauth:grant-type:device_code") {
          deviceAttempts++;
          if (deviceAttempts === 1) {
            return new Response(
              JSON.stringify({ error: "authorization_pending", error_description: "Waiting" }),
              { status: 400, headers: { "Content-Type": "application/json" } },
            );
          }
        }

        const idToken = await signJwt(
          {
            iss: issuer,
            sub: "usr_pairwise_123",
            aud: origin,
            iat: now,
            exp: now + 3600,
            auth_time: now,
            role: grantType === "refresh_token" ? "member" : "admin",
            config_id: configId,
          },
          privateKey,
        );
        return new Response(
          JSON.stringify({
            access_token: "at_123",
            token_type: "Bearer",
            expires_in: 3600,
            scope: "openid offline_access",
            id_token: idToken,
            refresh_token: grantType === "refresh_token" ? "rt_rotated" : "rt_initial",
          }),
          { headers: { "Content-Type": "application/json" } },
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    };

    const client = isolatedClient({
      issuer,
      origin,
      redirectUri: `${origin}/cb`,
      waitlist: true,
      admins: ["owner@example.com"],
      offlineAccess: true,
      fetch: mockFetch,
    });

    const auth = await client.exchangeCode({ code: "c1", codeVerifier: "v1" });
    expect(auth.user).toEqual({
      sub: "usr_pairwise_123",
      role: "admin",
      roles: ["admin"],
      permissions: [],
      isAdmin: true,
      waitlisted: false,
    });
    expect(auth.refreshToken).toBe("rt_initial");

    const refreshed = await client.refresh({ refreshToken: auth.refreshToken! });
    expect(refreshed.user).toEqual({
      sub: "usr_pairwise_123",
      role: "member",
      roles: ["member"],
      permissions: [],
      isAdmin: false,
      waitlisted: false,
    });
    expect(refreshed.refreshToken).toBe("rt_rotated");

    const device = await client.startDeviceLogin();
    expect(device.user_code).toBe("ABCD-EFGH");
    const deviceAuth = await client.pollDeviceLogin({
      deviceCode: device.device_code,
      intervalSec: 0.01,
    });
    expect(deviceAttempts).toBe(2);
    expect(deviceAuth.user.sub).toBe("usr_pairwise_123");
  });

  it("shares config_id, discovery, and JWKS across clients rebuilt from the same config", async () => {
    const kid = "shared-cache-key";
    const { publicJwk, privateKey } = await generateTestKeyPair(kid);
    // A fresh issuer, so the isolate-wide default cache starts empty for it.
    const issuer = `https://shared-cache-${crypto.randomUUID()}.test`;
    const origin = "https://shared.example";
    const calls: string[] = [];
    let failNextConfig = false;
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(`${init?.method ?? "GET"} ${url}`);
      const ok = (body: unknown) =>
        new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
      if (url === `${issuer}/oauth/config`) {
        if (failNextConfig) {
          failNextConfig = false;
          return new Response(JSON.stringify({ error: "server_error" }), { status: 500 });
        }
        const admins = (JSON.parse(String(init?.body)) as { admins?: string[] }).admins ?? [];
        return ok({ config_id: `cfg_${admins.length}_admins`, created: true });
      }
      if (url === `${issuer}/.well-known/jwks.json`) return ok({ keys: [publicJwk] });
      if (url === `${issuer}/.well-known/openid-configuration`) return ok({ issuer });
      throw new Error(`Unexpected fetch: ${url}`);
    };
    const config = { issuer, origin, admins: ["alice@acme.com"], fetch: mockFetch };
    const now = Math.floor(Date.now() / 1000);
    const idToken = await signJwt(
      { iss: issuer, sub: "usr_1", aud: origin, iat: now, exp: now + 3600, config_id: "cfg_1_admins" },
      privateKey,
      kid,
    );

    // Per-request clients rebuilt from the same config share one registration and one JWKS fetch.
    for (let i = 0; i < 3; i++) {
      const client = new BouncerClient(config);
      expect(await client.getConfigId()).toBe("cfg_1_admins");
      await expect(
        client.verifyIdToken(idToken, { expectedConfigId: "cfg_1_admins" }),
      ).resolves.toMatchObject({ sub: "usr_1" });
      await expect(client.getDiscovery()).resolves.toEqual({ issuer });
    }
    expect(calls).toEqual([
      `POST ${issuer}/oauth/config`,
      `GET ${issuer}/.well-known/jwks.json`,
      `GET ${issuer}/.well-known/openid-configuration`,
    ]);

    // A different config registers its own config_id; a failed registration is not cached.
    calls.length = 0;
    const noAdmins = { ...config, admins: [] };
    failNextConfig = true;
    await expect(new BouncerClient(noAdmins).getConfigId()).rejects.toMatchObject({
      code: "server_error",
    });
    expect(await new BouncerClient(noAdmins).getConfigId()).toBe("cfg_0_admins");
    expect(await new BouncerClient(noAdmins).getConfigId()).toBe("cfg_0_admins");
    expect(calls).toEqual([`POST ${issuer}/oauth/config`, `POST ${issuer}/oauth/config`]);

    // A client given its own cache shares nothing.
    calls.length = 0;
    expect(await isolatedClient(config).getConfigId()).toBe("cfg_1_admins");
    expect(calls).toEqual([`POST ${issuer}/oauth/config`]);

    // Only settled lookups are shared: concurrent misses each register (a pending request belongs
    // to the Worker request that started it).
    calls.length = 0;
    const coldCache = createBouncerClientCache();
    expect(
      await Promise.all(
        [1, 2].map(() => new BouncerClient({ ...config, cache: coldCache }).getConfigId()),
      ),
    ).toEqual(["cfg_1_admins", "cfg_1_admins"]);
    expect(calls).toEqual([`POST ${issuer}/oauth/config`, `POST ${issuer}/oauth/config`]);
  });

  it("freezes shared JWKS and discovery documents and keeps at most 256 JWKS URIs", async () => {
    const { publicJwk } = await generateTestKeyPair("frozen-key");
    const issuer = `https://frozen-${crypto.randomUUID()}.test`;
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const body = url.endsWith("/openid-configuration") ? { issuer } : { keys: [publicJwk] };
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };
    const shared = new BouncerClient({ issuer, origin: "https://frozen.example", fetch: mockFetch });
    const jwks = await shared.getJwks();
    expect(() => jwks.keys.push({ ...publicJwk, kid: "planted" })).toThrow(TypeError);
    expect(() => {
      (jwks.keys[0] as { pub?: string }).pub = "planted";
    }).toThrow(TypeError);
    const discovery = await shared.getDiscovery();
    expect(() => {
      (discovery as { issuer: string }).issuer = "https://planted.test";
    }).toThrow(TypeError);
    // Another client for the same issuer gets the untouched documents.
    const other = new BouncerClient({ issuer, origin: "https://other.example", fetch: mockFetch });
    expect((await other.getJwks()).keys).toEqual([publicJwk]);
    expect(await other.getDiscovery()).toEqual({ issuer });

    const cache = new Map();
    for (let n = 0; n <= 256; n++) {
      await fetchJwks(`https://jwks${n}.test/.well-known/jwks.json`, { fetch: mockFetch, cache });
    }
    expect(cache.size).toBe(256);
    expect(cache.has("https://jwks0.test/.well-known/jwks.json")).toBe(false);
    expect(cache.has("https://jwks256.test/.well-known/jwks.json")).toBe(true);
  });

  it("expires cached config_ids after an hour and keeps at most 256 per cache", async () => {
    const issuer = "https://bounded-cache.test";
    const posts: string[] = [];
    const mockFetch: typeof fetch = async (_input, init) => {
      const { origin } = JSON.parse(String(init?.body)) as { origin: string };
      posts.push(origin);
      return new Response(JSON.stringify({ config_id: `cfg_for_${new URL(origin).hostname}` }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };
    const cache = createBouncerClientCache();
    const client = (n: number) =>
      new BouncerClient({ issuer, origin: `https://app${n}.example`, fetch: mockFetch, cache });

    vi.useFakeTimers({ now: new Date("2026-12-05T12:00:00Z") });
    try {
      expect(await client(0).getConfigId()).toBe("cfg_for_app0.example");
      vi.setSystemTime(new Date("2026-12-05T12:59:00Z"));
      expect(await client(0).getConfigId()).toBe("cfg_for_app0.example");
      expect(posts).toEqual(["https://app0.example"]);
      vi.setSystemTime(new Date("2026-12-05T13:01:00Z"));
      expect(await client(0).getConfigId()).toBe("cfg_for_app0.example");
      expect(posts).toEqual(["https://app0.example", "https://app0.example"]);

      // 256 more configs evict the least recently used one (app0), and only it.
      for (let n = 1; n <= 256; n++) await client(n).getConfigId();
      expect(cache.configIds.size).toBe(256);
      posts.length = 0;
      await client(256).getConfigId();
      await client(1).getConfigId();
      await client(0).getConfigId();
      expect(posts).toEqual(["https://app0.example"]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("rejects config_id tampering automatically during exchangeCode", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const issuer = "https://bouncer.test";
    const origin = "https://waitlisted.example.com";

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === `${issuer}/oauth/config`) {
        return new Response(JSON.stringify({ config_id: "cfg_real", created: false }));
      }
      if (url === `${issuer}/.well-known/jwks.json`) {
        return new Response(JSON.stringify({ keys: [publicJwk] }));
      }
      const now = Math.floor(Date.now() / 1000);
      // Server signed a token for an attacker's config_id instead of cfg_real
      const idToken = await signJwt(
        {
          iss: issuer,
          sub: "usr_attacker",
          aud: origin,
          iat: now,
          exp: now + 3600,
          role: "member",
          config_id: "cfg_mallory",
        },
        privateKey,
      );
      return new Response(
        JSON.stringify({
          access_token: "at_bad",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "openid",
          id_token: idToken,
        }),
      );
    };

    const client = isolatedClient({
      issuer,
      origin,
      redirectUri: `${origin}/cb`,
      waitlist: true,
      admins: ["admin@example.com"],
      fetch: mockFetch,
    });

    await expect(
      client.exchangeCode({ code: "tampered", codeVerifier: "v" }),
    ).rejects.toMatchObject({ code: "config_mismatch" });
  });

  it("rejects invalid signatures in verifyIdTokenWithJwks", async () => {
    const kp1 = await generateTestKeyPair();
    const kp2 = await generateTestKeyPair();
    const now = Math.floor(Date.now() / 1000);
    const jwt = await signJwt(
      {
        iss: "https://bouncer.test",
        sub: "usr_1",
        aud: "https://app.test",
        iat: now,
        exp: now + 300,
        role: "member",
        policy_hash: "abc",
      },
      kp1.privateKey,
    );

    await expect(
      verifyIdTokenWithJwks(jwt, { keys: [kp2.publicJwk] }, {
        issuer: "https://bouncer.test",
        audience: "https://app.test",
        expectedPolicyHash: "abc",
      }),
    ).rejects.toBeInstanceOf(BouncerError);
  });

  it("canonicalizes orgs, defaultRole, multipleRoles, and roles consistently and preserves legacy hash when omitted", async () => {
    const legacy = await computeBouncerPolicy({
      origin: "https://app.example.com",
      waitlist: false,
      admins: [],
    });
    const withDefaults = await computeBouncerPolicy({
      origin: "https://app.example.com",
      waitlist: false,
      admins: [],
      orgs: false,
      defaultRole: "member",
      multipleRoles: false,
      roles: {},
    });
    expect(withDefaults.canonicalJson).toBe('{"v":1,"waitlist":false,"admin_hashes":[]}');
    expect(withDefaults.policyHash).toBe(legacy.policyHash);

    const pA = await computeBouncerPolicy({
      origin: "https://app.example.com",
      orgs: true,
      defaultRole: "Viewer",
      multipleRoles: true,
      roles: {
        Editor: ["posts:write", "posts:read", "posts:read"],
        viewer: ["posts:read"],
      },
    });
    const pB = await computeBouncerPolicy({
      origin: "https://app.example.com",
      orgs: true,
      defaultRole: "viewer",
      multipleRoles: true,
      roles: {
        viewer: ["posts:read"],
        editor: ["posts:read", "posts:write"],
      },
    });
    expect(pA.canonicalJson).toBe(
      '{"v":1,"waitlist":false,"admin_hashes":[],"orgs":true,"default_role":"viewer","multiple_roles":true,"roles":{"editor":["posts:read","posts:write"],"viewer":["posts:read"]}}',
    );
    expect(pA.policyHash).toBe(pB.policyHash);
  });

  it("passes organization_id in authorize/refresh, parses org claims, and calls org REST APIs", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const issuer = "https://bouncer.test";
    const origin = "https://saas.example.com";
    const roles = {
      admin: ["org:manage", "org:members:manage", "posts:write"],
      editor: ["posts:read", "posts:write"],
    };
    const policy = await computeBouncerPolicy({
      origin,
      orgs: true,
      multipleRoles: true,
      roles,
    });

    const seenRequests: Array<{ url: string; method: string; body?: string; auth?: string | null }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? "GET";
      const headers = new Headers(init?.headers);
      seenRequests.push({
        url,
        method,
        body: typeof init?.body === "string" ? init.body : undefined,
        auth: headers.get("Authorization"),
      });

      if (url === `${issuer}/oauth/config`) {
        return new Response(JSON.stringify({ config_id: "cfg_saas_1", created: false }));
      }
      if (url === `${issuer}/.well-known/jwks.json`) {
        return new Response(JSON.stringify({ keys: [publicJwk] }));
      }
      if (url === `${issuer}/oauth/token`) {
        const body = new URLSearchParams(String(init?.body ?? ""));
        const orgId = body.get("organization_id") ?? "org_1";
        const now = Math.floor(Date.now() / 1000);
        const idToken = await signJwt(
          {
            iss: issuer,
            sub: "usr_org_user",
            aud: origin,
            iat: now,
            exp: now + 3600,
            role: "editor",
            roles: ["editor", "org-billing"],
            permissions: ["billing:read", "posts:read", "posts:write"],
            org_id: orgId,
            org_name: orgId === "org_2" ? "Beta Corp" : "Acme Corp",
            config_id: "cfg_saas_1",
            policy_hash: policy.policyHash,
          },
          privateKey,
        );
        return new Response(
          JSON.stringify({
            access_token: "at_org",
            token_type: "Bearer",
            expires_in: 3600,
            scope: "openid offline_access",
            id_token: idToken,
            refresh_token: "rt_2",
          }),
        );
      }
      if (url === `${issuer}/api/v1/orgs` && method === "POST") {
        return new Response(
          JSON.stringify({
            object: "organization",
            id: "org_2",
            name: "Beta Corp",
            slug: "beta-corp",
            domains: ["beta.test"],
            auto_join_domains: true,
            metadata: {},
            created_at: 1,
            updated_at: 1,
            membership: {
              object: "organization_membership",
              id: "om_1",
              organization_id: "org_2",
              status: "active",
              role: { slug: "admin" },
              roles: [{ slug: "admin" }],
            },
          }),
          { status: 201 },
        );
      }
      if (url === `${issuer}/api/v1/orgs/org_2/roles` && method === "POST") {
        return new Response(
          JSON.stringify({
            object: "role",
            slug: "org-billing",
            name: "Billing",
            type: "organization",
            permissions: ["billing:read"],
          }),
          { status: 201 },
        );
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    };

    const client = isolatedClient({
      issuer,
      origin,
      redirectUri: `${origin}/cb`,
      orgs: true,
      multipleRoles: true,
      roles,
      offlineAccess: true,
      fetch: mockFetch,
    });

    const authUrl = await client.createAuthorizationUrl({ organizationId: "org_1" });
    expect(new URL(authUrl.url).searchParams.get("organization_id")).toBe("org_1");

    const switched = await client.refresh({ refreshToken: "rt_1", organizationId: "org_2" });
    expect(switched.user).toEqual({
      sub: "usr_org_user",
      role: "editor",
      roles: ["editor", "org-billing"],
      permissions: ["billing:read", "posts:read", "posts:write"],
      isAdmin: false,
      waitlisted: false,
      orgId: "org_2",
      orgName: "Beta Corp",
    });

    const created = await client.createOrg("at_org", {
      name: "Beta Corp",
      domains: ["beta.test"],
      auto_join_domains: true,
    });
    expect(created.id).toBe("org_2");

    const customRole = await client.upsertOrgRole("at_org", "org_2", {
      slug: "org-billing",
      name: "Billing",
      permissions: ["billing:read"],
    });
    expect(customRole.slug).toBe("org-billing");
    expect(seenRequests.some((r) => r.url.endsWith("/api/v1/orgs") && r.auth === "Bearer at_org")).toBe(true);
  });

  it("hashes allowedDomains privately and commits waitlistMode in canonical policy_hash", async () => {
    const d1 = await hashAllowedDomain("https://app.example.com", "@Acme.COM ");
    const d2 = await hashAllowedDomain("https://app.example.com", "acme.com");
    expect(d1).toBe(d2);

    const p1 = await computeBouncerPolicy({
      origin: "https://app.example.com",
      waitlist: true,
      allowedDomains: ["beta.com", "@Acme.com", "acme.com"],
      waitlistMode: "app",
    });
    const p2 = await computeBouncerPolicy({
      origin: "https://app.example.com",
      waitlist: true,
      allowedDomains: ["acme.com", "beta.com"],
      waitlistMode: "app",
    });
    expect(p1.policyHash).toBe(p2.policyHash);
    expect(p1.policy.allowed_domain_hashes).toHaveLength(2);
    expect(p1.policy.waitlist_mode).toBe("app");
    expect(p1.canonicalJson).not.toContain("acme.com");

    // Default waitlistMode ("bouncer") is omitted for backwards-compatible policy_hash
    const pDefault = await computeBouncerPolicy({
      origin: "https://app.example.com",
      waitlist: true,
      waitlistMode: "bouncer",
    });
    expect(pDefault.canonicalJson).toBe('{"v":1,"waitlist":true,"admin_hashes":[]}');
    expect(pDefault.commitmentJson).toBe('{"v":1,"waitlist":true}');
  });

  it("keeps policy_hash stable when adding/removing admins and verifies per-admin admin_hash", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const origin = "https://stable.example.com";
    const issuer = "https://bouncer.test";

    const pAlice = await computeBouncerPolicy({ origin, waitlist: true, admins: ["alice@acme.com"] });
    const pAliceBob = await computeBouncerPolicy({
      origin,
      waitlist: true,
      admins: ["alice@acme.com", "bob@acme.com"],
    });
    // Adding or removing admins must NOT change policy_hash!
    expect(pAlice.policyHash).toBe(pAliceBob.policyHash);
    expect(pAlice.policy.admin_hashes).toHaveLength(1);
    expect(pAliceBob.policy.admin_hashes).toHaveLength(2);

    const now = Math.floor(Date.now() / 1000);
    const aliceHash = await hashAdminEmail(origin, "alice@acme.com");
    const bobHash = await hashAdminEmail(origin, "bob@acme.com");

    const aliceJwt = await signJwt(
      {
        iss: issuer,
        sub: "usr_alice",
        aud: origin,
        iat: now,
        exp: now + 3600,
        role: "admin",
        policy_hash: pAlice.policyHash,
        admin_hash: aliceHash,
      },
      privateKey,
    );
    const bobJwt = await signJwt(
      {
        iss: issuer,
        sub: "usr_bob",
        aud: origin,
        iat: now,
        exp: now + 3600,
        role: "admin",
        policy_hash: pAliceBob.policyHash,
        admin_hash: bobHash,
      },
      privateKey,
    );

    // Both verify when both are configured
    await expect(
      verifyIdTokenWithJwks(aliceJwt, { keys: [publicJwk] }, {
        issuer,
        audience: origin,
        expectedPolicyHash: pAliceBob.policyHash,
        expectedAdminHashes: pAliceBob.policy.admin_hashes,
      }),
    ).resolves.toMatchObject({ sub: "usr_alice", admin_hash: aliceHash });

    // Removing Bob rejects ONLY Bob, while Alice still verifies cleanly!
    await expect(
      verifyIdTokenWithJwks(aliceJwt, { keys: [publicJwk] }, {
        issuer,
        audience: origin,
        expectedPolicyHash: pAlice.policyHash,
        expectedAdminHashes: pAlice.policy.admin_hashes,
      }),
    ).resolves.toMatchObject({ sub: "usr_alice" });

    await expect(
      verifyIdTokenWithJwks(bobJwt, { keys: [publicJwk] }, {
        issuer,
        audience: origin,
        expectedPolicyHash: pAlice.policyHash,
        expectedAdminHashes: pAlice.policy.admin_hashes,
      }),
    ).rejects.toMatchObject({ code: "policy_mismatch" });
  });

  it("builds RP-Initiated Logout URLs and revokes tokens via logout()", async () => {
    const revokedTokens: string[] = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://bouncer.test/oauth/revoke") {
        const body = new URLSearchParams(String(init?.body ?? ""));
        revokedTokens.push(body.get("token") || "");
        return new Response(JSON.stringify({ revoked: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    };

    const client = isolatedClient({
      issuer: "https://bouncer.test",
      origin: "https://browsish.semistrict.com",
      redirectUri: "https://browsish.semistrict.com/auth/callback",
      fetch: mockFetch,
    });

    const urlOnly = client.createLogoutUrl({
      postLogoutRedirectUri: "https://browsish.semistrict.com/signed-out",
      idTokenHint: "id.jwt.hint",
      state: "bye_1",
    });
    const parsed = new URL(urlOnly);
    expect(parsed.origin).toBe("https://bouncer.test");
    expect(parsed.pathname).toBe("/oauth/logout");
    expect(parsed.searchParams.get("client_id")).toBe("https://browsish.semistrict.com");
    expect(parsed.searchParams.get("post_logout_redirect_uri")).toBe(
      "https://browsish.semistrict.com/signed-out",
    );
    expect(parsed.searchParams.get("id_token_hint")).toBe("id.jwt.hint");
    expect(parsed.searchParams.get("state")).toBe("bye_1");

    const res = await client.logout({
      refreshToken: "rt_123",
      accessToken: "at_456",
      postLogoutRedirectUri: "https://browsish.semistrict.com/",
      idTokenHint: "id.jwt.hint",
    });
    expect(revokedTokens.sort()).toEqual(["at_456", "rt_123"]);
    const parsedLogout = new URL(res.url);
    expect(parsedLogout.pathname).toBe("/oauth/logout");
    expect(parsedLogout.searchParams.get("post_logout_redirect_uri")).toBe(
      "https://browsish.semistrict.com/",
    );
  });

  it("verifies ML-DSA-65 at+jwt access tokens for user & agent actors, enforces resource/audience, typ, and requiredScopes", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const nowSec = Math.floor(Date.now() / 1000);

    const userAccessToken = await signJwt(
      {
        iss: "https://bouncer.test",
        sub: "usr_pairwise_flamingo_1",
        aud: "https://flamingo.semistrict.com/mcp",
        client_id: "dcr_claude_code",
        scope: "openid offline_access mcp:read mcp:write",
        iat: nowSec,
        exp: nowSec + 3600,
        jti: "at_user_1",
        actor_type: "user",
        role: "admin",
        roles: ["admin"],
        permissions: ["org:manage", "mcp:tools"],
        org_id: "org_acme_1234",
        org_name: "Acme Corp",
        name: "Ada Lovelace",
        preferred_username: "ada",
      },
      privateKey,
      "test-key-1",
      "at+jwt",
    );

    const agentAccessToken = await signJwt(
      {
        iss: "https://bouncer.test",
        sub: "agt_cli_pi_durable",
        aud: "https://flamingo.semistrict.com/mcp",
        client_id: "cli_pi_durable",
        scope: "mcp:read",
        iat: nowSec,
        exp: nowSec + 3600,
        jti: "at_agent_1",
        actor_type: "agent",
        role: "member",
        roles: ["member"],
        permissions: ["mcp:read"],
        org_id: "org_acme_1234",
        org_name: "Acme Corp",
        name: "Pi Durable",
        agent_name: "Pi Durable",
        agent_kind: "pi-durable",
      },
      privateKey,
      "test-key-1",
      "at+jwt",
    );

    // ID token (typ: "JWT") MUST be rejected by verifyAccessToken to prevent token confusion
    const idToken = await signJwt(
      {
        iss: "https://bouncer.test",
        sub: "usr_pairwise_flamingo_1",
        aud: "https://flamingo.semistrict.com/mcp",
        client_id: "https://flamingo.semistrict.com",
        scope: "openid mcp:read",
        iat: nowSec,
        exp: nowSec + 3600,
        role: "admin",
      },
      privateKey,
      "test-key-1",
      "JWT",
    );

    let jwksCalls = 0;
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://bouncer.test/.well-known/jwks.json") {
        jwksCalls++;
        return new Response(JSON.stringify({ keys: [publicJwk] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    };

    // 1. Direct JWKS verification
    const userClaims = await verifyAccessTokenWithJwks(
      userAccessToken,
      { keys: [publicJwk] },
      {
        issuer: "https://bouncer.test",
        resource: "https://flamingo.semistrict.com/mcp",
        requiredScopes: ["mcp:read", "mcp:write"],
      },
    );
    expect(userClaims.sub).toBe("usr_pairwise_flamingo_1");
    expect(userClaims.actor_type).toBe("user");
    expect(userClaims.org_id).toBe("org_acme_1234");
    expect(userClaims.preferred_username).toBe("ada");

    // 2. BouncerClient.verifyAccessToken
    const client = isolatedClient({
      issuer: "https://bouncer.test",
      origin: "https://flamingo.semistrict.com",
      fetch: mockFetch,
    });
    const agentClaims = await client.verifyAccessToken(agentAccessToken, {
      resource: "https://flamingo.semistrict.com/mcp",
      requiredScopes: ["mcp:read"],
    });
    expect(agentClaims.sub).toBe("agt_cli_pi_durable");
    expect(agentClaims.actor_type).toBe("agent");
    expect(agentClaims.agent_kind).toBe("pi-durable");
    expect(jwksCalls).toBe(1);

    // 3. Standalone verifyAccessToken helper
    const standaloneClaims = await verifyAccessToken(userAccessToken, {
      issuer: "https://bouncer.test",
      audience: "https://flamingo.semistrict.com/mcp",
      requiredScopes: ["mcp:read"],
      fetch: mockFetch,
    });
    expect(standaloneClaims.client_id).toBe("dcr_claude_code");

    // 4. Rejects missing required scope
    await expect(
      client.verifyAccessToken(agentAccessToken, {
        resource: "https://flamingo.semistrict.com/mcp",
        requiredScopes: ["mcp:read", "mcp:write"],
      }),
    ).rejects.toThrow(/missing required scope/);

    // 5. Rejects mismatched resource / audience
    await expect(
      client.verifyAccessToken(userAccessToken, {
        resource: "https://other.semistrict.com/mcp",
      }),
    ).rejects.toThrow(/audience mismatch/);

    // 6. Rejects ID token (typ: "JWT")
    await expect(
      client.verifyAccessToken(idToken, {
        resource: "https://flamingo.semistrict.com/mcp",
      }),
    ).rejects.toThrow(/at\+jwt/);
  });

  it("binds at+jwt access tokens to the resource's own config_id, policy_hash, and admin hashes", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const nowSec = Math.floor(Date.now() / 1000);
    const origin = "https://flamingo.semistrict.com";
    const resource = `${origin}/mcp`;
    const issuer = "https://bouncer.test";
    const jwks = { keys: [publicJwk] };
    const ownAdminHashes = [await hashAdminEmail(origin, "owner@acme.com")];

    // Someone registered their own config for this origin, listing themselves as admin.
    const forgedToken = await signJwt(
      {
        iss: issuer,
        sub: "usr_mallory",
        aud: resource,
        client_id: origin,
        scope: "openid mcp:read",
        iat: nowSec,
        exp: nowSec + 3600,
        actor_type: "user",
        role: "admin",
        policy_hash: "ph_forged",
        config_id: "cfg_forged",
        admin_hash: await hashAdminEmail(origin, "mallory@evil.test"),
      },
      privateKey,
      "test-key-1",
      "at+jwt",
    );
    const ownerToken = await signJwt(
      {
        iss: issuer,
        sub: "usr_owner",
        aud: resource,
        client_id: origin,
        scope: "openid mcp:read",
        iat: nowSec,
        exp: nowSec + 3600,
        actor_type: "user",
        role: "admin",
        policy_hash: "ph_own",
        config_id: "cfg_own",
        admin_hash: ownAdminHashes[0],
      },
      privateKey,
      "test-key-1",
      "at+jwt",
    );

    // role/admin_hash alone prove nothing, so an unbound verifier refuses tokens an origin
    // client obtained for its own origin.
    await expect(
      verifyAccessTokenWithJwks(forgedToken, jwks, { issuer, resource }),
    ).rejects.toMatchObject({ code: "invalid_config" });

    await expect(
      verifyAccessTokenWithJwks(forgedToken, jwks, { issuer, resource, expectedConfigId: "cfg_own" }),
    ).rejects.toMatchObject({
      code: "config_mismatch",
      message: 'Access token config_id mismatch: expected "cfg_own", got "cfg_forged"',
    });
    await expect(
      verifyAccessTokenWithJwks(forgedToken, jwks, { issuer, resource, expectedPolicyHash: "ph_own" }),
    ).rejects.toMatchObject({ code: "policy_mismatch" });
    await expect(
      verifyAccessTokenWithJwks(forgedToken, jwks, {
        issuer,
        resource,
        expectedAdminHashes: ownAdminHashes,
      }),
    ).rejects.toMatchObject({
      code: "policy_mismatch",
      message: "Access token admin_hash is not in this client's configured admins list",
    });

    await expect(
      verifyAccessTokenWithJwks(ownerToken, jwks, {
        issuer,
        resource,
        expectedConfigId: "cfg_own",
        expectedPolicyHash: "ph_own",
        expectedAdminHashes: ownAdminHashes,
      }),
    ).resolves.toMatchObject({ sub: "usr_owner", admin_hash: ownAdminHashes[0] });

    // BouncerClient.verifyAccessToken forwards the binding options, on top of its own config_id.
    const client = isolatedClient({
      issuer,
      origin,
      fetch: async (input) =>
        new Response(
          JSON.stringify(requestUrl(input).endsWith("/oauth/config") ? { config_id: "cfg_own" } : jwks),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    });
    await expect(
      client.verifyAccessToken(forgedToken, { resource, expectedConfigId: "cfg_own" }),
    ).rejects.toMatchObject({ code: "config_mismatch" });
    await expect(
      client.verifyAccessToken(ownerToken, { resource, expectedConfigId: "cfg_own" }),
    ).resolves.toMatchObject({ sub: "usr_owner" });
  });

  it("generates ML-DSA-65 origin keypairs, builds /.well-known/bouncer.json, and signs Bouncer-PQ management requests", async () => {
    const kp = await generateOriginKeyPair({ kid: "pq_flamingo_1" });
    expect(kp.alg).toBe("ML-DSA-65");
    expect(kp.seed).toMatch(/^bqs_/);
    expect(kp.dnsTxtRecord).toContain("v=bouncer1; alg=ML-DSA-65; kid=pq_flamingo_1; pk_sha256=");

    // Deterministic derivation from the compact 32-byte seed
    const derived = await generateOriginKeyPair({ seed: kp.seed, kid: "pq_flamingo_1" });
    expect(derived.publicKey).toBe(kp.publicKey);
    expect(derived.publicKeySha256).toBe(kp.publicKeySha256);

    let capturedAuth = "";
    let capturedBody = "";
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://bouncer.test/api/v1/orgs") {
        const headers = new Headers(init?.headers);
        capturedAuth = headers.get("authorization") || "";
        capturedBody = String(init?.body ?? "");
        return new Response(
          JSON.stringify({
            object: "organization",
            id: "org_pq_1",
            name: "PQ Corp",
            slug: "pq-corp",
            domains: ["pqcorp.example"],
            auto_join_domains: true,
            metadata: {},
            created_at: 1,
            updated_at: 1,
            membership: null,
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    };

    const client = isolatedClient({
      issuer: "https://bouncer.test",
      origin: "https://flamingo.semistrict.com",
      orgs: true,
      originKey: { kid: kp.kid, seed: kp.seed },
      fetch: mockFetch,
    });

    const wellKnown = await client.getWellKnownBouncerJson({ requirePqAppAuth: true });
    expect(wellKnown.origin).toBe("https://flamingo.semistrict.com");
    expect(wellKnown.orgs).toBe(true);
    expect(wellKnown.require_pq_app_auth).toBe(true);
    expect((wellKnown.keys as Array<{ kid: string }>)[0].kid).toBe("pq_flamingo_1");

    const org = await client.createOrg(null, {
      name: "PQ Corp",
      domains: ["pqcorp.example"],
      auto_join_domains: true,
    });
    expect(org.id).toBe("org_pq_1");
    expect(capturedAuth.startsWith(`${PQ_AUTH_SCHEME} `)).toBe(true);

    const verified = await verifyAppAuthToken(
      capturedAuth.slice(PQ_AUTH_SCHEME.length + 1),
      kp.publicKey,
      {
        expectedOrigin: "https://flamingo.semistrict.com",
        expectedIssuer: "https://bouncer.test",
        expectedMethod: "POST",
        expectedUrl: "https://bouncer.test/api/v1/orgs",
        expectedBody: capturedBody,
      },
    );
    expect(verified.kid).toBe("pq_flamingo_1");
    expect(verified.iss).toBe("https://flamingo.semistrict.com");

    // Standalone signAppAuthToken sanity check
    const standalone = await signAppAuthToken({
      origin: "https://flamingo.semistrict.com",
      issuer: "https://bouncer.test",
      originKey: { kid: kp.kid, seed: kp.seed },
      method: "GET",
      url: "https://bouncer.test/api/v1/clients",
    });
    expect(standalone.split(".")).toHaveLength(3);
  });
});
