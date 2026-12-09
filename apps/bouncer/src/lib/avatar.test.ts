import { parseAvatarPath, renderAvatarSvg } from "@bouncer/client/avatar";
import { beforeEach, describe, expect, it } from "vitest";
import type { UserProfileRecord } from "@/do";
import { installTestEnv } from "@/do/testing/harness";
import { ISSUER, type Key, assertedClientAuth, key, register } from "@/do/testing/private-apps";
import { UNBOUND_CLIENTS_ORIGIN, appDisplayName, evaluateAccess } from "./apps";
import { upsertUserByEmail } from "./auth";
import {
  DEFAULT_APP_AVATAR_CONFIG,
  avatarClaim,
  avatarClaims,
  avatarSvgResponse,
  effectiveAvatarChoice,
} from "./avatar";
import { AvatarChoiceError, avatarPicker, offersAvatarChoice, saveAvatarChoice } from "./avatar-picker";
import { base64UrlDecode, computeAvatarSeed, sha256Base64Url } from "./crypto";
import { getMembershipStub, getUserStub } from "./db";
import { registerDynamicClient } from "./oauth-clients";
import {
  exchangeAuthorizationCode,
  issueAuthorizationCode,
  resolveOidcClient,
  resolveUserInfoFromAccessToken,
} from "./oidc";

const LOCAL = "http://localhost:8787";
const REDIRECT = `${LOCAL}/auth/callback`;
const VERIFIER = "v".repeat(43);
const request = new Request(`${ISSUER}/oauth/token`, { method: "POST" });

beforeEach(() => {
  installTestEnv();
});

describe("computeAvatarSeed", () => {
  it("is the canonical base64url of the first 16 HMAC bytes", async () => {
    // Frozen: every user's avatar changes if this does.
    expect(await computeAvatarSeed("secret", "usr_abc", 0)).toBe("m6Oaz9AWbV9HCLPuNsGFog");
    const seeds = new Set<string>();
    for (const [sub, variant] of [["usr_a", 0], ["usr_b", 0], ["usr_a", 1], ["usr_a", 2]] as const) {
      const seed = await computeAvatarSeed("secret", sub, variant);
      expect(seed).toMatch(/^[A-Za-z0-9_-]{21}[AQgw]$/);
      seeds.add(seed);
    }
    expect(seeds.size).toBe(4);
  });
});

describe("avatar claims", () => {
  it("name the SVG the route serves, byte for byte what the spec renders", async () => {
    const avatar = await avatarClaim({
      config: { ...DEFAULT_APP_AVATAR_CONFIG, shape: "squircle" },
      subject: "usr_abc",
      choice: { style: null, variant: null },
      pairwiseSecret: "secret",
    });
    const { picture } = avatarClaims(ISSUER, avatar);
    expect(picture.startsWith(`${ISSUER}/avatar/v1/critter/squircle/`)).toBe(true);
    const path = new URL(picture).pathname;
    const res = avatarSvgResponse(path);
    expect(res.status).toBe(200);
    const { v, color, ...spec } = avatar;
    expect(v).toBe(1);
    expect(parseAvatarPath(path)).toEqual(spec);
    expect(await res.text()).toBe(renderAvatarSvg(spec));
    expect(Object.fromEntries(res.headers)).toMatchObject({
      "content-type": "image/svg+xml; charset=utf-8",
      "content-security-policy": "default-src 'none'; sandbox",
      "x-content-type-options": "nosniff",
      "cache-control": "public, max-age=31536000, immutable",
      "access-control-allow-origin": "*",
      "cross-origin-resource-policy": "cross-origin",
    });
    expect(res.headers.get("set-cookie")).toBeNull();
    expect(DEFAULT_APP_AVATAR_CONFIG.palette).toContain(color);
  });

  it("serve nothing for any other path", () => {
    for (const path of [
      "/avatar/v1/critter/circle/ff8fab.ffd166/AAECAwQFBgcICQoLDA0ODx.svg",
      "/avatar/v1/critter/circle/ff8fab.ff8fab/AAECAwQFBgcICQoLDA0ODw.svg",
      "/avatar/v1/dragon/circle/ff8fab.ffd166/AAECAwQFBgcICQoLDA0ODw.svg",
      "/avatar/",
    ]) {
      expect(avatarSvgResponse(path).status).toBe(404);
    }
  });

  it("fall back to the app's default style when it no longer offers the pick", () => {
    const config = { ...DEFAULT_APP_AVATAR_CONFIG, style: "pixel" as const, styles: ["pixel" as const] };
    expect(effectiveAvatarChoice(config, { style: "bubbles", variant: 7 })).toEqual({ style: "pixel", variant: 7 });
    expect(effectiveAvatarChoice(config, { style: null, variant: null })).toEqual({ style: "pixel", variant: 0 });
  });
});

describe("avatars in tokens", () => {
  async function app(policy: Record<string, unknown>) {
    const k: Key = key();
    const { client_id: clientId } = await register(LOCAL, k, policy);
    const client = await resolveOidcClient(clientId, REDIRECT);
    return { k, clientId, client };
  }

  async function signIn(a: Awaited<ReturnType<typeof app>>, user: UserProfileRecord) {
    await evaluateAccess(a.client.app, a.client.policy, user);
    const code = await issueAuthorizationCode({
      client: a.client,
      user: { id: user.id },
      redirectUri: REDIRECT,
      scope: "openid",
      nonce: null,
      codeChallenge: await sha256Base64Url(VERIFIER),
      authTimeSec: Math.floor(Date.now() / 1000),
      shareName: false,
    });
    return exchangeAuthorizationCode({
      request,
      code,
      redirectUri: REDIRECT,
      codeVerifier: VERIFIER,
      clientAuth: assertedClientAuth(a.clientId, a.k),
    });
  }

  const payload = (jwt: string) => JSON.parse(new TextDecoder().decode(base64UrlDecode(jwt.split(".")[1])));

  async function user(email: string): Promise<UserProfileRecord> {
    const auth = await upsertUserByEmail(email);
    return (await getUserStub(auth.id).getProfile())!;
  }

  it("carries the app's avatar in the ID token and userinfo, different in every app", async () => {
    const ada = await user("ada@example.com");
    const first = await app({ avatar: { style: "pixel", palette: ["#112233", "#445566"], shape: "none" } });
    const second = await app({});
    const a = await signIn(first, ada);
    const b = await signIn(second, ada);

    const claimsA = payload(a.id_token!);
    expect(claimsA.avatar).toMatchObject({ v: 1, style: "pixel", shape: "none", palette: ["#112233", "#445566"] });
    expect(claimsA.picture).toBe(
      `${ISSUER}/avatar/v1/pixel/none/112233.445566/${claimsA.avatar.seed}.svg`,
    );
    const userinfo = await resolveUserInfoFromAccessToken(a.access_token);
    expect(userinfo).toMatchObject({ picture: claimsA.picture, avatar: claimsA.avatar });

    const claimsB = payload(b.id_token!);
    expect(claimsB.avatar.style).toBe("critter");
    expect(claimsB.avatar.seed).not.toBe(claimsA.avatar.seed);
    // Nothing in the URL names the user or the app.
    expect(claimsA.picture).not.toContain(claimsA.sub);
    expect(claimsA.picture).not.toContain(ada.id);
  });

  it("carries the avatar picked on the consent screen, for that account and app only", async () => {
    const ada = await user("ada@example.com");
    const a = await app({ avatar: { styles: ["critter", "bubbles"] } });
    await evaluateAccess(a.client.app, a.client.policy, ada);

    const picker = (await avatarPicker({
      app: a.client.app,
      policy: a.client.policy,
      user: ada,
      choice: { style: null, variant: null },
      page: 0,
    }))!;
    expect(picker.appName).toBe(appDisplayName(a.client.app, a.client.policy));
    expect(picker.current).toMatchObject({ style: "critter", variant: 0 });
    const pick = picker.options.find((o) => o.style === "bubbles")!;
    await saveAvatarChoice({ app: a.client.app, policy: a.client.policy, user: ada, style: pick.style, variant: pick.variant });

    const tokens = await signIn(a, ada);
    const { v: _v, color: _c, ...spec } = payload(tokens.id_token!).avatar;
    expect(spec).toEqual(pick.spec);

    await expect(
      saveAvatarChoice({ app: a.client.app, policy: a.client.policy, user: ada, style: "pixel", variant: 1 }),
    ).rejects.toBeInstanceOf(AvatarChoiceError);
    await expect(
      saveAvatarChoice({ app: a.client.app, policy: a.client.policy, user: ada, style: "critter", variant: -1 }),
    ).rejects.toBeInstanceOf(AvatarChoiceError);
    // Another account's membership is never written.
    const bob = await user("bob@example.com");
    await expect(
      saveAvatarChoice({
        app: a.client.app,
        policy: a.client.policy,
        user: { id: bob.id, email: ada.email },
        style: "critter",
        variant: 3,
      }),
    ).rejects.toBeInstanceOf(AvatarChoiceError);
    expect((await getMembershipStub(a.client.app.id, ada.email).get())?.avatarVariant).toBe(pick.variant);
  });

  // One test: lib/ caches the placeholder app per isolate, while every test has a fresh registry.
  it("differs between unrelated dynamic clients without a resource, which share the sub and offer no pick", async () => {
    const ada = await user("ada@example.com");
    const redirect = "http://127.0.0.1:9123/callback";
    const signInDynamic = async () => {
      const { client_id } = await registerDynamicClient({
        client_name: "Some MCP client",
        redirect_uris: [redirect],
        token_endpoint_auth_method: "none",
      });
      const client = await resolveOidcClient(client_id, redirect);
      const code = await issueAuthorizationCode({
        client,
        user: { id: ada.id },
        redirectUri: redirect,
        scope: "openid",
        nonce: null,
        codeChallenge: await sha256Base64Url(VERIFIER),
        authTimeSec: Math.floor(Date.now() / 1000),
        shareName: false,
      });
      const tokens = await exchangeAuthorizationCode({
        request,
        code,
        redirectUri: redirect,
        codeVerifier: VERIFIER,
        clientAuth: { clientId: client_id, clientSecret: null, clientAssertion: null, authMethod: "none" },
      });
      const claims = payload(tokens.id_token!);
      expect(await resolveUserInfoFromAccessToken(tokens.access_token)).toMatchObject({ picture: claims.picture });
      return { claims, client };
    };
    const first = await signInDynamic();
    const second = await signInDynamic();
    expect(second.claims.sub).toBe(first.claims.sub);
    expect(second.claims.avatar.seed).not.toBe(first.claims.avatar.seed);

    // Unrelated clients share the placeholder app: one's pick must never carry over to another.
    const { app: placeholder, policy } = first.client;
    expect(placeholder.clientId).toBe(UNBOUND_CLIENTS_ORIGIN);
    expect(offersAvatarChoice(placeholder)).toBe(false);
    expect(
      await avatarPicker({ app: placeholder, policy, user: ada, choice: { style: null, variant: null }, page: 0 }),
    ).toBeNull();
    await expect(
      saveAvatarChoice({ app: placeholder, policy, user: ada, style: "critter", variant: 1 }),
    ).rejects.toBeInstanceOf(AvatarChoiceError);
  });
});
