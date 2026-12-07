import { describe, expect, it } from "vitest";
import type { AccessTokenClaims } from "@/do";
import {
  type AccessTokenBinding,
  accessTokenFormatFor,
  accessTokenKvExpirationTtl,
  audienceMatches,
  buildIntrospectionResponse,
  currentProtocolClaims,
  isCallerAudience,
  isResourceOnOrigin,
  parseAccessTokenCacheEntry,
} from "./access-token-core";
import { DEFAULT_APP_POLICY } from "./app-policy";

const ORIGIN = "https://mcp.example.com";
const RESOURCE = `${ORIGIN}/mcp`;
const APP_ID = "app_1";
const caller = { resource: RESOURCE, caller: { clientId: ORIGIN, appId: APP_ID } };

const claims: AccessTokenClaims = {
  iss: "https://bouncer.example.com",
  sub: "usr_abc",
  aud: RESOURCE,
  client_id: "dcr_client",
  scope: "openid mcp:read",
  iat: 1_000,
  exp: 4_600,
  jti: "at_xyz",
  actor_type: "user",
  app_role: "member",
  role: "admin",
  roles: ["admin"],
  permissions: ["mcp:read"],
  org_id: "org_12345678",
  org_name: "Acme",
};

const binding: AccessTokenBinding = {
  appId: APP_ID,
  appClientId: ORIGIN,
  appOrigin: ORIGIN,
  resource: RESOURCE,
  impersonationId: null,
  temporaryAccountId: null,
};
const found = { claims, binding };

describe("access token format", () => {
  it("follows the owning app's policy for resource and agent tokens, opaque by default", () => {
    expect(accessTokenFormatFor(DEFAULT_APP_POLICY, RESOURCE)).toBe("opaque");
    expect(accessTokenFormatFor({ accessTokenFormat: "jwt" }, RESOURCE)).toBe("jwt");
  });

  it("is always opaque for tokens without a resource (Bouncer's own APIs)", () => {
    expect(accessTokenFormatFor({ accessTokenFormat: "jwt" }, null)).toBe("opaque");
  });
});

describe("introspection response", () => {
  it("returns the claims for a live token minted for the caller's own resource", () => {
    expect(buildIntrospectionResponse(found, caller, 2_000)).toEqual({
      active: true,
      token_type: "Bearer",
      ...claims,
    });
  });

  it("is inactive, with nothing else, for an unknown, expired, or foreign token", () => {
    expect(buildIntrospectionResponse(null, caller, 2_000)).toEqual({ active: false });
    expect(buildIntrospectionResponse(found, caller, 4_600)).toEqual({ active: false });
    expect(
      buildIntrospectionResponse(found, { ...caller, resource: `${ORIGIN}/other` }, 2_000),
    ).toEqual({ active: false });
    expect(buildIntrospectionResponse(found, { ...caller, resource: ORIGIN }, 2_000)).toEqual({
      active: false,
    });
  });

  it("never answers for an audience on another origin than the caller's", () => {
    expect(
      buildIntrospectionResponse(
        found,
        { resource: RESOURCE, caller: { clientId: "https://evil.example", appId: APP_ID } },
        2_000,
      ),
    ).toEqual({ active: false });
    expect(isResourceOnOrigin(RESOURCE, ORIGIN)).toBe(true);
    expect(isResourceOnOrigin("dcr_client", ORIGIN)).toBe(false);
    expect(isResourceOnOrigin("https://mcp.example.com.evil.example/mcp", ORIGIN)).toBe(false);
  });

  it("never answers for a token whose grant is bound to another app than the caller", () => {
    // A private app claiming the same origin must not see the public app's tokens, nor vice versa.
    expect(
      buildIntrospectionResponse(
        found,
        { resource: RESOURCE, caller: { clientId: ORIGIN, appId: "app_other" } },
        2_000,
      ),
    ).toEqual({ active: false });
  });

  it("lets a private app introspect only for its own client_id", () => {
    const PRIVATE = "urn:bouncer:private:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const privateFound = {
      claims: { ...claims, aud: PRIVATE, client_id: PRIVATE },
      binding: { ...binding, appClientId: PRIVATE, appOrigin: "http://localhost:8787", resource: null },
    };
    const privateCaller = { clientId: PRIVATE, appId: APP_ID };
    expect(
      buildIntrospectionResponse(privateFound, { resource: PRIVATE, caller: privateCaller }, 2_000).active,
    ).toBe(true);
    expect(isCallerAudience(PRIVATE, PRIVATE)).toBe(true);
    // No URL is a private app's own, not even on the origin it claims.
    expect(isCallerAudience("http://localhost:8787/api", PRIVATE)).toBe(false);
    expect(isCallerAudience(PRIVATE, ORIGIN)).toBe(false);
  });

  it("matches the audience exactly, as a JWT aud check does", () => {
    expect(audienceMatches(RESOURCE, ` ${RESOURCE} `)).toBe(true);
    expect(audienceMatches("dcr_client", "dcr_client")).toBe(true);
    expect(audienceMatches("https://app.example.com", "https://APP.example.com")).toBe(false);
    expect(audienceMatches(RESOURCE, "https://mcp.example.com/x/../mcp")).toBe(false);
    expect(audienceMatches(RESOURCE, "")).toBe(false);
    expect(audienceMatches(RESOURCE, `${RESOURCE}/`)).toBe(false);
  });
});

describe("stored claims", () => {
  it("only accepts claims minted under the well-known app protocol (app_role present)", () => {
    expect(currentProtocolClaims(claims)).toEqual(claims);
    const { app_role: _, ...legacy } = claims;
    expect(currentProtocolClaims({ ...legacy, config_id: "cfg_forged", policy_hash: "x" })).toBeNull();
    expect(currentProtocolClaims(null)).toBeNull();
  });
});

describe("KV cache entries", () => {
  it("reads entries written before private apps as their origin's public app", () => {
    const { appClientId: _, ...older } = binding;
    expect(parseAccessTokenCacheEntry({ active: true, claims, binding: older })).toEqual({
      active: true,
      claims,
      binding,
    });
  });

  it("round-trips active entries and tombstones, rejecting anything else", () => {
    expect(parseAccessTokenCacheEntry({ active: true, claims, binding })).toEqual({
      active: true,
      claims,
      binding,
    });
    expect(parseAccessTokenCacheEntry({ active: false })).toEqual({ active: false });
    expect(parseAccessTokenCacheEntry(null)).toBeNull();
    expect(parseAccessTokenCacheEntry({ active: true })).toBeNull();
    expect(parseAccessTokenCacheEntry({ active: true, claims })).toBeNull();
    expect(parseAccessTokenCacheEntry("active")).toBeNull();
    const { app_role: _, ...legacy } = claims;
    expect(parseAccessTokenCacheEntry({ active: true, claims: legacy, binding })).toBeNull();
  });

  it("expires with the token, but never below KV's 60s minimum", () => {
    expect(accessTokenKvExpirationTtl(4_600, 1_000)).toBe(3_600);
    expect(accessTokenKvExpirationTtl(1_030, 1_000)).toBe(60);
    expect(accessTokenKvExpirationTtl(900, 1_000)).toBe(60);
  });
});
