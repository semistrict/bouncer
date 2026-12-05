import { describe, expect, it } from "vitest";
import type { AccessTokenClaims } from "@/do";
import {
  accessTokenFormatFor,
  accessTokenKvExpirationTtl,
  audienceMatches,
  buildIntrospectionResponse,
  parseAccessTokenCacheEntry,
} from "./access-token-core";
import { validateProtectedResourceMetadataPayload } from "./oauth-clients-core";

const RESOURCE = "https://mcp.example.com/mcp";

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
  role: "admin",
  roles: ["admin"],
  permissions: ["mcp:read"],
  org_id: "org_12345678",
  org_name: "Acme",
};

function metadata(bouncer: Record<string, unknown> | undefined) {
  return validateProtectedResourceMetadataPayload({
    resource: RESOURCE,
    sourceUrl: "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
    rawJson: {
      resource: RESOURCE,
      authorization_servers: ["https://bouncer.example.com"],
      ...(bouncer ? { bouncer } : {}),
    },
    expiresAt: Date.now() + 60_000,
  });
}

describe("access token format", () => {
  it("defaults to opaque when the resource publishes no metadata or no preference", () => {
    expect(accessTokenFormatFor(null)).toBe("opaque");
    expect(accessTokenFormatFor(metadata(undefined))).toBe("opaque");
    expect(accessTokenFormatFor(metadata({ orgs: true }))).toBe("opaque");
  });

  it("honors bouncer.access_token_format from the resource's metadata", () => {
    expect(accessTokenFormatFor(metadata({ access_token_format: "jwt" }))).toBe("jwt");
    expect(accessTokenFormatFor(metadata({ access_token_format: "opaque" }))).toBe("opaque");
  });

  it("ignores unknown access_token_format values", () => {
    expect(accessTokenFormatFor(metadata({ access_token_format: "JWT" }))).toBe("opaque");
    expect(accessTokenFormatFor(metadata({ access_token_format: true }))).toBe("opaque");
  });
});

describe("introspection response", () => {
  it("returns the claims for a live token minted for the caller", () => {
    expect(buildIntrospectionResponse(claims, RESOURCE, 2_000)).toEqual({
      active: true,
      token_type: "Bearer",
      ...claims,
    });
  });

  it("is inactive, with nothing else, for an unknown, expired, or foreign token", () => {
    expect(buildIntrospectionResponse(null, RESOURCE, 2_000)).toEqual({ active: false });
    expect(buildIntrospectionResponse(claims, RESOURCE, 4_600)).toEqual({ active: false });
    expect(buildIntrospectionResponse(claims, "https://other.example.com/mcp", 2_000)).toEqual({
      active: false,
    });
    expect(buildIntrospectionResponse(claims, "https://mcp.example.com", 2_000)).toEqual({
      active: false,
    });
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

describe("KV cache entries", () => {
  it("round-trips active entries and tombstones, rejecting anything else", () => {
    expect(parseAccessTokenCacheEntry({ active: true, claims })).toEqual({ active: true, claims });
    expect(parseAccessTokenCacheEntry({ active: false })).toEqual({ active: false });
    expect(parseAccessTokenCacheEntry(null)).toBeNull();
    expect(parseAccessTokenCacheEntry({ active: true })).toBeNull();
    expect(parseAccessTokenCacheEntry("active")).toBeNull();
  });

  it("expires with the token, but never below KV's 60s minimum", () => {
    expect(accessTokenKvExpirationTtl(4_600, 1_000)).toBe(3_600);
    expect(accessTokenKvExpirationTtl(1_030, 1_000)).toBe(60);
    expect(accessTokenKvExpirationTtl(900, 1_000)).toBe(60);
  });
});
