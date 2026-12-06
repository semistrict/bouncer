import { beforeEach, describe, expect, it } from "vitest";
import {
  OAuthClientError,
  assertSafeCimdUrl,
  clearCimdCacheForTests,
  extractClientAuth,
  fetchClientMetadataDocumentCore,
  isBlockedSsrfHostname,
  isCimdClientId,
  isValidOAuthRedirectUri,
  normalizeResourceUri,
  redirectUriMatchesRegistered,
  resourceMatchesAllowed,
  validateStaticAllowedResources,
} from "./oauth-clients-core";

describe("oauth-clients validation & SSRF protection", () => {
  beforeEach(() => {
    clearCimdCacheForTests();
  });

  it("validates RFC 8252 and OAuth 2.1 redirect URIs", () => {
    expect(isValidOAuthRedirectUri("https://app.example.com/callback")).toBe(true);
    expect(isValidOAuthRedirectUri("http://localhost:3000/callback")).toBe(true);
    expect(isValidOAuthRedirectUri("http://127.0.0.1/callback")).toBe(true);
    expect(isValidOAuthRedirectUri("http://127.0.0.1:54321/cb")).toBe(true);
    expect(isValidOAuthRedirectUri("http://[::1]:8080/cb")).toBe(true);
    expect(isValidOAuthRedirectUri("cursor://anysphere.cursor-retrieval/oauth")).toBe(true);
    expect(isValidOAuthRedirectUri("vscode://mcp/callback")).toBe(true);
    expect(isValidOAuthRedirectUri("com.example.app:/oauth/callback")).toBe(true);

    // Invalid / unsafe URIs
    expect(isValidOAuthRedirectUri("http://example.com/callback")).toBe(false);
    expect(isValidOAuthRedirectUri("https://app.example.com/cb#frag")).toBe(false);
    expect(isValidOAuthRedirectUri("https://user:pass@app.example.com/cb")).toBe(false);
    expect(isValidOAuthRedirectUri("javascript:alert(1)")).toBe(false);
    expect(isValidOAuthRedirectUri("data:text/html,hi")).toBe(false);
    expect(isValidOAuthRedirectUri("file:///etc/passwd")).toBe(false);
  });

  it("matches loopback redirect URIs with ephemeral ports per RFC 8252", () => {
    expect(
      redirectUriMatchesRegistered("http://127.0.0.1:49812/callback", [
        "http://127.0.0.1/callback",
      ]),
    ).toBe(true);
    expect(
      redirectUriMatchesRegistered("http://localhost:61234/cb", ["http://localhost:3000/cb"]),
    ).toBe(true);
    expect(
      redirectUriMatchesRegistered("http://127.0.0.1:49812/other", [
        "http://127.0.0.1/callback",
      ]),
    ).toBe(false);
    expect(
      redirectUriMatchesRegistered("https://app.example.com:8443/cb", [
        "https://app.example.com/cb",
      ]),
    ).toBe(false);
  });

  it("normalizes and matches RFC 8707 resource URIs", () => {
    expect(normalizeResourceUri("https://flamingo.semistrict.com/mcp")).toBe(
      "https://flamingo.semistrict.com/mcp",
    );
    expect(normalizeResourceUri("https://flamingo.semistrict.com")).toBe(
      "https://flamingo.semistrict.com",
    );
    expect(normalizeResourceUri("http://127.0.0.1:8787/mcp")).toBe("http://127.0.0.1:8787/mcp");
    expect(normalizeResourceUri("http://evil.example.com/mcp")).toBeNull();
    expect(normalizeResourceUri("https://flamingo.semistrict.com/mcp#frag")).toBeNull();

    expect(
      resourceMatchesAllowed("https://flamingo.semistrict.com/mcp", [
        "https://flamingo.semistrict.com",
      ]),
    ).toBe(true);
    expect(
      resourceMatchesAllowed("https://flamingo.semistrict.com/mcp", [
        "https://flamingo.semistrict.com/mcp",
      ]),
    ).toBe(true);
    expect(
      resourceMatchesAllowed("https://other.semistrict.com/mcp", [
        "https://flamingo.semistrict.com/mcp",
      ]),
    ).toBe(false);
  });

  it("distinguishes CIMD URLs from origin URLs and enforces SSRF blocklist", () => {
    expect(isCimdClientId("https://client.example.com/oauth/client.json")).toBe(true);
    expect(isCimdClientId("https://client.example.com")).toBe(false);
    expect(isCimdClientId("https://client.example.com/")).toBe(false);
    expect(isCimdClientId("http://client.example.com/oauth/client.json")).toBe(false);

    // Blocked private / loopback / metadata hostnames
    for (const host of [
      "localhost",
      "sub.localhost",
      "foo.local",
      "service.internal",
      "metadata.google.internal",
      "127.0.0.1",
      "127.0.1.1",
      "10.0.0.1",
      "172.16.0.1",
      "172.31.255.255",
      "192.168.1.1",
      "169.254.169.254",
      "100.64.0.1",
      "0.0.0.0",
      "2130706433",
      "0x7f000001",
      "[::1]",
      "[fc00::1]",
      "[fe80::1]",
      "[::ffff:127.0.0.1]",
      "[::ffff:7f00:1]",
      "intranet",
    ]) {
      expect(isBlockedSsrfHostname(host), `expected ${host} to be blocked`).toBe(true);
    }

    expect(isBlockedSsrfHostname("flamingo.semistrict.com")).toBe(false);
    expect(isBlockedSsrfHostname("1.1.1.1")).toBe(false);

    expect(() => assertSafeCimdUrl("https://169.254.169.254/latest/meta-data")).toThrow(
      OAuthClientError,
    );
    expect(() => assertSafeCimdUrl("https://127.0.0.1/client.json")).toThrow(OAuthClientError);
    expect(() => assertSafeCimdUrl("https://client.example.com:8443/client.json")).toThrow(
      OAuthClientError,
    );
    expect(assertSafeCimdUrl("https://client.example.com/oauth/client.json").hostname).toBe(
      "client.example.com",
    );
  });

  it("fetches, validates, and caches CIMD documents", async () => {
    let fetches = 0;
    const mockFetch: typeof fetch = async (input) => {
      fetches++;
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      expect(url).toBe("https://mcp-client.example.com/oauth/metadata.json");
      return new Response(
        JSON.stringify({
          client_id: "https://mcp-client.example.com/oauth/metadata.json",
          client_name: "Example MCP IDE",
          redirect_uris: ["http://127.0.0.1/cb", "cursor://callback"],
          grant_types: ["authorization_code", "refresh_token"],
          token_endpoint_auth_method: "none",
          scope: "openid mcp:tools",
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "public, max-age=600",
          },
        },
      );
    };

    const { doc: doc1 } = await fetchClientMetadataDocumentCore(
      "https://mcp-client.example.com/oauth/metadata.json",
      mockFetch,
    );
    const { doc: doc2 } = await fetchClientMetadataDocumentCore(
      "https://mcp-client.example.com/oauth/metadata.json",
      mockFetch,
    );
    expect(fetches).toBe(1);
    expect(doc1.clientName).toBe("Example MCP IDE");
    expect(doc2.redirectUris).toEqual(["http://127.0.0.1/cb", "cursor://callback"]);
    expect(doc2.scopes).toEqual(["openid", "mcp:tools"]);

    // Rejects client_id mismatch
    const mismatchFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          client_id: "https://evil.example.com/other.json",
          redirect_uris: ["https://evil.example.com/cb"],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );

    await expect(
      fetchClientMetadataDocumentCore("https://mismatch.example.com/client.json", mismatchFetch),
    ).rejects.toThrow(/does not match/);
  });

  it("extracts client_secret_basic, client_secret_post, and rejects dual auth", () => {
    const basicReq = new Request("https://bouncer.semistrict.com/oauth/token", {
      method: "POST",
      headers: {
        Authorization: `Basic ${btoa("cli_agent1:bcs_secret%2Bvalue")}`,
      },
    });
    expect(extractClientAuth(basicReq, {})).toEqual({
      clientId: "cli_agent1",
      clientSecret: "bcs_secret+value",
      clientAssertion: null,
      authMethod: "client_secret_basic",
    });

    const postReq = new Request("https://bouncer.semistrict.com/oauth/token", {
      method: "POST",
    });
    expect(
      extractClientAuth(postReq, { client_id: "cli_agent1", client_secret: "bcs_secret" }),
    ).toEqual({
      clientId: "cli_agent1",
      clientSecret: "bcs_secret",
      clientAssertion: null,
      authMethod: "client_secret_post",
    });

    // Rejects both Basic and body secret simultaneously
    expect(() => extractClientAuth(basicReq, { client_secret: "bcs_other" })).toThrow(
      OAuthClientError,
    );
  });

  it("extracts an RFC 7523 client assertion and rejects mixing it with other methods", () => {
    const req = new Request("https://bouncer.semistrict.com/oauth/token", { method: "POST" });
    expect(
      extractClientAuth(req, {
        client_id: "https://app.example.com",
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        client_assertion: "h.p.s",
      }),
    ).toEqual({
      clientId: "https://app.example.com",
      clientSecret: null,
      clientAssertion: "h.p.s",
      authMethod: "private_key_jwt",
    });

    expect(() =>
      extractClientAuth(req, {
        client_assertion_type: "urn:example:other",
        client_assertion: "h.p.s",
      }),
    ).toThrow("client_assertion requires client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer");

    expect(() =>
      extractClientAuth(req, {
        client_secret: "bcs_secret",
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        client_assertion: "h.p.s",
      }),
    ).toThrow("Use exactly one client authentication method");
  });
});

describe("static client allowed_resources", () => {
  const APP = { clientId: "https://app.example.com", origin: "https://app.example.com" };

  it("accepts only resources on the app's own origin", () => {
    expect(
      validateStaticAllowedResources(
        ["https://app.example.com/mcp", " https://app.example.com/mcp ", "https://app.example.com/api"],
        APP,
      ),
    ).toEqual(["https://app.example.com/mcp", "https://app.example.com/api"]);
    expect(() =>
      validateStaticAllowedResources(["https://victim.example.com/mcp"], APP),
    ).toThrow(
      'allowed_resources must be on the app\'s own origin (https://app.example.com): "https://victim.example.com/mcp"',
    );
  });

  it("takes none for a private app, whose only audience is its client_id", () => {
    const PRIVATE = {
      clientId: "urn:bouncer:private:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      origin: "http://localhost:8787",
    };
    expect(validateStaticAllowedResources([], PRIVATE)).toEqual([]);
    expect(() => validateStaticAllowedResources(["http://localhost:8787/api"], PRIVATE)).toThrow(
      "A private app's clients take no allowed_resources",
    );
  });
});
