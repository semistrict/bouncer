import { describe, expect, it } from "vitest";
import { generateSigningKeyPair, signJwt } from "./crypto";
import {
  LogoutValidationError,
  buildLogoutCorsHeaders,
  collectTokensToRevoke,
  logoutByGetUrl,
  parseLogoutRequestParams,
  shouldReturnJsonLogoutResponse,
  validatePostLogoutRedirect,
  verifyIdTokenHint,
} from "./logout";

const ISSUER = "https://bouncer.semistrict.com";

describe("RP-Initiated Logout validation & helpers", () => {
  it("validates post_logout_redirect_uri matching client_id origin and preserves query/state", () => {
    const res = validatePostLogoutRedirect({
      clientId: "https://browsish.semistrict.com",
      postLogoutRedirectUri: "https://browsish.semistrict.com/signed-out?from=menu",
      state: "xyz_123",
      issuer: ISSUER,
    });
    expect(res).toEqual({
      redirectUrl: "https://browsish.semistrict.com/signed-out?from=menu&state=xyz_123",
      clientOrigin: "https://browsish.semistrict.com",
    });
  });

  it("allows loopback client_id without port to redirect to any ephemeral loopback port", () => {
    const res = validatePostLogoutRedirect({
      clientId: "http://127.0.0.1",
      postLogoutRedirectUri: "http://127.0.0.1:54321/signed-out",
      issuer: ISSUER,
    });
    expect(res.redirectUrl).toBe("http://127.0.0.1:54321/signed-out");
  });

  it("matches a private app by its exact client_id and redirects only to its registered origin", () => {
    const A = "urn:bouncer:private:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const B = "urn:bouncer:private:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    // Two private apps claiming one host: never the same party.
    const privateAppOrigins = new Map([
      [A, "http://10.0.0.5:8080"],
      [B, "http://10.0.0.5:8080"],
    ]);
    expect(
      validatePostLogoutRedirect({
        clientId: A,
        idTokenHintAud: A,
        postLogoutRedirectUri: "http://10.0.0.5:8080/signed-out",
        issuer: ISSUER,
        privateAppOrigins,
      }),
    ).toEqual({ redirectUrl: "http://10.0.0.5:8080/signed-out", clientOrigin: "http://10.0.0.5:8080" });
    expect(() =>
      validatePostLogoutRedirect({ clientId: A, idTokenHintAud: B, issuer: ISSUER, privateAppOrigins }),
    ).toThrow("client_id does not match id_token_hint audience");
    // A public client_id on the claimed origin is another party.
    expect(() =>
      validatePostLogoutRedirect({
        clientId: "http://localhost:8787",
        idTokenHintAud: A,
        issuer: ISSUER,
        privateAppOrigins: new Map([[A, "http://localhost:8787"]]),
      }),
    ).toThrow("client_id does not match id_token_hint audience");
    // Exactly the registered origin: no other port, no loopback wildcard.
    for (const uri of ["http://10.0.0.5:8081/x", "https://10.0.0.5:8080/x", "http://10.0.0.5/x"]) {
      expect(() =>
        validatePostLogoutRedirect({ clientId: A, postLogoutRedirectUri: uri, issuer: ISSUER, privateAppOrigins }),
      ).toThrow(LogoutValidationError);
    }
    // An unregistered private client_id names nobody.
    expect(() => validatePostLogoutRedirect({ clientId: A, issuer: ISSUER })).toThrow(
      "is not a registered private app",
    );
  });

  it("allows same-origin Bouncer post_logout_redirect_uri without client_id or id_token_hint", () => {
    const res = validatePostLogoutRedirect({
      postLogoutRedirectUri: "https://bouncer.semistrict.com/login",
      issuer: ISSUER,
    });
    expect(res.redirectUrl).toBe("https://bouncer.semistrict.com/login");
  });

  it("rejects open redirects and invalid post_logout_redirect_uri values", () => {
    const badCases: Array<Parameters<typeof validatePostLogoutRedirect>[0]> = [
      // External redirect without client_id or id_token_hint
      {
        postLogoutRedirectUri: "https://evil.example.com/",
        issuer: ISSUER,
      },
      // Mismatched origin vs client_id
      {
        clientId: "https://browsish.semistrict.com",
        postLogoutRedirectUri: "https://evil.example.com/",
        issuer: ISSUER,
      },
      // Subdomain suffix spoofing
      {
        clientId: "https://browsish.semistrict.com",
        postLogoutRedirectUri: "https://browsish.semistrict.com.evil.example.com/",
        issuer: ISSUER,
      },
      // Protocol downgrade
      {
        clientId: "https://browsish.semistrict.com",
        postLogoutRedirectUri: "http://browsish.semistrict.com/",
        issuer: ISSUER,
      },
      // Different port on non-loopback
      {
        clientId: "https://browsish.semistrict.com",
        postLogoutRedirectUri: "https://browsish.semistrict.com:8443/",
        issuer: ISSUER,
      },
      // javascript: URI
      {
        clientId: "https://browsish.semistrict.com",
        postLogoutRedirectUri: "javascript:alert(1)",
        issuer: ISSUER,
      },
      // Embedded credentials trick
      {
        clientId: "https://browsish.semistrict.com",
        postLogoutRedirectUri: "https://browsish.semistrict.com@evil.example.com/",
        issuer: ISSUER,
      },
      // Fragment disallowed
      {
        clientId: "https://browsish.semistrict.com",
        postLogoutRedirectUri: "https://browsish.semistrict.com/#frag",
        issuer: ISSUER,
      },
      // Mismatched client_id vs id_token_hint audience
      {
        clientId: "https://app-a.example.com",
        idTokenHintAud: "https://app-b.example.com",
        postLogoutRedirectUri: "https://app-a.example.com/",
        issuer: ISSUER,
      },
      // Invalid client_id with path
      {
        clientId: "https://browsish.semistrict.com/app",
        postLogoutRedirectUri: "https://browsish.semistrict.com/",
        issuer: ISSUER,
      },
    ];

    for (const c of badCases) {
      expect(() => validatePostLogoutRedirect(c)).toThrow(LogoutValidationError);
    }
  });

  it("verifies ML-DSA-65 id_token_hint including expired tokens, and rejects tampered/wrong-issuer hints", async () => {
    const kp1 = await generateSigningKeyPair();
    const kp2 = await generateSigningKeyPair();
    const now = Math.floor(Date.now() / 1000);

    // Expired ID token hint must still be accepted per OIDC RP-Initiated Logout 1.0
    const expiredHint = await signJwt(
      {
        iss: ISSUER,
        sub: "usr_abc",
        aud: "https://browsish.semistrict.com",
        iat: now - 7200,
        exp: now - 3600,
      },
      kp1.privateJwk,
    );

    const verified = await verifyIdTokenHint(expiredHint, { keys: [kp1.publicJwk] }, ISSUER);
    expect(verified).toEqual({
      aud: "https://browsish.semistrict.com",
      sub: "usr_abc",
    });

    // Wrong signing key -> rejected
    await expect(
      verifyIdTokenHint(expiredHint, { keys: [kp2.publicJwk] }, ISSUER),
    ).rejects.toThrow(LogoutValidationError);

    // Wrong issuer -> rejected
    await expect(
      verifyIdTokenHint(expiredHint, { keys: [kp1.publicJwk] }, "https://other-idp.example.com"),
    ).rejects.toThrow(LogoutValidationError);

    // Malformed JWT -> rejected
    await expect(
      verifyIdTokenHint("not-a-jwt", { keys: [kp1.publicJwk] }, ISSUER),
    ).rejects.toThrow(LogoutValidationError);

    // Access tokens and device certificates are signed by the same key, but are not ID tokens
    for (const typ of ["at+jwt", "bouncer-device-cert+jwt"]) {
      const other = await signJwt(
        { iss: ISSUER, sub: "usr_abc", aud: "https://browsish.semistrict.com", iat: now, exp: now + 60 },
        kp1.privateJwk,
        typ,
      );
      await expect(verifyIdTokenHint(other, { keys: [kp1.publicJwk] }, ISSUER)).rejects.toThrow(
        "id_token_hint is not an ID token",
      );
    }
  });

  it("parses GET query and POST form/JSON/multipart bodies including Origin: null", async () => {
    const getReq = new Request(
      "https://bouncer.semistrict.com/oauth/logout?client_id=https%3A%2F%2Fbrowsish.semistrict.com&post_logout_redirect_uri=https%3A%2F%2Fbrowsish.semistrict.com%2F&state=s1",
      { method: "GET" },
    );
    const getParams = await parseLogoutRequestParams(getReq);
    expect(getParams.clientId).toBe("https://browsish.semistrict.com");
    expect(getParams.postLogoutRedirectUri).toBe("https://browsish.semistrict.com/");
    expect(getParams.state).toBe("s1");

    const postFormReq = new Request("https://bouncer.semistrict.com/oauth/logout", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Origin: "null",
      },
      body: new URLSearchParams({
        client_id: "https://browsish.semistrict.com",
        post_logout_redirect_uri: "https://browsish.semistrict.com/bye",
        refresh_token: "rt_123",
        state: "s2",
      }).toString(),
    });
    const postFormParams = await parseLogoutRequestParams(postFormReq);
    expect(postFormParams.clientId).toBe("https://browsish.semistrict.com");
    expect(postFormParams.postLogoutRedirectUri).toBe("https://browsish.semistrict.com/bye");
    expect(postFormParams.refreshToken).toBe("rt_123");
    expect(postFormParams.state).toBe("s2");
    expect(collectTokensToRevoke(postFormParams)).toEqual(["rt_123"]);

    const postJsonReq = new Request("https://bouncer.semistrict.com/oauth/logout", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "null",
      },
      body: JSON.stringify({
        refresh_token: "rt_a",
        access_token: "at_b",
        token: "rt_a",
      }),
    });
    const postJsonParams = await parseLogoutRequestParams(postJsonReq);
    expect(collectTokensToRevoke(postJsonParams)).toEqual(["rt_a", "at_b"]);
    expect(shouldReturnJsonLogoutResponse(postJsonReq, false)).toBe(true);
    expect(shouldReturnJsonLogoutResponse(postFormReq, true)).toBe(false);
  });

  it("handles CORS headers safely for real origins and Origin: null", () => {
    const crossOriginReq = new Request("https://bouncer.semistrict.com/oauth/logout", {
      method: "POST",
      headers: { Origin: "https://browsish.semistrict.com" },
    });
    expect(buildLogoutCorsHeaders(crossOriginReq)).toMatchObject({
      "Access-Control-Allow-Origin": "https://browsish.semistrict.com",
      "Access-Control-Allow-Credentials": "true",
      Vary: "Origin",
    });

    const nullOriginReq = new Request("https://bouncer.semistrict.com/oauth/logout", {
      method: "POST",
      headers: { Origin: "null" },
    });
    const nullCors = buildLogoutCorsHeaders(nullOriginReq);
    expect(nullCors["Access-Control-Allow-Origin"]).toBe("*");
    expect(nullCors["Access-Control-Allow-Credentials"]).toBeUndefined();
  });

  it("sends a cookie-less form POST back as the same logout by GET, never with its tokens", () => {
    const url = new URL(
      logoutByGetUrl(ISSUER, {
        clientId: "https://app.example.com",
        idTokenHint: "eyJ.hint",
        postLogoutRedirectUri: "https://app.example.com/bye",
        state: "s1",
        refreshToken: "brt_secret",
        token: "tok_secret",
        accessToken: "bat_secret",
      }),
    );
    expect(`${url.origin}${url.pathname}`).toBe(`${ISSUER}/oauth/logout`);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      client_id: "https://app.example.com",
      id_token_hint: "eyJ.hint",
      post_logout_redirect_uri: "https://app.example.com/bye",
      state: "s1",
    });
  });
});
