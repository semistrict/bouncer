import { describe, expect, it, vi } from "vitest";
import { verifyAccessToken, verifyIdToken, verifyWorkloadToken } from "../src/index.js";
import { generateTestKeyPair, json, signJwt } from "./helpers.js";

const issuer = "https://issuer.workload.example";
const resource = "https://target.example/api/v1";
const clientId = "https://worker.example";
const options = { issuer, resource, clientId };
const typ = "bouncer-workload+jwt";
const now = Math.floor(Date.now() / 1000);
const claims = {
  iss: issuer, aud: resource, sub: clientId, client_id: clientId,
  org_id: "org_1", actor_type: "workload", jti: "id", iat: now, exp: now + 120,
};
const key = await generateTestKeyPair();
const jwks = { keys: [key.publicJwk] };
const verify = (token: string) => verifyWorkloadToken(token, { ...options, jwks });

describe("verifyWorkloadToken", () => {
  it("accepts the exact workload identity and keeps token profiles disjoint", async () => {
    const token = await signJwt(claims, key.privateKey, undefined, typ);
    expect(await verify(token)).toEqual(claims);
    await expect(verifyAccessToken(token, { issuer, resource, jwks })).rejects.toThrow();
    await expect(verifyIdToken(token, { issuer, audience: resource, jwks })).rejects.toThrow();
    for (const other of ["JWT", "at+jwt", "bouncer-device+jwt"]) {
      await expect(verify(await signJwt(claims, key.privateKey, undefined, other))).rejects.toThrow();
    }
    await expect(verify(await signJwt(claims, key.privateKey, null, typ))).rejects.toThrow();
    await expect(verifyWorkloadToken(token, {
      ...options, jwks: { keys: [{ ...key.publicJwk, use: "enc" }] },
    })).rejects.toThrow();
    const wrongKey = await generateTestKeyPair();
    await expect(verify(await signJwt(claims, wrongKey.privateKey, undefined, typ))).rejects.toThrow();
  });

  it("expires at the exact exp boundary with no grace period", async () => {
    const token = await signJwt(claims, key.privateKey, undefined, typ);
    const clock = vi.spyOn(Date, "now").mockReturnValue(claims.exp * 1000);
    try {
      await expect(verify(token)).rejects.toMatchObject({ code: "token_expired" });
    } finally {
      clock.mockRestore();
    }
  });

  it.each([
    { iss: issuer + "/" }, { aud: resource + "/" }, { aud: [resource] },
    { sub: resource }, { client_id: resource }, { actor_type: "agent" },
    { org_id: "" }, { jti: " " }, { iat: now + 60 }, { iat: now + 0.5 },
    { exp: now + 121 }, { exp: now - 1, iat: now - 2 }, { exp: now + 1, iat: now + 1 },
  ])("rejects mismatched or invalid signed claims %j", async (overrides) => {
    const token = await signJwt({ ...claims, ...overrides }, key.privateKey, undefined, typ);
    await expect(verify(token)).rejects.toThrow();
  });

  it("uses cached signing keys and refreshes once for a new or retired kid", async () => {
    const rotated = await generateTestKeyPair("new");
    const fetch = vi.fn(async () => json({ keys: [rotated.publicJwk] })).mockResolvedValueOnce(json(jwks));
    const oldToken = await signJwt(claims, key.privateKey, key.publicJwk.kid, typ);
    const nextToken = await signJwt(claims, rotated.privateKey, rotated.publicJwk.kid, typ);
    for (const token of [oldToken, oldToken, nextToken, nextToken]) {
      expect(await verifyWorkloadToken(token, { ...options, fetch })).toEqual(claims);
    }
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch).toHaveBeenCalledWith(issuer + "/.well-known/jwks.json", expect.anything());
    await expect(verifyWorkloadToken(oldToken, { ...options, fetch })).rejects.toMatchObject({ code: "unknown_kid" });
    expect(fetch).toHaveBeenCalledTimes(3);
  });
});
