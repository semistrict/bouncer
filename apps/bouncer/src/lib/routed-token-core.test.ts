import { describe, expect, it } from "vitest";
import { base64UrlDecode, base64UrlEncode } from "./crypto";
import { deriveRoutingKey, isRoutedToken, mintRoutedToken, routedTokenUser } from "./routed-token-core";

const USER = "u_AbCdEfGhIjKlMnOp";

describe("routed tokens", () => {
  it("route to their user, under the kind's prefix, with a 32-byte secret", async () => {
    const key = await deriveRoutingKey("server-secret");
    const refresh = await mintRoutedToken(key, "refresh", USER);
    const code = await mintRoutedToken(key, "code", USER);

    expect(refresh).toMatch(/^brt_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
    expect(code).toMatch(/^bac_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
    expect(await routedTokenUser(key, "refresh", refresh)).toBe(USER);
    expect(await routedTokenUser(key, "code", code)).toBe(USER);
  });

  it("never reveal the user id, nor let two tokens of one user be correlated", async () => {
    const key = await deriveRoutingKey("server-secret");
    const a = await mintRoutedToken(key, "refresh", USER);
    const b = await mintRoutedToken(key, "refresh", USER);
    const sealOf = (token: string) => token.slice(4, token.indexOf("."));

    expect(a).not.toContain(USER);
    expect(new TextDecoder().decode(base64UrlDecode(sealOf(a)))).not.toContain(USER);
    expect(sealOf(a)).not.toBe(sealOf(b));
  });

  it("route nowhere when the seal is tampered with, re-labelled, or from another key", async () => {
    const key = await deriveRoutingKey("server-secret");
    const token = await mintRoutedToken(key, "refresh", USER);
    const [head, secret] = token.split(".");
    const seal = base64UrlDecode(head.slice(4));
    seal[seal.length - 1] ^= 1;

    expect(await routedTokenUser(key, "refresh", `brt_${base64UrlEncode(seal)}.${secret}`)).toBeNull();
    expect(await routedTokenUser(key, "code", `bac_${head.slice(4)}.${secret}`)).toBeNull();
    expect(await routedTokenUser(key, "code", token)).toBeNull();
    expect(await routedTokenUser(await deriveRoutingKey("other-secret"), "refresh", token)).toBeNull();
    expect(await routedTokenUser(key, "refresh", `brt_A.${secret}`)).toBeNull();
    expect(await routedTokenUser(key, "refresh", `brt_AAAA.${secret}`)).toBeNull();
    expect(await routedTokenUser(key, "refresh", `${head}.short`)).toBeNull();
  });

  it("tell routed tokens of a kind from tokens minted before routing", async () => {
    const key = await deriveRoutingKey("server-secret");
    const refresh = await mintRoutedToken(key, "refresh", USER);
    // Pre-routing refresh tokens: 36 random bytes (48 base64url characters), never a ".".
    const legacy = "brt_x3vZ0q9Jm2LkQe7RtYp1WnSa5DfGhUiOcVbXzA8sKl4E";

    expect(isRoutedToken("refresh", refresh)).toBe(true);
    expect(isRoutedToken("code", refresh)).toBe(false);
    expect(isRoutedToken("refresh", legacy)).toBe(false);
  });
});
