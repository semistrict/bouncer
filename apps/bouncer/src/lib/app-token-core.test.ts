import { describe, expect, it } from "vitest";
import {
  type AppTokenClaims,
  deriveAppTokenKey,
  mintAppToken,
  verifyAppToken,
} from "./app-token-core";

const claims: AppTokenClaims = {
  v: 1,
  origin: "https://app.example.com",
  app: "app_123",
  kid: "pq_1",
  iat: 1_800_000_000,
  exp: 1_800_000_600,
};

describe("app tokens", () => {
  it("round-trips and expires", async () => {
    const key = await deriveAppTokenKey("server-secret");
    const token = await mintAppToken(claims, key);
    expect(token.startsWith("bat_")).toBe(true);
    expect(await verifyAppToken(token, key, 1_800_000_100)).toEqual(claims);
    await expect(verifyAppToken(token, key, 1_800_000_600)).rejects.toThrow(
      "App token has expired",
    );
  });

  it("rejects tokens minted with another secret or tampered with", async () => {
    const key = await deriveAppTokenKey("server-secret");
    const token = await mintAppToken(claims, key);
    const otherKey = await deriveAppTokenKey("other-secret");
    await expect(verifyAppToken(token, otherKey, 1_800_000_100)).rejects.toThrow(
      "App token signature is invalid",
    );

    // A payload naming another app, carrying the genuine token's MAC.
    const forgedPayload = (await mintAppToken({ ...claims, app: "app_999" }, key))
      .slice(4)
      .split(".")[0];
    const mac = token.slice(4).split(".")[1];
    await expect(verifyAppToken(`bat_${forgedPayload}.${mac}`, key, 1_800_000_100)).rejects.toThrow(
      "App token signature is invalid",
    );
    await expect(verifyAppToken("bearer-xyz", key, 1_800_000_100)).rejects.toThrow(
      "Not an app token",
    );
  });
});
