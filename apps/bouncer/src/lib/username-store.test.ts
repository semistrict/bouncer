import { describe, expect, it } from "vitest";
import { normalizeUsername, usernameKvKey } from "./username-core";

describe("username validation & normalization", () => {
  it("normalizes valid usernames and strips optional leading @", () => {
    expect(normalizeUsername("Ada_Lovelace")).toBe("ada_lovelace");
    expect(normalizeUsername("  @Cool-User99  ")).toBe("cool-user99");
    expect(normalizeUsername("abc")).toBe("abc");
  });

  it("rejects invalid lengths, punctuation, or leading/trailing separators", () => {
    expect(() => normalizeUsername("")).toThrow();
    expect(() => normalizeUsername("ab")).toThrow();
    expect(() => normalizeUsername("a".repeat(33))).toThrow();
    expect(() => normalizeUsername("_leading")).toThrow();
    expect(() => normalizeUsername("trailing-")).toThrow();
    expect(() => normalizeUsername("bad space")).toThrow();
    expect(() => normalizeUsername("user.name")).toThrow();
  });

  it("scopes KV keys per appId and normalized username", () => {
    expect(usernameKvKey("app_123", "ada")).toBe("uname:app_123:ada");
    expect(usernameKvKey("app_456", "ada")).toBe("uname:app_456:ada");
  });
});
