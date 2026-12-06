import { describe, expect, it } from "vitest";
import { sanitizeReturnTo } from "./auth";

describe("sanitizeReturnTo", () => {
  it("keeps paths on Bouncer, normalized as the browser will", () => {
    expect(sanitizeReturnTo("/authorize?client_id=x&y=1")).toBe("/authorize?client_id=x&y=1");
    expect(sanitizeReturnTo("/device?code=ABCD-EFGH#top")).toBe("/device?code=ABCD-EFGH#top");
    expect(sanitizeReturnTo("/a/../device")).toBe("/device");
  });

  it("never leaves Bouncer, whatever only looks relative", () => {
    for (const raw of [
      "//evil.example/x",
      "/\\evil.example/x",
      "/\t/evil.example",
      "/\n/evil.example",
      "/a/..//evil.example/authorize",
      "/.//evil.example",
      "https://evil.example",
      "evil.example",
      "",
      null,
      undefined,
    ]) {
      expect(sanitizeReturnTo(raw)).toBe("/");
    }
  });
});
