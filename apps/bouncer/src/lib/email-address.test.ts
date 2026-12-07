import { describe, expect, it } from "vitest";
import { canonicalEmailForRateLimit, isDisposableEmail } from "./email-address";

describe("email-address security helpers", () => {
  it("flags disposable email domains and their subdomains while allowing legitimate providers", () => {
    expect(isDisposableEmail("bot@mailinator.com")).toBe(true);
    expect(isDisposableEmail("bot@sub.mailinator.com")).toBe(true);
    expect(isDisposableEmail("spam@10minutemail.com")).toBe(true);
    expect(isDisposableEmail("throwaway@guerrillamail.com")).toBe(true);
    expect(isDisposableEmail("temp@yopmail.com")).toBe(true);

    expect(isDisposableEmail("alice@gmail.com")).toBe(false);
    expect(isDisposableEmail("alice@proton.me")).toBe(false);
    expect(isDisposableEmail("alice@fastmail.com")).toBe(false);
    expect(isDisposableEmail("alice@icloud.com")).toBe(false);
    expect(isDisposableEmail("alice@example.com")).toBe(false);
  });

  it("canonicalizes +subaddresses and Gmail dot-aliases for rate-limit bucketing", () => {
    expect(canonicalEmailForRateLimit("Alice+spam1@example.com")).toBe("alice@example.com");
    expect(canonicalEmailForRateLimit("a.l.i.c.e+bot99@gmail.com")).toBe("alice@gmail.com");
    expect(canonicalEmailForRateLimit("a.l.i.c.e+bot99@googlemail.com")).toBe("alice@gmail.com");
    expect(canonicalEmailForRateLimit("first.last@company.com")).toBe("first.last@company.com");
  });
});
