import { describe, expect, it } from "vitest";
import {
  DEFAULT_APP_POLICY,
  isPolicyAdmin,
  isPolicyDomainAllowed,
  parseAppPolicy,
} from "./app-policy";

describe("app policy (v1)", () => {
  it("defaults every optional field", () => {
    expect(parseAppPolicy({ v: 1 })).toEqual(DEFAULT_APP_POLICY);
  });

  it("normalizes admins, domains, roles and flags", () => {
    expect(
      parseAppPolicy({
        v: 1,
        name: "  Flamingo  ",
        waitlist: true,
        waitlist_mode: "app",
        admins: ["Owner@Example.com", "owner@example.com", "b@example.com"],
        allowed_domains: ["@Example.com", "acme.io"],
        orgs: true,
        default_role: "Viewer",
        multiple_roles: true,
        roles: { Viewer: ["docs:read", "docs:read"], editor: ["docs:write"] },
        request_name: true,
        request_username: true,
        min_age: 18,
        native_clients: true,
      }),
    ).toEqual({
      name: "Flamingo",
      waitlist: true,
      waitlistMode: "app",
      admins: ["b@example.com", "owner@example.com"],
      allowedDomains: ["acme.io", "example.com"],
      orgs: true,
      defaultRole: "viewer",
      multipleRoles: true,
      roles: { editor: ["docs:write"], viewer: ["docs:read"] },
      requestName: true,
      requestUsername: true,
      minAge: 18,
      nativeClients: true,
    });
  });

  it("rejects invalid policies with a precise message", () => {
    expect(() => parseAppPolicy({ v: 2 })).toThrow('Unsupported policy version (expected "v": 1)');
    expect(() => parseAppPolicy({ v: 1, admins: ["not-an-email"] })).toThrow(
      'Invalid admin email: "not-an-email"',
    );
    expect(() => parseAppPolicy({ v: 1, allowed_domains: ["com"] })).toThrow(
      'Invalid allowed domain: "com"',
    );
    expect(() => parseAppPolicy({ v: 1, waitlist: "yes" })).toThrow('"waitlist" must be a boolean');
    expect(() => parseAppPolicy({ v: 1, min_age: 200 })).toThrow("min_age must be between 1 and 120");
    expect(() => parseAppPolicy({ v: 1, waitlist_mode: "maybe" })).toThrow(
      '"waitlist_mode" must be "bouncer" or "app"',
    );
  });

  it("matches admins and allowed domains case-insensitively", () => {
    const policy = parseAppPolicy({
      v: 1,
      admins: ["owner@example.com"],
      allowed_domains: ["acme.io"],
    });
    expect(isPolicyAdmin(policy, "OWNER@example.com")).toBe(true);
    expect(isPolicyAdmin(policy, "other@example.com")).toBe(false);
    expect(isPolicyDomainAllowed(policy, "dev@ACME.io")).toBe(true);
    expect(isPolicyDomainAllowed(policy, "dev@sub.acme.io")).toBe(false);
  });
});
