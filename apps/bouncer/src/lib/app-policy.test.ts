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
        auto_domain_orgs: true,
        default_role: "Viewer",
        multiple_roles: true,
        roles: { Viewer: ["docs:read", "docs:read"], editor: ["docs:write"] },
        request_name: true,
        request_username: true,
        min_age: 18,
        native_clients: true,
        access_token_format: "jwt",
      }),
    ).toEqual({
      name: "Flamingo",
      waitlist: true,
      waitlistMode: "app",
      admins: ["b@example.com", "owner@example.com"],
      allowedDomains: ["acme.io", "example.com"],
      orgs: true,
      autoDomainOrgs: true,
      defaultRole: "viewer",
      multipleRoles: true,
      roles: { editor: ["docs:write"], viewer: ["docs:read"] },
      requestName: true,
      requestUsername: true,
      minAge: 18,
      nativeClients: true,
      accessTokenFormat: "jwt",
    });
  });

  it("keeps auto domain orgs off unless the policy turns them on", () => {
    // A policy sealed before the field existed keeps today's behaviour, even with orgs.
    expect(parseAppPolicy({ v: 1, orgs: true }).autoDomainOrgs).toBe(false);
    expect(parseAppPolicy({ v: 1, orgs: true, auto_domain_orgs: false }).autoDomainOrgs).toBe(false);
    expect(parseAppPolicy({ v: 1, orgs: true, auto_domain_orgs: true }).autoDomainOrgs).toBe(true);
  });

  it("rejects invalid policies with a precise message", () => {
    expect(() => parseAppPolicy({ v: 2 })).toThrow('Unsupported policy version (expected "v": 1)');
    expect(() => parseAppPolicy({ v: 1, admins: ["ok@example.com", "secret-typo"] })).toThrow(
      '"admins" entry 2 is not a valid email address',
    );
    expect(() => parseAppPolicy({ v: 1, allowed_domains: ["com"] })).toThrow(
      '"allowed_domains" entry 1 is not a registrable domain (e.g. "example.com")',
    );
    expect(() => parseAppPolicy({ v: 1, waitlist: "yes" })).toThrow('"waitlist" must be a boolean');
    expect(() => parseAppPolicy({ v: 1, min_age: 200 })).toThrow(
      '"min_age" must be an integer between 1 and 120',
    );
    expect(() => parseAppPolicy({ v: 1, default_role: "Secret Role" })).toThrow(
      '"default_role" must be 1-48 lowercase letters, digits, hyphens, or underscores',
    );
    expect(() => parseAppPolicy({ v: 1, waitlist_mode: "maybe" })).toThrow(
      '"waitlist_mode" must be "bouncer" or "app"',
    );
    expect(() => parseAppPolicy({ v: 1, auto_domain_orgs: true })).toThrow(
      '"auto_domain_orgs" needs "orgs": true',
    );
    expect(() => parseAppPolicy({ v: 1, orgs: true, auto_domain_orgs: "yes" })).toThrow(
      '"auto_domain_orgs" must be a boolean',
    );
    expect(() => parseAppPolicy({ v: 1, access_token_format: "JWT" })).toThrow(
      '"access_token_format" must be "opaque" or "jwt"',
    );
  });

  it("never echoes a sealed value in its error messages", () => {
    const secrets = ["ceo-private@stealth.example", "stealth-customer", "Top Secret", "Roles!"];
    const attempts: unknown[] = [
      { v: 1, admins: [secrets[0], secrets[1]] },
      { v: 1, allowed_domains: [secrets[1]] },
      { v: 1, default_role: secrets[2] },
      { v: 1, roles: { [secrets[3]]: ["x"] } },
      { v: 1, roles: { editor: [secrets[3]] } },
    ];
    for (const attempt of attempts) {
      let message = "";
      try {
        parseAppPolicy(attempt);
      } catch (err) {
        message = (err as Error).message;
      }
      expect(message).not.toBe("");
      for (const secret of secrets) expect(message).not.toContain(secret);
    }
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
