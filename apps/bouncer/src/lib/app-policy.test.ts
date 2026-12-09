import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { DEFAULT_APP_AVATAR_CONFIG } from "./avatar";
import {
  AppPolicyError,
  DEFAULT_APP_POLICY,
  MAX_DEVICE_RETURN_URI_LENGTH,
  MAX_PRIVACY_POLICY_URI_LENGTH,
  MAX_TRUSTED_CLIENTS,
  MAX_TRUSTED_CLIENT_ORIGIN_LENGTH,
  isPolicyAdmin,
  parseAppPolicy,
  parseDeviceReturnUri,
  parsePrivacyPolicyUri,
  parseTrustedClientOrigin,
  retiredPolicyFields,
} from "./app-policy";

/** docs/testdata/privacy-policy-uri-v1.json: what every implementation must accept and reject. */
const privacyVector = JSON.parse(
  readFileSync(
    resolve(import.meta.dirname, "../../../../docs/testdata/privacy-policy-uri-v1.json"),
    "utf8",
  ),
) as {
  max_length: number;
  cases: Array<{ origin: string; input: string; valid: boolean; normalized?: string }>;
};

/** docs/testdata/device-return-uri-v1.json: what every implementation must accept and reject. */
const returnVector = JSON.parse(
  readFileSync(
    resolve(import.meta.dirname, "../../../../docs/testdata/device-return-uri-v1.json"),
    "utf8",
  ),
) as typeof privacyVector;

/** docs/testdata/trusted-client-origin-v1.json: what every implementation must accept and reject. */
const trustedClientsVector = JSON.parse(
  readFileSync(
    resolve(import.meta.dirname, "../../../../docs/testdata/trusted-client-origin-v1.json"),
    "utf8",
  ),
) as typeof privacyVector & { max_entries: number };

const ORIGIN = "https://app.example.com";

/** `parseAppPolicy` for the app at ORIGIN. */
function parse(raw: unknown) {
  return parseAppPolicy(raw, ORIGIN);
}

describe("app policy (v1)", () => {
  it("defaults every optional field", () => {
    expect(parse({ v: 1 })).toEqual(DEFAULT_APP_POLICY);
  });

  it("normalizes admins, roles and flags", () => {
    expect(
      parse({
        v: 1,
        name: "  Flamingo  ",
        waitlist: true,
        waitlist_mode: "app",
        admins: ["Owner@Example.com", "owner@example.com", "b@example.com"],
        orgs: true,
        auto_domain_orgs: true,
        default_role: "Viewer",
        multiple_roles: true,
        roles: { Viewer: ["docs:read", "docs:read"], editor: ["docs:write"] },
        request_name: true,
        request_username: true,
        min_age: 18,
        native_clients: true,
        device_return_uris: ["Flamingo://signed-in", "flamingo://signed-in", "https://APP.example.com/done"],
        access_token_format: "jwt",
        trusted_clients: ["https://Loopin.Example.com", "https://loopin.example.com", "https://app.example.com"],
        privacy_policy_uri: "https://APP.example.com/privacy",
        impersonation_supported: true,
        temporary_accounts: true,
        temporary_account_ttl_seconds: 1800,
        temporary_token_format: "short",
        temporary_account_pow: "optional",
        avatar: { style: "pixel", styles: ["critter", "pixel", "critter"], palette: ["#FF8FAB", "#112233"], shape: "none" },
      }),
    ).toEqual({
      name: "Flamingo",
      waitlist: true,
      waitlistMode: "app",
      admins: ["b@example.com", "owner@example.com"],
      orgs: true,
      autoDomainOrgs: true,
      defaultRole: "viewer",
      multipleRoles: true,
      roles: { editor: ["docs:write"], viewer: ["docs:read"] },
      requestName: true,
      requestUsername: true,
      minAge: 18,
      nativeClients: true,
      deviceReturnUris: ["flamingo://signed-in", "https://app.example.com/done"],
      accessTokenFormat: "jwt",
      trustedClients: ["https://loopin.example.com"],
      privacyPolicyUri: "https://app.example.com/privacy",
      impersonationSupported: true,
      temporaryAccounts: true,
      temporaryAccountTtlSec: 1800,
      temporaryTokenFormat: "short",
      temporaryAccountPow: "optional",
      appearance: null,
      avatar: { style: "pixel", styles: ["critter", "pixel"], palette: ["#ff8fab", "#112233"], shape: "none" },
    });
  });

  it("defaults and validates avatar", () => {
    expect(parse({ v: 1 }).avatar).toEqual(DEFAULT_APP_AVATAR_CONFIG);
    expect(parse({ v: 1, avatar: { style: "bubbles" } }).avatar).toEqual({
      ...DEFAULT_APP_AVATAR_CONFIG,
      style: "bubbles",
      styles: ["bubbles"],
    });
    expect(parse({ v: 1, avatar: { styles: ["pixel", "bubbles"] } }).avatar.style).toBe("pixel");
    for (const [avatar, message] of [
      ["critter", '"avatar" must be a JSON object'],
      [{ style: "dragon" }, '"avatar.style" must be one of "critter", "pixel", "bubbles"'],
      [{ styles: [] }, '"avatar.styles" must be a non-empty array'],
      [{ style: "pixel", styles: ["critter"] }, '"avatar.styles" must include "avatar.style"'],
      [{ palette: ["#ff8fab"] }, '"avatar.palette" must be an array of 2 to 8 distinct'],
      [{ palette: ["#ff8fab", "#FF8FAB"] }, '"avatar.palette" must be an array of 2 to 8 distinct'],
      [{ palette: ["#ff8fab", "red"] }, '"avatar.palette" must be an array of 2 to 8 distinct'],
      [{ palette: Array.from({ length: 9 }, (_, i) => `#00000${i}`) }, '"avatar.palette" must be'],
      [{ shape: "hexagon" }, '"avatar.shape" must be one of "circle", "squircle", "square", "none"'],
    ] as const) {
      expect(() => parse({ v: 1, avatar })).toThrow(message);
    }
  });

  it("validates temporary_accounts, ttl, temporary_token_format, and temporary_account_pow", () => {
    expect(parse({ v: 1 }).temporaryAccounts).toBe(false);
    expect(parse({ v: 1 }).temporaryAccountTtlSec).toBe(3600);
    expect(parse({ v: 1 }).temporaryTokenFormat).toBe("default");
    expect(parse({ v: 1 }).temporaryAccountPow).toBe("required");
    expect(parse({ v: 1, native_clients: true, temporary_accounts: true }).temporaryAccountTtlSec).toBe(3600);
    expect(parse({ v: 1, native_clients: true, temporary_accounts: true }).temporaryTokenFormat).toBe("default");
    expect(parse({ v: 1, native_clients: true, temporary_accounts: true }).temporaryAccountPow).toBe("required");
    expect(
      parse({
        v: 1,
        native_clients: true,
        temporary_accounts: true,
        temporary_account_ttl_seconds: 300,
        temporary_token_format: "short",
        temporary_account_pow: "optional",
      }),
    ).toMatchObject({
      temporaryAccountTtlSec: 300,
      temporaryTokenFormat: "short",
      temporaryAccountPow: "optional",
    });
    expect(
      parse({
        v: 1,
        native_clients: true,
        temporary_accounts: true,
        temporary_account_ttl_seconds: 86400,
      }).temporaryAccountTtlSec,
    ).toBe(86400);

    expect(() => parse({ v: 1, temporary_accounts: "yes" })).toThrow(
      '"temporary_accounts" must be a boolean',
    );
    expect(() => parse({ v: 1, temporary_accounts: true })).toThrow(
      '"temporary_accounts" needs "native_clients": true',
    );
    expect(() => parse({ v: 1, temporary_account_ttl_seconds: 600 })).toThrow(
      '"temporary_account_ttl_seconds" needs "temporary_accounts": true',
    );
    expect(() => parse({ v: 1, temporary_token_format: "short" })).toThrow(
      '"temporary_token_format" needs "temporary_accounts": true',
    );
    expect(() => parse({ v: 1, temporary_account_pow: "optional" })).toThrow(
      '"temporary_account_pow" needs "temporary_accounts": true',
    );
    expect(() =>
      parse({ v: 1, native_clients: true, temporary_accounts: true, temporary_token_format: "tiny" }),
    ).toThrow('"temporary_token_format" must be "default" or "short"');
    expect(() =>
      parse({ v: 1, native_clients: true, temporary_accounts: true, temporary_account_pow: "none" }),
    ).toThrow('"temporary_account_pow" must be "required" or "optional"');
    expect(() =>
      parse({ v: 1, native_clients: true, temporary_accounts: true, temporary_account_ttl_seconds: 299 }),
    ).toThrow('"temporary_account_ttl_seconds" must be an integer between 300 and 86400');
    expect(() =>
      parse({ v: 1, native_clients: true, temporary_accounts: true, temporary_account_ttl_seconds: 86401 }),
    ).toThrow('"temporary_account_ttl_seconds" must be an integer between 300 and 86400');
    expect(() =>
      parse({ v: 1, native_clients: true, temporary_accounts: true, temporary_account_ttl_seconds: 3600.5 }),
    ).toThrow('"temporary_account_ttl_seconds" must be an integer between 300 and 86400');
  });

  it("keeps impersonation off unless the policy turns it on", () => {
    expect(parse({ v: 1 }).impersonationSupported).toBe(false);
    expect(() => parse({ v: 1, impersonation_supported: "yes" })).toThrow('"impersonation_supported" must be a boolean');
  });

  it("keeps auto domain orgs off unless the policy turns them on", () => {
    // A policy sealed before the field existed keeps today's behaviour, even with orgs.
    expect(parse({ v: 1, orgs: true }).autoDomainOrgs).toBe(false);
    expect(parse({ v: 1, orgs: true, auto_domain_orgs: false }).autoDomainOrgs).toBe(false);
    expect(parse({ v: 1, orgs: true, auto_domain_orgs: true }).autoDomainOrgs).toBe(true);
  });

  it("rejects invalid policies with a precise message", () => {
    expect(() => parse({ v: 2 })).toThrow('Unsupported policy version (expected "v": 1)');
    expect(() => parse({ v: 1, admins: ["ok@example.com", "secret-typo"] })).toThrow(
      '"admins" entry 2 is not a valid email address',
    );
    expect(() => parse({ v: 1, waitlist: "yes" })).toThrow('"waitlist" must be a boolean');
    expect(() => parse({ v: 1, min_age: 200 })).toThrow(
      '"min_age" must be an integer between 1 and 120',
    );
    expect(() => parse({ v: 1, default_role: "Secret Role" })).toThrow(
      '"default_role" must be 1-48 lowercase letters, digits, hyphens, or underscores',
    );
    expect(() => parse({ v: 1, waitlist_mode: "maybe" })).toThrow(
      '"waitlist_mode" must be "bouncer" or "app"',
    );
    expect(() => parse({ v: 1, auto_domain_orgs: true })).toThrow(
      '"auto_domain_orgs" needs "orgs": true',
    );
    expect(() => parse({ v: 1, orgs: true, auto_domain_orgs: "yes" })).toThrow(
      '"auto_domain_orgs" must be a boolean',
    );
    expect(() => parse({ v: 1, access_token_format: "JWT" })).toThrow(
      '"access_token_format" must be "opaque" or "jwt"',
    );
    expect(() => parse({ v: 1, privacy_policy_uri: "javascript:alert(1)" })).toThrow(
      '"privacy_policy_uri" must be an absolute URL starting with https://',
    );
    expect(() => parse({ v: 1, privacy_policy_uri: "http://app.example.com/privacy" })).toThrow(
      '"privacy_policy_uri" must be an https:// URL (or on the app\'s own http:// origin)',
    );
    expect(() => parse({ v: 1, privacy_policy_uri: 42 })).toThrow(
      '"privacy_policy_uri" must be a string',
    );
  });

  it("never echoes a sealed value in its error messages", () => {
    const secrets = ["ceo-private@stealth.example", "stealth-customer", "Top Secret", "Roles!"];
    const attempts: unknown[] = [
      { v: 1, admins: [secrets[0], secrets[1]] },
      { v: 1, default_role: secrets[2] },
      { v: 1, roles: { [secrets[3]]: ["x"] } },
      { v: 1, roles: { editor: [secrets[3]] } },
      { v: 1, privacy_policy_uri: `http://${secrets[1]}.example/privacy` },
      { v: 1, privacy_policy_uri: `https://${secrets[1]}:pw@example.com/privacy` },
      { v: 1, native_clients: true, device_return_uris: [`https://${secrets[1]}.example/done`] },
      { v: 1, native_clients: true, device_return_uris: [`${secrets[1]}://user:pw@done`] },
      { v: 1, trusted_clients: [`http://${secrets[1]}.example`] },
      { v: 1, trusted_clients: [`https://*.${secrets[1]}.example`] },
    ];
    for (const attempt of attempts) {
      let message = "";
      try {
        parse(attempt);
      } catch (err) {
        message = (err as Error).message;
      }
      expect(message).not.toBe("");
      for (const secret of secrets) expect(message).not.toContain(secret);
    }
  });

  it("matches admins case-insensitively", () => {
    const policy = parse({ v: 1, admins: ["owner@example.com"] });
    expect(isPolicyAdmin(policy, "OWNER@example.com")).toBe(true);
    expect(isPolicyAdmin(policy, "other@example.com")).toBe(false);
  });

  it("ignores the retired allowed_domains, valid or not, and names it as retired", () => {
    // Older SDKs still publish it: the app keeps working, and the field grants nothing.
    for (const allowed_domains of [["acme.io"], ["com"], "acme.io", 42]) {
      const raw = { v: 1, waitlist: true, allowed_domains };
      expect(parse(raw)).toEqual({ ...DEFAULT_APP_POLICY, waitlist: true });
      expect(retiredPolicyFields(raw)).toEqual(["allowed_domains"]);
    }
    expect(retiredPolicyFields({ v: 1, waitlist: true })).toEqual([]);
  });
});

describe("privacy_policy_uri", () => {
  it("accepts and normalizes exactly the cross-language vector's valid cases", () => {
    expect(privacyVector.max_length).toBe(MAX_PRIVACY_POLICY_URI_LENGTH);
    for (const c of privacyVector.cases) {
      if (c.valid) {
        expect(parsePrivacyPolicyUri(c.input, c.origin), c.input).toBe(c.normalized);
      } else {
        expect(() => parsePrivacyPolicyUri(c.input, c.origin), c.input).toThrow(AppPolicyError);
      }
    }
  });

  it("caps the length as written and as normalized", () => {
    const prefix = `${ORIGIN}/`;
    const longest = prefix + "a".repeat(MAX_PRIVACY_POLICY_URI_LENGTH - prefix.length);
    expect(parsePrivacyPolicyUri(longest, ORIGIN)).toBe(longest);
    expect(() => parsePrivacyPolicyUri(`${longest}a`, ORIGIN)).toThrow("at most 2048 characters");
    // 1,000 characters that percent-encode to 6,000.
    expect(() => parsePrivacyPolicyUri(prefix + "ü".repeat(1000), ORIGIN)).toThrow(
      "at most 2048 characters once normalized",
    );
  });

  it("is absent unless the policy sets it", () => {
    expect(parse({ v: 1 }).privacyPolicyUri).toBeNull();
    expect(parse({ v: 1, privacy_policy_uri: null }).privacyPolicyUri).toBeNull();
  });

  it("allows plain http only on the app's own http origin", () => {
    const local = "http://localhost:8787";
    expect(parseAppPolicy({ v: 1, privacy_policy_uri: `${local}/privacy` }, local).privacyPolicyUri).toBe(
      `${local}/privacy`,
    );
    expect(() => parse({ v: 1, privacy_policy_uri: `${local}/privacy` })).toThrow(AppPolicyError);
  });
});

describe("device_return_uris", () => {
  it("accepts and normalizes exactly the cross-language vector's valid cases", () => {
    expect(returnVector.max_length).toBe(MAX_DEVICE_RETURN_URI_LENGTH);
    for (const c of returnVector.cases) {
      if (c.valid) {
        expect(parseDeviceReturnUri(c.input, c.origin, "x"), c.input).toBe(c.normalized);
      } else {
        expect(() => parseDeviceReturnUri(c.input, c.origin, "x"), c.input).toThrow(AppPolicyError);
      }
    }
  });

  it("caps the length as written and as normalized", () => {
    const prefix = "browsish://signed-in/";
    const longest = prefix + "a".repeat(MAX_DEVICE_RETURN_URI_LENGTH - prefix.length);
    expect(parseDeviceReturnUri(longest, ORIGIN, "x")).toBe(longest);
    expect(() => parseDeviceReturnUri(`${longest}a`, ORIGIN, "x")).toThrow("at most 2048 characters");
    expect(() => parseDeviceReturnUri(prefix + "ü".repeat(1000), ORIGIN, "x")).toThrow(
      "at most 2048 characters once normalized",
    );
  });

  it("is empty unless the policy sets it, and needs native clients", () => {
    expect(parse({ v: 1 }).deviceReturnUris).toEqual([]);
    expect(parse({ v: 1, device_return_uris: null }).deviceReturnUris).toEqual([]);
    expect(() => parse({ v: 1, device_return_uris: ["browsish://signed-in"] })).toThrow(
      '"device_return_uris" needs "native_clients": true',
    );
  });

  it("names the field and entry, and limits how many there are", () => {
    const withUris = (device_return_uris: unknown) => parse({ v: 1, native_clients: true, device_return_uris });
    expect(() => withUris("browsish://signed-in")).toThrow('"device_return_uris" must be an array of strings');
    expect(() => withUris(["browsish://signed-in", "javascript:alert(1)"])).toThrow(
      '"device_return_uris" entry 2 must not use a scheme the browser handles itself',
    );
    expect(() => withUris(["https://other.example.com/done"])).toThrow(
      '"device_return_uris" entry 1 must be on the app\'s own origin, or use a custom scheme',
    );
    expect(withUris(Array.from({ length: 10 }, (_, i) => `browsish://${i}`)).deviceReturnUris).toHaveLength(10);
    expect(() => withUris(Array.from({ length: 11 }, (_, i) => `browsish://${i}`))).toThrow(
      'At most 10 "device_return_uris" may be configured',
    );
  });
});

describe("trusted_clients", () => {
  it("accepts and normalizes exactly the cross-language vector's valid cases", () => {
    expect(trustedClientsVector.max_length).toBe(MAX_TRUSTED_CLIENT_ORIGIN_LENGTH);
    expect(trustedClientsVector.max_entries).toBe(MAX_TRUSTED_CLIENTS);
    for (const c of trustedClientsVector.cases) {
      if (c.valid) {
        expect(parseTrustedClientOrigin(c.input, c.origin, "x"), c.input).toBe(c.normalized);
      } else {
        expect(() => parseTrustedClientOrigin(c.input, c.origin, "x"), c.input).toThrow(AppPolicyError);
      }
    }
  });

  it("deduplicates, ignores self-entry, and enforces the 20-entry limit", () => {
    expect(parse({ v: 1 }).trustedClients).toEqual([]);
    expect(parse({ v: 1, trusted_clients: null }).trustedClients).toEqual([]);
    expect(
      parse({
        v: 1,
        trusted_clients: [
          "https://APP.example.com",
          "https://loopin.example.com",
          "HTTPS://LOOPIN.example.com:443",
          "https://other.example.com",
        ],
      }).trustedClients,
    ).toEqual(["https://loopin.example.com", "https://other.example.com"]);

    expect(
      parse({
        v: 1,
        trusted_clients: Array.from({ length: 20 }, (_, i) => `https://app-${i}.example.com`),
      }).trustedClients,
    ).toHaveLength(20);
    expect(() =>
      parse({
        v: 1,
        trusted_clients: Array.from({ length: 21 }, (_, i) => `https://app-${i}.example.com`),
      }),
    ).toThrow('At most 20 "trusted_clients" may be configured');
  });

  it("rejects non-array values, wildcards, paths, ports, and http on https apps", () => {
    expect(() => parse({ v: 1, trusted_clients: "https://loopin.example.com" })).toThrow(
      '"trusted_clients" must be an array of strings',
    );
    expect(() => parse({ v: 1, trusted_clients: ["https://*.example.com"] })).toThrow(
      '"trusted_clients" entry 1 must not contain wildcards',
    );
    expect(() => parse({ v: 1, trusted_clients: ["https://loopin.example.com/path"] })).toThrow(
      '"trusted_clients" entry 1 must be an exact origin without path, query, fragment or trailing slash',
    );
    expect(() => parse({ v: 1, trusted_clients: ["https://loopin.example.com:8443"] })).toThrow(
      '"trusted_clients" entry 1 must use default HTTPS port 443',
    );
    expect(() => parse({ v: 1, trusted_clients: ["http://localhost:3002"] })).toThrow(
      '"trusted_clients" entry 1 must be an exact https:// origin',
    );
  });
});
