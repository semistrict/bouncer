import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { parseAppPolicy } from "./app-policy";
import { DEFAULT_APP_AVATAR_CONFIG } from "./avatar";
import { base64UrlDecode } from "./crypto";
import {
  PolicySealError,
  mlKem768KeyPairFromSeed,
  openPolicy,
  parseSealedPolicy,
  sealPolicy,
} from "./policy-seal";

interface Fixture {
  bouncer_kem_seed: string;
  bouncer_kem_kid: string;
  bouncer_kem_public_key: string;
  origin: string;
  policy: Record<string, unknown>;
  plaintext: string;
  envelope: unknown;
}

const fixture = JSON.parse(
  readFileSync(
    resolve(import.meta.dirname, "../../../../docs/testdata/policy-seal-v1.json"),
    "utf8",
  ),
) as Fixture;

describe("policy sealing (ML-KEM-768 + HKDF-SHA256 + AES-256-GCM)", () => {
  const keyPair = mlKem768KeyPairFromSeed(base64UrlDecode(fixture.bouncer_kem_seed));

  it("derives the fixture's public key from its seed", () => {
    expect(Buffer.from(keyPair.publicKey).toString("base64url")).toBe(
      fixture.bouncer_kem_public_key,
    );
  });

  it("opens the cross-language fixture for its origin", async () => {
    const sealed = parseSealedPolicy(fixture.envelope);
    const plaintext = await openPolicy({
      clientId: fixture.origin,
      sealed,
      secretKey: keyPair.secretKey,
    });
    expect(plaintext).toBe(fixture.plaintext);
    expect(JSON.parse(plaintext)).toEqual(fixture.policy);
  });

  it("refuses to open the fixture for any other client_id", async () => {
    const sealed = parseSealedPolicy(fixture.envelope);
    await expect(
      openPolicy({ clientId: "https://evil.example.com", sealed, secretKey: keyPair.secretKey }),
    ).rejects.toThrow("Sealed policy does not decrypt for this app and key");
  });

  it("round-trips a freshly sealed policy and binds it to the client_id", async () => {
    const sealed = await sealPolicy({
      clientId: "https://app.example.com",
      plaintext: '{"v":1,"waitlist":true}',
      kid: "kem_test",
      publicKey: keyPair.publicKey,
    });
    expect(sealed.alg).toBe("ML-KEM-768+A256GCM");
    expect(sealed.kid).toBe("kem_test");
    expect(
      await openPolicy({ clientId: "https://app.example.com", sealed, secretKey: keyPair.secretKey }),
    ).toBe('{"v":1,"waitlist":true}');
    await expect(
      openPolicy({ clientId: "https://app.example.co", sealed, secretKey: keyPair.secretKey }),
    ).rejects.toThrow(PolicySealError);
    // A private app on the same origin is another app: the public app's policy never opens there.
    await expect(
      openPolicy({
        clientId: "urn:bouncer:private:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        sealed,
        secretKey: keyPair.secretKey,
      }),
    ).rejects.toThrow(PolicySealError);
  });

  it("rejects malformed sealed policies", () => {
    expect(() => parseSealedPolicy({ alg: "RSA-OAEP", kid: "k", ek: "", iv: "", ct: "" })).toThrow(
      'policy.alg must be "ML-KEM-768+A256GCM"',
    );
    expect(() =>
      parseSealedPolicy({ alg: "ML-KEM-768+A256GCM", kid: "k", ek: "AAAA", iv: "AAAA", ct: "AAAA" }),
    ).toThrow('Sealed policy "ek" must be 1088 bytes');
  });

  it("normalizes the fixture policy", () => {
    expect(parseAppPolicy(fixture.policy, fixture.origin)).toEqual({
      name: "Fixture App",
      waitlist: true,
      waitlistMode: "bouncer",
      admins: ["owner@example.com"],
      orgs: false,
      autoDomainOrgs: false,
      defaultRole: "member",
      multipleRoles: false,
      roles: { editor: ["docs:write"] },
      requestName: false,
      requestUsername: false,
      minAge: null,
      nativeClients: true,
      deviceReturnUris: [],
      accessTokenFormat: "opaque",
      trustedClients: [],
      privacyPolicyUri: null,
      impersonationSupported: false,
      temporaryAccounts: false,
      temporaryAccountTtlSec: 3600,
      temporaryTokenFormat: "default",
      temporaryAccountPow: "required",
      appearance: null,
      avatar: DEFAULT_APP_AVATAR_CONFIG,
    });
  });
});
