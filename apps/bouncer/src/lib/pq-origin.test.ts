import { beforeEach, describe, expect, it } from "vitest";
import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  PQ_ALG,
  PqAuthError,
  clearPqOriginCacheForTests,
  discoverOriginPqKeysCore,
  generateMlDsa65KeyPair,
  parseDnsTxtCommitment,
  parsePqAppAuthToken,
  sha256BytesBase64Url,
  signPqAppAuthToken,
  validatePqAppAuthClaims,
  verifyMlDsa65Signature,
} from "./pq-origin-core";

describe("Post-Quantum (FIPS 204 ML-DSA-65) Origin Auth", () => {
  beforeEach(() => {
    clearPqOriginCacheForTests();
  });

  it("derives deterministic ML-DSA-65 keypairs, signs request-bound assertions, and rejects tampering", async () => {
    const seed = new Uint8Array(32).fill(42);
    const kp1 = generateMlDsa65KeyPair(seed);
    const kp2 = generateMlDsa65KeyPair(seed);
    expect(kp1.publicKey.length).toBe(ML_DSA_65_PUBLIC_KEY_BYTES);
    expect(kp1.publicKeyB64Url).toBe(kp2.publicKeyB64Url);

    const body = JSON.stringify({ name: "Quantum Org" });
    const url = "https://bouncer.semistrict.com/api/v1/orgs";
    const token = await signPqAppAuthToken({
      origin: "https://flamingo.semistrict.com",
      issuer: "https://bouncer.semistrict.com",
      kid: "pq_2026_01",
      secretKey: kp1.secretKey,
      method: "POST",
      url,
      body,
    });

    const parsed = parsePqAppAuthToken(token);
    expect(parsed.header.alg).toBe(PQ_ALG);
    expect(parsed.header.kid).toBe("pq_2026_01");
    expect(parsed.signatureBytes.length).toBe(ML_DSA_65_SIGNATURE_BYTES);

    const bodyHash = await sha256BytesBase64Url(new TextEncoder().encode(body));
    const claims = validatePqAppAuthClaims({
      payload: parsed.payload,
      expectedIssuer: "https://bouncer.semistrict.com",
      expectedMethod: "POST",
      expectedUrl: url,
      expectedBodyHash: bodyHash,
      allowLoopbackHttp: false,
    });
    expect(claims.origin).toBe("https://flamingo.semistrict.com");

    const ok = await verifyMlDsa65Signature({
      signingInput: parsed.signingInput,
      signatureBytes: parsed.signatureBytes,
      publicKeyB64Url: kp1.publicKeyB64Url,
    });
    expect(ok).toBe(true);

    // Tampered body hash must fail claim validation
    const tamperedHash = await sha256BytesBase64Url(
      new TextEncoder().encode(JSON.stringify({ name: "Evil Org" })),
    );
    expect(() =>
      validatePqAppAuthClaims({
        payload: parsed.payload,
        expectedIssuer: "https://bouncer.semistrict.com",
        expectedMethod: "POST",
        expectedUrl: url,
        expectedBodyHash: tamperedHash,
        allowLoopbackHttp: false,
      }),
    ).toThrow(PqAuthError);

    // Tampered signature bytes must fail ML-DSA-65 verification
    const badSig = new Uint8Array(parsed.signatureBytes);
    badSig[0] ^= 0xff;
    expect(
      await verifyMlDsa65Signature({
        signingInput: parsed.signingInput,
        signatureBytes: badSig,
        publicKeyB64Url: kp1.publicKeyB64Url,
      }),
    ).toBe(false);
  });

  it("discovers ML-DSA-65 keys from /.well-known/bouncer.json, falls back to DNS TXT, and blocks SSRF", async () => {
    const kp = generateMlDsa65KeyPair();
    const pkSha256 = await sha256BytesBase64Url(kp.publicKey);

    // 1. Well-known discovery
    const wellKnownFetch: typeof fetch = async (input) => {
      const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (u === "https://flamingo.semistrict.com/.well-known/bouncer.json") {
        return new Response(
          JSON.stringify({
            origin: "https://flamingo.semistrict.com",
            require_pq_app_auth: true,
            keys: [
              {
                kid: "pq_primary",
                alg: "ML-DSA-65",
                use: "sig",
                public_key: kp.publicKeyB64Url,
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("Not Found", { status: 404 });
    };

    const { config } = await discoverOriginPqKeysCore("https://flamingo.semistrict.com", {
      fetchImpl: wellKnownFetch,
      allowLoopbackHttp: false,
    });
    expect(config).not.toBeNull();
    expect(config?.verificationMethod).toBe("well_known");
    expect(config?.requirePqAppAuth).toBe(true);
    expect(config?.keys).toHaveLength(1);
    expect(config?.keys[0].pk_sha256).toBe(pkSha256);

    // 2. DNS TXT commitment fallback (`_bouncer.<host>`)
    clearPqOriginCacheForTests();
    const dnsFetch: typeof fetch = async (input) => {
      const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (u.startsWith("https://cloudflare-dns.com/dns-query")) {
        expect(u).toContain("_bouncer.dns-only.example.com");
        return new Response(
          JSON.stringify({
            Status: 0,
            Answer: [
              {
                type: 16,
                data: `"v=bouncer1; alg=ML-DSA-65; kid=pq_dns_1; pk_sha256=${pkSha256}"`,
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/dns-json" } },
        );
      }
      return new Response("Not Found", { status: 404 });
    };

    const { config: dnsCfg } = await discoverOriginPqKeysCore("https://dns-only.example.com", {
      fetchImpl: dnsFetch,
      allowLoopbackHttp: false,
    });
    expect(dnsCfg).not.toBeNull();
    expect(dnsCfg?.verificationMethod).toBe("dns_txt");
    expect(dnsCfg?.dnsCommitments).toEqual([
      { kid: "pq_dns_1", alg: "ML-DSA-65", pk_sha256: pkSha256 },
    ]);

    // 3. SSRF protection blocks private/loopback HTTPS hosts
    const neverFetch: typeof fetch = async () => {
      throw new Error("SSRF fetch must never be called");
    };
    const ssrf = await discoverOriginPqKeysCore("https://169.254.169.254", {
      fetchImpl: neverFetch,
      allowLoopbackHttp: false,
    });
    expect(ssrf.config).toBeNull();
    expect(parseDnsTxtCommitment(`"v=bouncer1; alg=RS256; kid=bad; pk_sha256=abc"`)).toBeNull();
  });
});
