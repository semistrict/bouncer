// Uses the installed @bouncer/client package (not workspace source): a Post-Quantum
// ML-DSA-65 sign/verify round trip (exercises the @noble/post-quantum runtime dependency)
// and an authorization URL from a live Bouncer issuer.
//
//   node consumer.ts <issuer-url>
import {
  BouncerClient,
  type BouncerClientConfig,
  generateOriginKeyPair,
  signAppAuthToken,
  verifyAppAuthToken,
} from "@bouncer/client";

const issuer = process.argv[2];
if (!issuer) throw new Error("usage: node consumer.ts <issuer-url>");

const origin = "https://consumer.example";
const url = `${issuer}/api/v1/orgs`;
const key = await generateOriginKeyPair({ seed: new Uint8Array(32).fill(7), kid: "fixture" });
const token = await signAppAuthToken({
  origin,
  issuer,
  originKey: { kid: key.kid, seed: key.seed },
  method: "GET",
  url,
});
const claims = await verifyAppAuthToken(token, key.publicKey, {
  expectedOrigin: origin,
  expectedIssuer: issuer,
  expectedMethod: "GET",
  expectedUrl: url,
});

const config: BouncerClientConfig = {
  issuer,
  origin: "http://127.0.0.1",
  redirectUri: "http://127.0.0.1:43123/callback",
};
const authorization = await new BouncerClient(config).createAuthorizationUrl();
const authorizeUrl = new URL(authorization.url);

console.log(
  JSON.stringify({
    pq: { kid: claims.kid, iss: claims.iss, htm: claims.htm, htu: claims.htu },
    authorize: {
      endpoint: `${authorizeUrl.origin}${authorizeUrl.pathname}`,
      clientId: authorizeUrl.searchParams.get("client_id"),
      hasConfigId: authorizeUrl.searchParams.has("config_id"),
    },
  }),
);
