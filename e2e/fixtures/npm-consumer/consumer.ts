// Uses the installed @bouncer/client package (not workspace source) the way an external app does
// against a live Bouncer issuer in development mode: it serves its own
// /.well-known/bouncer.json (ML-DSA-65 key + policy sealed with ML-KEM-768, exercising the
// @noble/post-quantum runtime dependency) on a loopback origin, gets an app token with a
// client assertion, calls the management API, and builds an authorization URL. It also loads the
// slim `@bouncer/client/device` entry and fingerprints a device-key bundle with it.
//
//   node consumer.ts <issuer-url> <port>
//
// The test picks the port: it must be one no earlier test app used (e2e/support/ports.ts).
import { createServer } from "node:http";
import { BouncerClient, type BouncerClientConfig, BouncerError, generateOriginKeyPair, verifyWorkloadToken } from "@bouncer/client";
import { deviceKeysFingerprint } from "@bouncer/client/device";

const [issuer, portArg] = process.argv.slice(2);
if (!issuer || !portArg) throw new Error("usage: node consumer.ts <issuer-url> <port>");

const key = await generateOriginKeyPair({ seed: new Uint8Array(32).fill(7) });

let bouncer: BouncerClient | null = null;
const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", `http://${req.headers.host}`);
  bouncer!
    .handleWellKnownRequest(new Request(url, { method: req.method }))
    .then(async (wellKnown) => {
      const response = wellKnown ?? new Response("not found", { status: 404 });
      res.writeHead(response.status, Object.fromEntries(response.headers));
      res.end(await response.text());
    })
    .catch((err: unknown) => {
      res.writeHead(500).end(String(err));
    });
});
await new Promise<void>((resolve) => server.listen(Number(portArg), "127.0.0.1", resolve));
const origin = `http://127.0.0.1:${portArg}`;

try {
  const config: BouncerClientConfig = {
    issuer,
    origin,
    // A loopback origin is a private app by default; this consumer checks the public path.
    privateApp: false,
    originKey: { seed: key.seed },
    redirectUri: `${origin}/callback`,
    name: "npm consumer",
    admins: ["owner@consumer.example"],
  };
  bouncer = new BouncerClient(config);

  // A normal app has no workload grant, even with a valid origin key.
  if (typeof verifyWorkloadToken !== "function") throw new Error("Missing workload verifier");
  try {
    await bouncer.getWorkloadToken({ organizationId: "org_test", resource: "https://target.example/api" });
    throw new Error("Unexpected workload grant");
  } catch (err) {
    if (!(err instanceof BouncerError && err.code === "invalid_client" && err.status === 401)) throw err;
  }

  const wellKnown = await bouncer.getWellKnownBouncerJson();
  const appToken = await bouncer.getAppToken();
  const orgs = await bouncer.listOrgs();
  const authorizeUrl = new URL((await bouncer.createAuthorizationUrl()).url);
  const deviceFingerprint = await deviceKeysFingerprint({
    suite: "consumer",
    key_id: "k_1",
    sig: { alg: "ML-DSA-65", pub: key.publicKey },
  });

  console.log(
    JSON.stringify({
      originKey: { kid: key.kid, alg: key.alg },
      wellKnown: {
        sameOrigin: wellKnown.origin === origin,
        kids: wellKnown.keys.map((k) => k.kid),
        policyAlg: wellKnown.policy.alg,
        policyKid: wellKnown.policy.kid,
      },
      appTokenPrefix: appToken.slice(0, appToken.indexOf("_") + 1),
      orgs,
      authorize: {
        endpoint: `${authorizeUrl.origin}${authorizeUrl.pathname}`,
        clientIsOrigin: authorizeUrl.searchParams.get("client_id") === origin,
        codeChallengeMethod: authorizeUrl.searchParams.get("code_challenge_method"),
      },
      deviceFingerprint,
    }),
  );
} finally {
  server.closeAllConnections();
  server.close();
}
