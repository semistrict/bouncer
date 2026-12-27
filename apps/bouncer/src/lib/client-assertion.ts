import type { AppRecord } from "@/do";
import { type AppManifest, findAppKey, loadAppManifest, loadAppManifestFresh, manifestOAuthError } from "./app-manifest";
import { getAppForClient } from "./apps";
import {
  ClientAssertionError,
  assertionAcceptanceEndMs,
  parseClientAssertion,
  validateClientAssertionClaims,
  verifyClientAssertionSignature,
} from "./client-assertion-core";
import { sha256Base64Url } from "./crypto";
import { getAppStub } from "./db";
import { OAuthError } from "./oauth-error";
import { isPrivateClientId } from "./private-app-core";

/** Where the app's keys come from, for error messages: addressed to the app, or naming it. */
function keysLocation(clientId: string, form: "yours" | "named"): string {
  if (isPrivateClientId(clientId)) {
    return form === "yours" ? "your registered document" : `the document ${clientId} registered`;
  }
  return form === "yours" ? "your /.well-known/bouncer.json" : `${clientId}/.well-known/bouncer.json`;
}

export interface AuthenticatedApp {
  /** The app's `client_id`: a public app's origin, or a private app's URN. */
  clientId: string;
  /** The `kid` of the app key that signed the assertion. */
  kid: string;
  manifest: AppManifest;
  app: AppRecord;
  /** Signed request parameters, available only after verification and replay protection. */
  payload: Record<string, unknown>;
}

/**
 * Authenticates an app at the token endpoint from its RFC 7523 client assertion, verified
 * against its keys: those a public app publishes in `/.well-known/bouncer.json`, or the one a
 * private app registered. Each assertion is single-use: its `jti` is recorded in the app's Durable
 * Object until it could no longer be accepted, so a replayed assertion is rejected.
 */
export async function authenticateAppClient(params: {
  clientId: string;
  clientAssertion: string | null;
  issuer: string;
  endpoint?: "/oauth/token" | "/oauth/workload";
}): Promise<AuthenticatedApp> {
  if (!params.clientAssertion) {
    throw new OAuthError(
      "invalid_client",
      `Client authentication required: send a private_key_jwt client_assertion signed with a key from ${keysLocation(params.clientId, "yours")}`,
      401,
    );
  }
  try {
    const parsed = parseClientAssertion(params.clientAssertion);
    const endpoint = params.endpoint ?? "/oauth/token";
    const audience = params.issuer + endpoint;
    const workload = endpoint === "/oauth/workload";
    if (workload && (parsed.claims.aud !== audience ||
        !Number.isSafeInteger(parsed.claims.iat) || !Number.isSafeInteger(parsed.claims.exp) ||
        parsed.claims.exp - parsed.claims.iat > 60)) {
      throw new ClientAssertionError("Invalid workload assertion audience or lifetime");
    }
    validateClientAssertionClaims(parsed.claims, {
      clientId: params.clientId,
      audience,
      nowMs: Date.now(),
    });
    if (isPrivateClientId(params.clientId)) {
      // An unregistered private app is told so (error_reason), so its SDK registers again.
      await loadAppManifest(params.clientId).catch((err: unknown) =>
        manifestOAuthError(err, "invalid_client"),
      );
    }
    const found = workload
      ? await freshAppKey(params.clientId, parsed.kid)
      : await findAppKey(params.clientId, parsed.kid);
    if (!found) {
      throw new ClientAssertionError(
        `No ML-DSA-65 key "${parsed.kid}" in ${keysLocation(params.clientId, "named")}`,
      );
    }
    if (!verifyClientAssertionSignature(parsed, found.key.public_key)) {
      throw new ClientAssertionError("client_assertion signature is invalid");
    }
    // The manifest is valid, so provisioning the app here is safe.
    const app = await getAppForClient(found.manifest);
    const use = await getAppStub(app.id).consumeAssertionJti(
      await sha256Base64Url(parsed.claims.jti),
      assertionAcceptanceEndMs(parsed.claims.exp),
    );
    if (use === "expired") {
      throw new ClientAssertionError("client_assertion has expired");
    }
    if (use === "replayed") {
      throw new ClientAssertionError(
        "client_assertion has already been used (sign a fresh assertion with a new jti per request)",
      );
    }
    return { clientId: params.clientId, kid: parsed.kid, manifest: found.manifest, app, payload: parsed.payload };
  } catch (err) {
    if (err instanceof ClientAssertionError) {
      throw new OAuthError("invalid_client", err.message, 401);
    }
    throw err;
  }
}

/** Key removal must stop new workload grants even while the login cache is warm. */
async function freshAppKey(clientId: string, kid: string) {
  const manifest = await loadAppManifestFresh(clientId);
  const key = manifest.keys.find((entry) => entry.kid === kid);
  return key ? { manifest, key } : null;
}
