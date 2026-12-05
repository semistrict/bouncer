import type { AppRecord } from "@/do";
import { type AppManifest, findAppKey } from "./app-manifest";
import { getAppForOrigin } from "./apps";
import {
  CLIENT_ASSERTION_CLOCK_SKEW_SEC,
  ClientAssertionError,
  parseClientAssertion,
  validateClientAssertionClaims,
  verifyClientAssertionSignature,
} from "./client-assertion-core";
import { sha256Base64Url } from "./crypto";
import { getAppStub } from "./db";
import { OAuthError } from "./oauth-error";

export interface AuthenticatedOrigin {
  origin: string;
  /** The `kid` of the app key that signed the assertion. */
  kid: string;
  manifest: AppManifest;
  app: AppRecord;
}

/**
 * Authenticates an origin app at the token endpoint from its RFC 7523 client assertion,
 * verified against the keys the origin publishes in `/.well-known/bouncer.json`. Each assertion
 * is single-use: its `jti` is recorded in the app's Durable Object until it could no longer be
 * accepted, so a replayed assertion is rejected.
 */
export async function authenticateOriginClient(params: {
  origin: string;
  clientAssertion: string | null;
  issuer: string;
}): Promise<AuthenticatedOrigin> {
  if (!params.clientAssertion) {
    throw new OAuthError(
      "invalid_client",
      "Client authentication required: send a private_key_jwt client_assertion signed with a key from your /.well-known/bouncer.json",
      401,
    );
  }
  try {
    const parsed = parseClientAssertion(params.clientAssertion);
    validateClientAssertionClaims(parsed.claims, {
      clientId: params.origin,
      audience: `${params.issuer}/oauth/token`,
      nowSec: Math.floor(Date.now() / 1000),
    });
    const found = await findAppKey(params.origin, parsed.kid);
    if (!found) {
      throw new ClientAssertionError(
        `No ML-DSA-65 key "${parsed.kid}" in ${params.origin}/.well-known/bouncer.json`,
      );
    }
    if (!verifyClientAssertionSignature(parsed, found.key.public_key)) {
      throw new ClientAssertionError("client_assertion signature is invalid");
    }
    // The manifest is valid, so provisioning the app here is safe.
    const app = await getAppForOrigin(params.origin);
    const fresh = await getAppStub(app.id).consumeAssertionJti(
      await sha256Base64Url(parsed.claims.jti),
      (parsed.claims.exp + CLIENT_ASSERTION_CLOCK_SKEW_SEC) * 1000,
    );
    if (!fresh) {
      throw new ClientAssertionError(
        "client_assertion has already been used (sign a fresh assertion with a new jti per request)",
      );
    }
    return { origin: params.origin, kid: parsed.kid, manifest: found.manifest, app };
  } catch (err) {
    if (err instanceof ClientAssertionError) {
      throw new OAuthError("invalid_client", err.message, 401);
    }
    throw err;
  }
}
