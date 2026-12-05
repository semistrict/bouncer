import { type AppManifest, findAppKey } from "./app-manifest";
import {
  ClientAssertionError,
  parseClientAssertion,
  validateClientAssertionClaims,
  verifyClientAssertionSignature,
} from "./client-assertion-core";
import { OAuthError } from "./oauth-error";

export interface AuthenticatedOrigin {
  origin: string;
  /** The `kid` of the app key that signed the assertion. */
  kid: string;
  manifest: AppManifest;
}

/**
 * Authenticates an origin app at the token endpoint from its RFC 7523 client assertion,
 * verified against the keys the origin publishes in `/.well-known/bouncer.json`.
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
    return { origin: params.origin, kid: parsed.kid, manifest: found.manifest };
  } catch (err) {
    if (err instanceof ClientAssertionError) {
      throw new OAuthError("invalid_client", err.message, 401);
    }
    throw err;
  }
}
