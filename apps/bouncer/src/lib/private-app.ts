import { AppManifestError, openAppDocument, primePrivateManifest } from "./app-manifest";
import { type AppManifestDocument, ManifestError } from "./app-manifest-core";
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
import { parsePrivateAppDocument } from "./private-app-core";

/**
 * Registration of private apps (`POST /oauth/private-app`, `docs/app-protocol.md`): an app on an
 * origin Bouncer cannot reach pushes its `bouncer.json` inside a client assertion signed by the
 * document's own key. Bouncer never fetches anything for a private app.
 */

export const PRIVATE_APP_PATH = "/oauth/private-app";
/** A registration body: the form-encoded assertion around a document of at most 64 KiB. */
export const PRIVATE_APP_MAX_BODY_BYTES = 192 * 1024;

export interface PrivateAppRegistration {
  client_id: string;
  origin: string;
}

function invalidClient(message: string): OAuthError {
  return new OAuthError("invalid_client", message, 401);
}

/**
 * Registers (or re-registers) the private app whose document the assertion carries:
 *
 * 1. the document is valid and its `client_id` is derived from its origin and its one key;
 * 2. the assertion names that `client_id` (`iss`, `sub`, and the form's `client_id` when sent), is
 *    addressed to this endpoint, is within its lifetime, and is signed by that key;
 * 3. the policy opens for that `client_id` (a broken one is refused, never defaulted);
 * 4. the app is created on first registration, the assertion's `jti` is used up, and the document
 *    is stored, then made current in the caches.
 */
export async function registerPrivateApp(params: {
  issuer: string;
  clientId: string | null;
  clientAssertion: string | null;
  /** Recovery after `private_app_not_registered`: never replace a document stored since. */
  onlyIfAbsent?: boolean;
}): Promise<PrivateAppRegistration> {
  if (!params.clientAssertion) {
    throw invalidClient(
      "Send the app's document as the bouncer_json claim of a client_assertion signed by its key",
    );
  }
  try {
    const parsed = parseClientAssertion(params.clientAssertion);
    const doc = await parsePrivateAppDocument(parsed.payload.bouncer_json, new URL(params.issuer).origin);
    if (params.clientId && params.clientId !== doc.clientId) {
      throw new ClientAssertionError(
        `client_id does not match the document: its origin and key give ${doc.clientId}`,
      );
    }
    validateClientAssertionClaims(parsed.claims, {
      clientId: doc.clientId,
      audience: `${params.issuer}${PRIVATE_APP_PATH}`,
      nowMs: Date.now(),
    });
    const [key] = doc.keys;
    if (parsed.kid !== key.kid) {
      throw new ClientAssertionError(`client_assertion kid must be the document's key "${key.kid}"`);
    }
    if (!verifyClientAssertionSignature(parsed, key.public_key)) {
      throw new ClientAssertionError("client_assertion signature is invalid");
    }
    // Refuse a policy that does not open before anything is created or stored.
    await openAppDocument(doc);

    // Verified: provisioning the app is safe.
    const app = await getAppForClient(doc);
    const result = await getAppStub(app.id).registerPrivateDocument({
      jtiHash: await sha256Base64Url(parsed.claims.jti),
      acceptanceEndMs: assertionAcceptanceEndMs(parsed.claims.exp),
      documentJson: JSON.stringify(doc),
      onlyIfAbsent: params.onlyIfAbsent ?? false,
    });
    const { use } = result;
    if (use === "disabled") {
      throw new OAuthError(
        "invalid_client",
        `${doc.clientId} has been disabled by Bouncer's administrator; register a new key`,
        401,
      );
    }
    if (use === "expired") {
      throw new ClientAssertionError("client_assertion has expired");
    }
    if (use === "replayed") {
      throw new ClientAssertionError(
        "client_assertion has already been used (sign a fresh assertion with a new jti per request)",
      );
    }
    // The document now stored (a recovery keeps a newer one) replaces any cached absence.
    if (result.use === "fresh") {
      await primePrivateManifest(JSON.parse(result.documentJson) as AppManifestDocument);
    }
    return { client_id: doc.clientId, origin: doc.origin };
  } catch (err) {
    if (err instanceof ClientAssertionError) throw invalidClient(err.message);
    if (err instanceof ManifestError || err instanceof AppManifestError) {
      throw new OAuthError("invalid_request", `bouncer_json: ${err.message}`);
    }
    throw err;
  }
}
