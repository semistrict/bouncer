import type { AppRecord } from "@/do";
import { AppManifestError, loadAppManifest } from "./app-manifest";
import {
  APP_TOKEN_TTL_SEC,
  AppTokenError,
  type AppTokenClaims,
  deriveAppTokenKey,
  mintAppToken,
  verifyAppToken,
} from "./app-token-core";
import { getSigningKey } from "./issuer-keys";

export class AppTokenKeyRevokedError extends Error {
  constructor(kid: string) {
    super(`The key "${kid}" that issued this app token is no longer published`);
    this.name = "AppTokenKeyRevokedError";
  }
}

let cachedKey: { secret: string; key: CryptoKey } | null = null;

async function appTokenKey(): Promise<CryptoKey> {
  const { pairwiseSecret } = await getSigningKey();
  if (cachedKey?.secret === pairwiseSecret) return cachedKey.key;
  const key = await deriveAppTokenKey(pairwiseSecret);
  cachedKey = { secret: pairwiseSecret, key };
  return key;
}

export async function issueAppToken(params: { app: AppRecord; kid: string }): Promise<{
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
}> {
  const iat = Math.floor(Date.now() / 1000);
  const token = await mintAppToken(
    {
      v: 2,
      client_id: params.app.clientId,
      app: params.app.id,
      kid: params.kid,
      iat,
      exp: iat + APP_TOKEN_TTL_SEC,
    },
    await appTokenKey(),
  );
  return { access_token: token, token_type: "Bearer", expires_in: APP_TOKEN_TTL_SEC };
}

/**
 * Verifies an app token and that the key which authenticated it is still the app's (so
 * unpublishing a key from a public app's `bouncer.json`, or disabling a private app, revokes its
 * tokens within the cache TTL). Throws `AppTokenError` or `AppManifestError`.
 */
export async function authenticateAppToken(token: string): Promise<AppTokenClaims> {
  const claims = await verifyAppToken(token, await appTokenKey(), Math.floor(Date.now() / 1000));
  const manifest = await loadAppManifest(claims.client_id);
  if (!manifest.keys.some((k) => k.kid === claims.kid)) {
    throw new AppTokenKeyRevokedError(claims.kid);
  }
  return claims;
}

/** Whether `err` rejects the presented app token: malformed, expired, or its key unpublished. */
export function isAppTokenRejection(err: unknown): err is Error {
  return (
    err instanceof AppTokenError ||
    err instanceof AppTokenKeyRevokedError ||
    err instanceof AppManifestError
  );
}

/** The token of an `Authorization: Bearer <token>` header, or "" when there is none. */
export function readBearerToken(request: Request): string {
  const auth = request.headers.get("authorization");
  return auth && /^Bearer\s+/i.test(auth) ? auth.replace(/^Bearer\s+/i, "").trim() : "";
}
