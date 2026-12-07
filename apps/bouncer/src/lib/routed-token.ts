import { getSigningKey } from "./issuer-keys";
import {
  type RoutedTokenKind,
  deriveRoutingKey,
  isRoutedToken,
  mintRoutedToken,
  routedTokenUser,
} from "./routed-token-core";

export { isRoutedToken, type RoutedTokenKind };

/**
 * The routing key, derived from the pairwise secret (stable across signing key rotations: every
 * pairwise `sub` depends on it), which lib/issuer-keys.ts caches per isolate.
 */
let routingKey: { secret: string; key: CryptoKey } | null = null;

async function getRoutingKey(): Promise<CryptoKey> {
  const { pairwiseSecret } = await getSigningKey();
  if (routingKey?.secret === pairwiseSecret) return routingKey.key;
  const key = await deriveRoutingKey(pairwiseSecret);
  routingKey = { secret: pairwiseSecret, key };
  return key;
}

/** A new refresh token or authorization code routing to `userId`'s UserDO (lib/routed-token-core.ts). */
export async function mintUserToken(kind: RoutedTokenKind, userId: string): Promise<string> {
  return mintRoutedToken(await getRoutingKey(), kind, userId);
}

/** The user whose UserDO holds `token`, or null when it is not a valid routed token of `kind`. */
export async function userOfToken(kind: RoutedTokenKind, token: string): Promise<string | null> {
  if (!isRoutedToken(kind, token)) return null;
  return routedTokenUser(await getRoutingKey(), kind, token);
}
