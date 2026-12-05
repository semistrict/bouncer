import { getEnv, getMembershipStub, getUsernameClaimStub } from "./db";
import { normalizeUsername, usernameKvKey } from "./username-core";

export { normalizeUsername, usernameKvKey };

interface CachedUsernameClaim {
  userId: string;
}

function parseCachedClaim(raw: unknown): CachedUsernameClaim | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const userId = (raw as Record<string, unknown>).userId;
  return typeof userId === "string" && userId.length > 0 ? { userId } : null;
}

function getUsernameKv(): KVNamespace | null {
  return getEnv().CONFIG_KV ?? null;
}

export interface UsernameAvailabilityResult {
  valid: boolean;
  available: boolean;
  ownedByCurrentUser: boolean;
  normalized: string;
  error?: string;
}

/**
 * Checks per-app username uniqueness using Cloudflare KV as the fast edge cache
 * first, falling back to the strongly-consistent MembershipDO claim on KV miss.
 */
export async function checkUsernameAvailability(params: {
  appId: string;
  username: string;
  currentUserId?: string | null;
}): Promise<UsernameAvailabilityResult> {
  let normalized: string;
  try {
    normalized = normalizeUsername(params.username);
  } catch (err) {
    return {
      valid: false,
      available: false,
      ownedByCurrentUser: false,
      normalized: params.username.trim().replace(/^@+/, "").toLowerCase(),
      error: err instanceof Error ? err.message : "Invalid username",
    };
  }

  const kv = getUsernameKv();
  const key = usernameKvKey(params.appId, normalized);

  // Stage 1: KV edge cache check (0 DO hits when already cached)
  if (kv) {
    const cached = parseCachedClaim(await kv.get(key, { type: "json" }));
    if (cached) {
      const owned = Boolean(params.currentUserId && cached.userId === params.currentUserId);
      return {
        valid: true,
        available: owned,
        ownedByCurrentUser: owned,
        normalized,
        ...(owned ? {} : { error: `@${normalized} is already taken` }),
      };
    }
  }

  // Stage 2: Strongly-consistent claim DO lookup on KV miss (backfills KV if taken)
  const claim = await getUsernameClaimStub(params.appId, normalized).getUsernameClaim();
  if (claim) {
    if (kv) {
      await kv.put(key, JSON.stringify({ userId: claim.userId }));
    }
    const owned = Boolean(params.currentUserId && claim.userId === params.currentUserId);
    return {
      valid: true,
      available: owned,
      ownedByCurrentUser: owned,
      normalized,
      ...(owned ? {} : { error: `@${normalized} is already taken` }),
    };
  }

  return {
    valid: true,
    available: true,
    ownedByCurrentUser: false,
    normalized,
  };
}

/**
 * Claims and persists a unique per-app username for `(appId, userId, email)`:
 * 1. Fast edge rejection via KV cache if already taken by another user.
 * 2. Strongly-consistent atomic claim + write via the user+app MembershipDO
 *    (which locks `(appId, username)` in the claim DO so concurrent races cannot collide).
 * 3. Updates KV cache (and deletes the old username key if the user renamed).
 */
export async function claimAndPersistAppUsername(params: {
  appId: string;
  email: string;
  userId: string;
  username: string;
}): Promise<string> {
  const normalized = normalizeUsername(params.username);
  const kv = getUsernameKv();
  const key = usernameKvKey(params.appId, normalized);

  // Stage 1: Fast KV uniqueness check before touching the Member DO
  if (kv) {
    const cached = parseCachedClaim(await kv.get(key, { type: "json" }));
    if (cached && cached.userId !== params.userId) {
      throw new Error(`Username "@${normalized}" is already taken for this app.`);
    }
  }

  // Stage 2: Strongly-consistent check & claim in MembershipDO (user+app scoped)
  const res = await getMembershipStub(params.appId, params.email).setUsername({
    appId: params.appId,
    email: params.email,
    userId: params.userId,
    username: normalized,
  });

  if (!res.ok) {
    // Backfill KV cache from the authoritative owner so subsequent probes hit KV
    if (kv) {
      const claim = await getUsernameClaimStub(params.appId, normalized).getUsernameClaim();
      if (claim) {
        await kv.put(key, JSON.stringify({ userId: claim.userId }));
      }
    }
    throw new Error(`Username "@${normalized}" is already taken for this app.`);
  }

  if (kv) {
    const ops: Promise<unknown>[] = [
      kv.put(key, JSON.stringify({ userId: params.userId })),
    ];
    if (res.previousUsername && res.previousUsername !== res.username) {
      ops.push(kv.delete(usernameKvKey(params.appId, res.previousUsername)));
    }
    await Promise.all(ops);
  }

  return res.username;
}
