import {
  bouncerJwksUri,
  fetchJwks,
  normalizeIssuer,
  verifyIdTokenWithJwks,
  verifyWithJwksRefresh,
} from "./jwt.js";
import { errorFromResponse } from "./native-flow.js";
import { claimsToUser } from "./user.js";
import {
  BouncerError,
  type BouncerIdTokenClaims,
  type CreateTemporaryAccountOptions,
  DEFAULT_BOUNCER_ISSUER,
  type JwksDocument,
  type OidcDiscoveryDocument,
  type ProvisionTemporaryAccountOptions,
  type TemporaryAccountResult,
  type TemporaryChallengeResponse,
} from "./types.js";

const textEncoder = new TextEncoder();

const MAX_CLIENT_POW_BITS = 24;

// Compact RFC 6234 SHA-256 (zero external dependencies; works synchronously in Node, Workers, browsers).
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256Sync(input: string): Uint8Array {
  const bytes = textEncoder.encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 =
        ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^
        ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^
        (w[i - 15] >>> 3);
      const s1 =
        ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^
        ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^
        (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

function hasLeadingZeroBits(digest: Uint8Array, bits: number): boolean {
  if (bits <= 0) return true;
  if (bits > digest.length * 8) return false;
  const fullBytes = Math.floor(bits / 8);
  for (let i = 0; i < fullBytes; i++) {
    if (digest[i] !== 0) return false;
  }
  const remBits = bits % 8;
  if (remBits > 0) {
    const mask = (0xff << (8 - remBits)) & 0xff;
    if ((digest[fullBytes] & mask) !== 0) return false;
  }
  return true;
}

/**
 * Solves a Bouncer SHA-256 Proof-of-Work challenge: finds a non-empty string `solution` such that
 * `SHA-256("${salt}:${solution}")` has at least `difficulty` leading zero bits. Yields between
 * chunks so event loops remain responsive and `AbortSignal` cancellations take effect promptly.
 */
export async function solvePowChallenge(
  salt: string,
  difficulty: number,
  signal?: AbortSignal,
): Promise<string> {
  if (!salt) {
    throw new BouncerError("invalid_challenge", "Challenge salt must be a non-empty string");
  }
  if (!Number.isInteger(difficulty) || difficulty < 0 || difficulty > MAX_CLIENT_POW_BITS) {
    throw new BouncerError(
      "invalid_challenge",
      `Unsupported proof-of-work difficulty ${String(difficulty)} (expected integer 0–${MAX_CLIENT_POW_BITS})`,
    );
  }
  let counter = 0;
  const chunkSize = 4096;
  while (true) {
    if (signal?.aborted) {
      throw new BouncerError("aborted", "Proof-of-work cancelled");
    }
    const end = counter + chunkSize;
    for (; counter < end; counter++) {
      const candidate = counter.toString(36);
      if (hasLeadingZeroBits(sha256Sync(`${salt}:${candidate}`), difficulty)) {
        return candidate;
      }
    }
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
  }
}

async function postJson(
  fetchImpl: typeof fetch,
  url: string,
  payload: Record<string, unknown>,
  fallbackCode: string,
  options: { signal?: AbortSignal; headers?: Record<string, string> } = {},
): Promise<Record<string, unknown>> {
  const res = await fetchImpl(url, {
    method: "POST",
    credentials: "omit",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      ...options.headers,
    },
    body: JSON.stringify(payload),
    ...(options.signal ? { signal: options.signal } : {}),
  });
  if (!res.ok) {
    throw await errorFromResponse(res, fallbackCode, new URL(url).pathname);
  }
  return (await res.json().catch(() => ({}))) as Record<string, unknown>;
}

async function resolveTemporaryEndpoints(params: {
  issuer: string;
  fetchImpl: typeof fetch;
  loadDiscovery?: () => Promise<OidcDiscoveryDocument>;
  signal?: AbortSignal;
}): Promise<{ challengeEndpoint: string; temporaryEndpoint: string; jwksUri: string }> {
  const { issuer, fetchImpl, signal } = params;
  let challengeEndpoint = `${issuer}/oauth/temporary/challenge`;
  let temporaryEndpoint = `${issuer}/oauth/temporary`;
  let jwksUri = bouncerJwksUri(issuer);
  try {
    const discovery = params.loadDiscovery
      ? await params.loadDiscovery()
      : await fetchDiscovery(fetchImpl, issuer, signal);
    if (discovery.temporary_account_challenge_endpoint) {
      challengeEndpoint = discovery.temporary_account_challenge_endpoint;
    }
    if (discovery.temporary_account_endpoint) {
      temporaryEndpoint = discovery.temporary_account_endpoint;
    }
    if (discovery.jwks_uri) {
      jwksUri = discovery.jwks_uri;
    }
  } catch (err) {
    if (err instanceof BouncerError && err.code === "aborted") throw err;
    // Fall back to standard Bouncer endpoint paths if discovery wasn't served in a minimal test mock.
  }
  return { challengeEndpoint, temporaryEndpoint, jwksUri };
}

async function parseTemporaryAccountResponse(params: {
  data: Record<string, unknown>;
  issuer: string;
  clientId: string;
  jwksUri: string;
  clockSkewSec?: number;
  fetchImpl: typeof fetch;
  loadJwks?: (forceRefresh: boolean) => Promise<JwksDocument>;
}): Promise<TemporaryAccountResult> {
  const { data, issuer, clientId, jwksUri, clockSkewSec, fetchImpl } = params;
  if (
    typeof data.access_token !== "string" ||
    !data.access_token ||
    data.temporary !== true ||
    typeof data.temporary_expires_at !== "number" ||
    typeof data.claim_url !== "string" ||
    !data.claim_url
  ) {
    throw new BouncerError(
      "invalid_token_response",
      "Temporary account response is missing required token or claim fields",
      undefined,
      data,
    );
  }

  const idToken = typeof data.id_token === "string" && data.id_token ? data.id_token : undefined;
  let claims: BouncerIdTokenClaims | undefined;
  if (idToken) {
    const loadJwks =
      params.loadJwks ??
      ((forceRefresh: boolean) => fetchJwks(jwksUri, { fetch: fetchImpl, forceRefresh }));
    claims = await verifyWithJwksRefresh(loadJwks, (jwks) =>
      verifyIdTokenWithJwks(idToken, jwks, {
        issuer,
        audience: clientId,
        clockSkewSec,
      }),
    );
  }

  return {
    accessToken: data.access_token,
    tokenType: "Bearer",
    expiresIn: typeof data.expires_in === "number" ? data.expires_in : 0,
    scope: typeof data.scope === "string" ? data.scope : "",
    ...(idToken ? { idToken } : {}),
    ...(typeof data.refresh_token === "string" && data.refresh_token
      ? { refreshToken: data.refresh_token }
      : {}),
    ...(claims ? { claims, user: claimsToUser(claims) } : {}),
    temporary: true,
    temporaryExpiresAt: data.temporary_expires_at,
    claimUrl: data.claim_url,
    ...(typeof data.org_id === "string" && data.org_id ? { orgId: data.org_id } : {}),
  };
}

/** @internal Shared implementation used by standalone `createTemporaryAccount`, `BouncerClient`, and `BouncerDeviceClient`. */
export async function runCreateTemporaryAccount(params: {
  issuer: string;
  clientId: string;
  options: Omit<CreateTemporaryAccountOptions, "issuer" | "clientId" | "fetch">;
  fetchImpl: typeof fetch;
  loadDiscovery?: () => Promise<OidcDiscoveryDocument>;
  loadJwks?: (forceRefresh: boolean) => Promise<JwksDocument>;
}): Promise<TemporaryAccountResult> {
  const issuer = normalizeIssuer(params.issuer);
  const { clientId, options, fetchImpl } = params;
  if (!clientId) {
    throw new BouncerError("invalid_config", "createTemporaryAccount requires clientId");
  }

  const { challengeEndpoint, temporaryEndpoint, jwksUri } = await resolveTemporaryEndpoints({
    issuer,
    fetchImpl,
    loadDiscovery: params.loadDiscovery,
    signal: options.signal,
  });

  const rawChallenge = await postJson(
    fetchImpl,
    challengeEndpoint,
    { client_id: clientId },
    "temporary_challenge_failed",
    { signal: options.signal },
  );
  const challenge = rawChallenge as Partial<TemporaryChallengeResponse>;
  if (
    typeof challenge.challenge !== "string" ||
    !challenge.challenge ||
    challenge.algorithm !== "sha256" ||
    typeof challenge.salt !== "string" ||
    !challenge.salt ||
    typeof challenge.difficulty !== "number"
  ) {
    throw new BouncerError(
      "invalid_challenge",
      "Temporary account challenge response is missing required fields",
      undefined,
      rawChallenge,
    );
  }

  const solution = await solvePowChallenge(challenge.salt, challenge.difficulty, options.signal);

  const redeemPayload: Record<string, unknown> = {
    client_id: clientId,
    challenge: challenge.challenge,
    solution,
  };
  if (options.scope !== undefined) redeemPayload.scope = options.scope;
  if (options.resource !== undefined) redeemPayload.resource = options.resource;
  if (options.workspaceName !== undefined) redeemPayload.workspace_name = options.workspaceName;
  if (options.agentName !== undefined) redeemPayload.agent_name = options.agentName;
  if (options.returnUri !== undefined) redeemPayload.return_uri = options.returnUri;
  if (options.tokenFormat !== undefined) redeemPayload.token_format = options.tokenFormat;

  const data = await postJson(
    fetchImpl,
    temporaryEndpoint,
    redeemPayload,
    "temporary_account_failed",
    { signal: options.signal },
  );

  return parseTemporaryAccountResponse({
    data,
    issuer,
    clientId,
    jwksUri,
    clockSkewSec: options.clockSkewSec,
    fetchImpl,
    loadJwks: params.loadJwks,
  });
}

/** @internal Server-side app-proxied temporary account creation (authenticated with `bapp_...`, no PoW). */
export async function runProvisionTemporaryAccount(params: {
  issuer: string;
  clientId: string;
  appToken: string;
  options: ProvisionTemporaryAccountOptions;
  fetchImpl: typeof fetch;
  loadDiscovery?: () => Promise<OidcDiscoveryDocument>;
  loadJwks?: (forceRefresh: boolean) => Promise<JwksDocument>;
}): Promise<TemporaryAccountResult> {
  const issuer = normalizeIssuer(params.issuer);
  const { clientId, appToken, options, fetchImpl } = params;
  const { temporaryEndpoint, jwksUri } = await resolveTemporaryEndpoints({
    issuer,
    fetchImpl,
    loadDiscovery: params.loadDiscovery,
    signal: options.signal,
  });

  const payload: Record<string, unknown> = { client_id: clientId };
  if (options.scope !== undefined) payload.scope = options.scope;
  if (options.resource !== undefined) payload.resource = options.resource;
  if (options.workspaceName !== undefined) payload.workspace_name = options.workspaceName;
  if (options.agentName !== undefined) payload.agent_name = options.agentName;
  if (options.returnUri !== undefined) payload.return_uri = options.returnUri;
  if (options.tokenFormat !== undefined) payload.token_format = options.tokenFormat;

  const headers: Record<string, string> = {
    Authorization: `Bearer ${appToken}`,
  };
  const trimmedIp = options.clientIp?.trim();
  if (trimmedIp) {
    headers["Bouncer-Client-IP"] = trimmedIp;
  }

  const data = await postJson(
    fetchImpl,
    temporaryEndpoint,
    payload,
    "temporary_account_failed",
    { signal: options.signal, headers },
  );

  return parseTemporaryAccountResponse({
    data,
    issuer,
    clientId,
    jwksUri,
    clockSkewSec: options.clockSkewSec,
    fetchImpl,
    loadJwks: params.loadJwks,
  });
}

async function fetchDiscovery(
  fetchImpl: typeof fetch,
  issuer: string,
  signal?: AbortSignal,
): Promise<OidcDiscoveryDocument> {
  const res = await fetchImpl(`${issuer}/.well-known/openid-configuration`, {
    credentials: "omit",
    headers: { Accept: "application/json" },
    ...(signal ? { signal } : {}),
  });
  if (!res.ok) {
    throw new BouncerError(
      "discovery_failed",
      `Failed to fetch OpenID configuration (${res.status})`,
      res.status,
    );
  }
  return (await res.json()) as OidcDiscoveryDocument;
}

/**
 * Standalone helper for CLIs and AI agents: requests a Proof-of-Work challenge from Bouncer,
 * solves it locally, provisions a temporary ("burner") account for `clientId`, verifies any
 * returned ML-DSA-65 `id_token`, and returns tokens plus the single-use `claimUrl`.
 */
export async function createTemporaryAccount(
  options: CreateTemporaryAccountOptions & { clientId: string },
): Promise<TemporaryAccountResult> {
  const fetchImpl = options.fetch ?? globalThis.fetch;
  return runCreateTemporaryAccount({
    issuer: options.issuer ?? DEFAULT_BOUNCER_ISSUER,
    clientId: options.clientId,
    options,
    fetchImpl,
  });
}
