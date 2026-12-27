import { type StandaloneJwksOptions, standaloneJwksLoader, verifyBouncerJws, verifyWithJwksRefresh } from "./jwt.js";
import { BouncerError } from "./types.js";

export interface GetWorkloadTokenParams {
  /** Exact audience assigned to the target API, including its path. */
  resource: string;
  /** Permanent organization in the calling app, from trusted server state. */
  organizationId: string;
  signal?: AbortSignal;
}

export interface WorkloadTokenClaims {
  iss: string;
  aud: string;
  sub: string;
  client_id: string;
  actor_type: "workload";
  org_id: string;
  jti: string;
  iat: number;
  exp: number;
}

export interface VerifyWorkloadTokenOptions extends StandaloneJwksOptions {
  /** All three values must come from trusted service configuration. */
  issuer: string;
  resource: string;
  clientId: string;
}

/**
 * Authenticate the calling app and its source organization. The receiving API must independently
 * authorize their current link to the destination and the requested operation.
 */
export async function verifyWorkloadToken(
  token: string,
  options: VerifyWorkloadTokenOptions,
): Promise<WorkloadTokenClaims> {
  const { issuer, resource, clientId } = options;
  if (!issuer?.trim() || !resource?.trim() || !clientId?.trim()) {
    throw new BouncerError("invalid_config", "Expected workload issuer, resource and clientId");
  }
  return verifyWithJwksRefresh(standaloneJwksLoader(issuer, options), async (jwks) => {
    const signingKeys = jwks.keys.filter((key) => key.use === "sig");
    const { header, payload } = verifyBouncerJws(token, { keys: signingKeys }, "workload token");
    if (header.typ !== "bouncer-workload+jwt" || typeof header.kid !== "string" || !header.kid.trim() ||
        payload.actor_type !== "workload") {
      throw new BouncerError("invalid_token", "Expected a workload token with a signing kid");
    }
    if (payload.iss !== issuer) throw new BouncerError("invalid_issuer", "Workload issuer mismatch");
    if (payload.aud !== resource) throw new BouncerError("invalid_audience", "Workload resource mismatch");
    if (payload.client_id !== clientId || payload.sub !== clientId) {
      throw new BouncerError("invalid_token", "Workload client mismatch");
    }
    const { org_id, jti, iat, exp } = payload;
    if (typeof org_id !== "string" || !org_id.trim() || typeof jti !== "string" || !jti.trim()) {
      throw new BouncerError("invalid_token", "Missing workload organization or token ID");
    }
    const now = Math.floor(Date.now() / 1000);
    if (typeof iat !== "number" || typeof exp !== "number" || !Number.isSafeInteger(iat) ||
        !Number.isSafeInteger(exp) || iat > now + 5 || exp <= iat || exp - iat > 120) {
      throw new BouncerError("invalid_token", "Invalid workload token lifetime");
    }
    if (now >= exp) throw new BouncerError("token_expired", "Workload token expired");
    return { iss: issuer, aud: resource, client_id: clientId, sub: clientId, actor_type: "workload" as const,
      org_id, jti, iat, exp };
  });
}
