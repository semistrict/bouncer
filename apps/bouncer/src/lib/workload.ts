import { readBodyWithLimit } from "./app-manifest-core";
import { recordAuditLog } from "./audit";
import { authenticateAppClient } from "./client-assertion";
import { CLIENT_ASSERTION_TYPE } from "./client-assertion-core";
import { randomToken, signJwt } from "./crypto";
import { getIssuer, getOrgStub } from "./db";
import { getSigningKey } from "./issuer-keys";
import { OAuthError } from "./oauth-error";
import { jsonResponse } from "./oidc";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  enforceOriginRateLimit,
  rateLimitJsonResponse,
} from "./rate-limit";

// Each deployment must opt in to exact triples. This permits identity issuance only.
// The receiving service owns the revocable org link and all resource permissions.
const WORKLOAD_GRANTS = [
  {
    issuer: "https://bouncer.semistrict.com",
    clientId: "https://hotbed.semistrict.com",
    resource: "https://d7.semistrict.com/api/v1",
  },
];
const TTL_SECONDS = 120;

async function issueWorkloadToken(request: Request) {
  await enforceIpRateLimit(request, RATE_LIMITS.oauthTokenIp);
  const mediaType = request.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
  if (mediaType !== "application/x-www-form-urlencoded" || request.headers.has("authorization")) {
    throw new OAuthError("invalid_request", "Expected a signed form request");
  }
  const body = await readBodyWithLimit(request, 16 * 1024);
  if (!body) throw new OAuthError("invalid_request", "Workload request exceeds 16 KiB", 413);
  const form = new URLSearchParams(new TextDecoder().decode(body));
  const clientId = form.get("client_id");
  const clientAssertion = form.get("client_assertion");
  // In particular, never accept an unsigned resource or organization alongside the assertion.
  if (form.size !== 3 || !clientId || !clientAssertion ||
      form.get("client_assertion_type") !== CLIENT_ASSERTION_TYPE) {
    throw new OAuthError("invalid_request", "Expected client_id, client_assertion_type and client_assertion");
  }
  const issuer = getIssuer(request);
  const grants = WORKLOAD_GRANTS.filter((g) => g.issuer === issuer && g.clientId === clientId);
  if (!grants.length) throw new OAuthError("invalid_client", "Workload client not allowed", 401);
  await enforceOriginRateLimit(request, RATE_LIMITS.originToken, clientId);
  const { app, kid, manifest, payload } = await authenticateAppClient({
    issuer, clientId, clientAssertion, endpoint: "/oauth/workload",
  });
  const { resource, organization_id: orgId } = payload;
  if (typeof resource !== "string" || !grants.some((g) => g.resource === resource)) {
    throw new OAuthError("invalid_target", "Workload resource not allowed");
  }
  if (typeof orgId !== "string" || !/^org_[A-Za-z0-9_-]{1,124}$/.test(orgId)) {
    throw new OAuthError("invalid_request", "Expected a signed organization_id");
  }
  const org = manifest.policy.orgs ? await getOrgStub(orgId).getConfig() : null;
  if (!org || org.id !== orgId || org.appId !== app.id || org.temporaryAccountId !== null || org.temporaryExpiresAt !== null) {
    throw new OAuthError("access_denied", "Organization unavailable for this workload", 403);
  }
  const key = await getSigningKey();
  const iat = Math.floor(Date.now() / 1000);
  const token = await signJwt({
    iss: issuer, sub: clientId, client_id: clientId, aud: resource,
    actor_type: "workload", org_id: org.id, jti: randomToken(16), iat, exp: iat + TTL_SECONDS,
  }, key.privateJwk, "bouncer-workload+jwt");
  await recordAuditLog({
    request, orgId, category: "oauth", action: "oauth.workload_token_issued",
    app: { id: app.id, name: app.name, origin: app.origin },
    actor: { type: "app", id: app.id, label: clientId },
    target: { type: "org", id: org.id },
    metadata: { kid, resource },
  });
  return { access_token: token, token_type: "Bearer", expires_in: TTL_SECONDS };
}

export async function workloadResponse(request: Request): Promise<Response> {
  try {
    return jsonResponse(await issueWorkloadToken(request));
  } catch (err) {
    if (err instanceof RateLimitError) return rateLimitJsonResponse(err);
    if (err instanceof OAuthError) return jsonResponse(err.body(), { status: err.status });
    // A failed live manifest read or unavailable DO is retryable. Never fall back to cached keys.
    return jsonResponse({ error: "temporarily_unavailable" }, { status: 503 });
  }
}
