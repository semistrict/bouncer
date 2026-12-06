import type { ManifestRequirement } from "./apps";
import { isCimdClientId } from "./oauth-clients-core";
import { OAuthError } from "./oauth-error";

/**
 * Pure rules about what a grant may carry. Kept free of Worker bindings so they are unit-tested.
 */

/**
 * An ID token is addressed to the client, so it may only carry claims from the client's own
 * tenant: never when a resource on another origin was requested, and never for a client with no
 * origin of its own (a dynamically registered or static client) that asked for a resource.
 *
 * @param clientOrigin The client's own origin (an origin client_id, or a CIMD URL's origin).
 */
export function mayIssueIdToken(clientOrigin: string | null, resource: string | null): boolean {
  if (!resource) return true;
  return clientOrigin !== null && new URL(resource).origin === clientOrigin;
}

/**
 * How the policy of a grant's app must be loaded, at authorization, redemption, refresh and
 * UserInfo alike: optional only for a CIMD client signing users in to its own origin (which may
 * publish no bouncer.json); required for everything else, RFC 8707 resources included.
 */
export function grantManifestRequirement(
  clientId: string,
  appClientId: string,
  resource: string | null,
): ManifestRequirement {
  return !resource && isCimdClientId(clientId) && new URL(clientId).origin === appClientId
    ? "optional"
    : "required";
}

/**
 * The organization a token may be scoped to: an org-bound static client only ever gets tokens
 * for its own organization, whatever the request asks for.
 */
export function resolveRequestedOrg(
  requested: string | null | undefined,
  pinned: string | null | undefined,
): string | null {
  const wanted = requested?.trim() || null;
  if (pinned) {
    if (wanted && wanted !== pinned) {
      throw new OAuthError(
        "invalid_request",
        `This client is bound to organization ${pinned} and cannot act in another one`,
      );
    }
    return pinned;
  }
  return wanted;
}

/**
 * Reads a `Bouncer-Act-Sub` header value. Only an absent header means the call runs as the app:
 * a present-but-blank one (an app that lost its user's sub) is invalid, never app-wide authority.
 */
export function parseActSubHeader(
  value: string | null,
): { as: "app" } | { as: "user"; sub: string } | { as: "invalid" } {
  if (value === null) return { as: "app" };
  const sub = value.trim();
  return sub ? { as: "user", sub } : { as: "invalid" };
}
