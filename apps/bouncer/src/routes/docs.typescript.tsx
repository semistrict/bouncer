import { useQuery } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { CodeCard, OptionList, type OptionRow } from "@/components/DocsContent";
import { getMeFn } from "@/lib/server-fns";
import { npmInstallSnippet } from "@/npm/install";

export const Route = createFileRoute("/docs/typescript")({
  component: DocsTypeScriptPage,
});

const CONSTRUCTOR_OPTIONS: OptionRow[] = [
  {
    name: "origin",
    type: "string",
    required: true,
    description:
      'Your app or CLI origin URL (e.g. "https://myapp.com" or "http://127.0.0.1"). Also accepted as clientId.',
  },
  {
    name: "redirectUri",
    type: "string",
    description:
      'Default callback URL (must match origin, or any localhost/127.0.0.1 port when origin is "http://127.0.0.1"). Not required for Device Code Flow.',
  },
  {
    name: "waitlist",
    type: "boolean",
    defaultValue: "false",
    description:
      "Require admin approval before issuing tokens. Part of the config registered as config_id, which every ID token carries and the client verifies.",
  },
  {
    name: "admins",
    type: "string[]",
    defaultValue: "[]",
    description:
      "Admin email addresses. Sent once in the HTTPS body of POST /oauth/config (never in URLs); authorize URLs carry only the opaque config_id. Admins bypass the waitlist, receive role: 'admin', and manage the waitlist in Bouncer.",
  },
  {
    name: "allowedDomains",
    type: "string[]",
    defaultValue: "[]",
    description:
      'Email domains (e.g. ["acme.com"]) whose verified users automatically skip the waitlist queue as "member". Sent like admins: in the POST /oauth/config body, never in URLs. Explicit admin denials still override domain allowlisting.',
  },
  {
    name: "waitlistMode",
    type: '"bouncer" | "app"',
    defaultValue: '"bouncer"',
    description:
      '"bouncer" shows Bouncer\'s built-in waitlist screen and blocks tokens; "app" adds the user to the queue AND returns them authenticated to your app with user.waitlisted === true so your app can render its own queued UI.',
  },
  {
    name: "orgs",
    type: "boolean",
    defaultValue: "false",
    description:
      "Enable multi-tenant Organizations, org picker on /authorize, JIT domain auto-join, and org_id / org_name / roles / permissions JWT claims.",
  },
  {
    name: "defaultRole",
    type: "string",
    defaultValue: '"member"',
    description:
      "Default role slug assigned on invitations, domain auto-join, and custom role deletion fallback.",
  },
  {
    name: "multipleRoles",
    type: "boolean",
    defaultValue: "false",
    description:
      "Allow assigning multiple roles per organization membership (permissions are the sorted union of all assigned roles).",
  },
  {
    name: "roles",
    type: "Record<string, string[]>",
    description:
      "Environment-level RBAC role-to-permissions map (e.g. { admin: [...], editor: ['posts:write'] }).",
  },
  {
    name: "requestName",
    type: "boolean",
    defaultValue: "false",
    description:
      "Prompt the user for their first & last name on sign-in and return user.firstName, user.lastName, and user.name (given_name / family_name / name). Email is still never shared.",
  },
  {
    name: "requestUsername",
    type: "boolean",
    defaultValue: "false",
    description:
      "Prompt the user for a per-app unique username (3–32 chars) on sign-in and return user.username (preferred_username). Uniqueness is scoped per app.",
  },
  {
    name: "minAge",
    type: "number",
    description:
      "Minimum required age in years (1–120). Triggers a private date-of-birth check on Bouncer, blocks underage users, and returns user.ageVerified: true & user.minAgeVerified without ever sharing the raw DOB.",
  },
  {
    name: "accessTokenFormat",
    type: '"opaque" | "jwt"',
    defaultValue: '"opaque"',
    description:
      'Format of access tokens Bouncer mints for this origin as a resource server (MCP and client_credentials), published as bouncer.access_token_format by getProtectedResourceMetadata(). "opaque" tokens are ~47-character bat_ strings that verifyAccessToken introspects; "jwt" opts out to ~4.6KB ML-DSA-65 at+jwt tokens verified offline.',
  },
  {
    name: "offlineAccess",
    type: "boolean",
    defaultValue: "false",
    description:
      'Default offline_access setting — when true, requests a rotating 30-day refresh_token alongside access_token & id_token.',
  },
  {
    name: "jwksCacheTtlMs",
    type: "number",
    defaultValue: "300000",
    description: "In-memory JWKS cache TTL in milliseconds (auto-refreshes once on key rotation).",
  },
  {
    name: "cache",
    type: "BouncerClientCache",
    defaultValue: "shared",
    description:
      "Where config_id, the discovery document, and JWKS are cached. By default every client in the isolate shares one cache, so clients built per request (Workers, Durable Objects) reuse the config_id (for an hour) and JWKS instead of refetching them. Pass createBouncerClientCache() to isolate a client, e.g. one whose custom fetch reaches a different Bouncer server.",
  },
  {
    name: "fetch",
    type: "typeof fetch",
    defaultValue: "globalThis.fetch",
    description: "Optional custom fetch implementation.",
  },
];

const AUTH_URL_OPTIONS: OptionRow[] = [
  { name: "redirectUri", type: "string", description: "Override redirectUri for this request." },
  {
    name: "offlineAccess",
    type: "boolean",
    description: "Override offline_access scope to receive a rotating refresh_token.",
  },
  {
    name: "state",
    type: "string",
    defaultValue: "random",
    description: "CSRF state value echoed back to your redirectUri.",
  },
  {
    name: "prompt",
    type: '"login"',
    description: "Force fresh magic-link verification even if the user is already remembered.",
  },
  { name: "loginHint", type: "string", description: "Pre-fill the email field on the login screen." },
  { name: "maxAge", type: "number", description: "Maximum Bouncer session age in seconds." },
  {
    name: "organizationId",
    type: "string",
    description: "Pre-select a specific organization ID during /oauth/authorize (skips org picker).",
  },
];

const METHODS: OptionRow[] = [
  {
    name: "createAuthorizationUrl(options?)",
    type: "Promise<{ url, state, codeVerifier, codeChallenge, configId }>",
    description: "Builds the /oauth/authorize URL with PKCE S256 and this client's config_id.",
  },
  {
    name: "exchangeCode({ code, codeVerifier, redirectUri? })",
    type: "Promise<BouncerAuthResult>",
    description:
      "Exchanges the authorization code AND automatically verifies the Post-Quantum ML-DSA-65 id_token signature, typ, iss, aud, sub, expiry, and config_id. Returns { user, claims, idToken, accessToken, refreshToken?, expiresIn }.",
  },
  {
    name: "refresh({ refreshToken, organizationId? })",
    type: "Promise<BouncerAuthResult>",
    description:
      "Rotates a refresh_token and automatically verifies the freshly minted ML-DSA-65 id_token and config_id. Pass organizationId to switch active organization context. Throws immediately if the user was denied, deactivated, or revoked.",
  },
  {
    name: "startDeviceLogin(options?)",
    type: "Promise<DeviceAuthorizationResponse>",
    description:
      "Starts RFC 8628 CLI/device login. Returns { device_code, user_code, verification_uri, verification_uri_complete, expires_in, interval } (interval defaults to 5s).",
  },
  {
    name: "pollDeviceLogin({ deviceCode, intervalSec?, signal? })",
    type: "Promise<BouncerAuthResult>",
    description:
      "Polls /oauth/token until approved (honoring slow_down) and verifies the returned ML-DSA-65 id_token and config_id.",
  },
  {
    name: "pollDeviceLoginOnce({ deviceCode, intervalSec? })",
    type: 'Promise<{ status: "pending", intervalSec } | { status: "approved", result }>',
    description:
      "One poll, for apps that proxy the device flow through their own backend (one request per poll). slow_down raises intervalSec by 5.",
  },
  {
    name: "getClientCredentialsToken({ clientId, clientSecret, resource?, scope?, authMethod? })",
    type: "Promise<{ accessToken, tokenType, expiresIn, scope, claims? }>",
    description:
      "OAuth client_credentials grant for static confidential clients (agents). With resource, the access token (opaque or at+jwt) is verified and its claims returned.",
  },
  {
    name: "verifyIdToken(idToken, { expectedConfigId?, maxAge?, clockSkewSec?, nowSec? })",
    type: "Promise<BouncerIdTokenClaims>",
    description: "Re-verifies a stored id_token JWT offline via cached JWKS.",
  },
  {
    name: "verifyAccessToken(accessToken, { resource?, audience?, requiredScopes?, expectedConfigId?, expectedPolicyHash?, expectedAdminHashes? })",
    type: "Promise<BouncerAccessTokenClaims>",
    description:
      "Verifies an access token in a resource server (e.g. an MCP server): opaque bat_ tokens by introspection, at+jwt offline via cached JWKS. The token must be issued for resource/audience (default: this origin). Pair with claimsToUser(claims). Anyone can start a login for your client_id with a config listing themselves as admin, so tokens issued to your own origin are checked against your config_id (await client.getConfigId()) automatically; for other clients pass expectedConfigId. expectedAdminHashes only checks a present admin_hash, so to treat a user as a listed admin also require claims.admin_hash. expectedPolicyHash does not cover admins or allowedDomains.",
  },
  {
    name: "introspectToken(token, { resource? })",
    type: "Promise<BouncerIntrospectionResponse>",
    description:
      "RFC 7662 POST /oauth/introspect for resource (default: this origin): { active: true, ...claims } or { active: false }. Answered from Bouncer's KV cache; a revoked token stops being active within about a minute.",
  },
  {
    name: "getProtectedResourceMetadata({ resource, scopesSupported?, includeConfigId?, requirePqAppAuth?, extraKeys? })",
    type: "Promise<object>",
    description:
      "Builds the RFC 9728 /.well-known/oauth-protected-resource document naming Bouncer as authorization server, with this client's policy, config_id (includeConfigId: false skips the /oauth/config call), and origin keys.",
  },
  {
    name: "toConfig()",
    type: "BouncerClientConfig",
    description:
      "The plain, structured-cloneable config (without fetch or cache), e.g. to hand to a Durable Object and rebuild with new BouncerClient(config); the rebuilt client reuses the isolate's cached config_id and JWKS.",
  },
  {
    name: "getUserInfo(accessToken)",
    type: "Promise<{ sub, role, roles, permissions, org_id?, org_name? }>",
    description: "Fetches pairwise sub, org context, roles, and resolved permissions from /oauth/userinfo.",
  },
  {
    name: "revokeToken(token)",
    type: "Promise<void>",
    description: "Revokes an access_token or refresh_token via /oauth/revoke.",
  },
  {
    name: "createLogoutUrl({ postLogoutRedirectUri?, idTokenHint?, state? })",
    type: "string",
    description:
      "Builds the /oauth/logout (OIDC end_session_endpoint) browser redirect URL with client_id and optional post_logout_redirect_uri, id_token_hint, and state.",
  },
  {
    name: "logout({ refreshToken?, accessToken?, postLogoutRedirectUri?, idTokenHint?, state? })",
    type: "Promise<{ url }>",
    description:
      "Revokes any provided tokens via /oauth/revoke and returns the browser /oauth/logout URL to redirect to so Bouncer's remembered session cookie is also cleared.",
  },
  {
    name: "listOrgs / createOrg / getOrg / updateOrg / deleteOrg",
    type: "Org Management API",
    description: "Manage organizations via Bearer access_token (see Organizations & RBAC docs).",
  },
  {
    name: "listOrgMembers / addOrgMember / updateOrgMember / removeOrgMember",
    type: "Membership API",
    description: "Manage org members, roles, active/inactive status, and custom_attributes (returns pairwise user_sub, never emails).",
  },
  {
    name: "listOrgRoles / upsertOrgRole / deleteOrgRole",
    type: "Custom Roles API",
    description: "Inspect environment roles and manage org-scoped custom roles (org-*).",
  },
  {
    name: "listOrgInvitations / createOrgInvitation / revokeOrgInvitation",
    type: "Invitations API",
    description: "Send, list (masked hint only), and revoke organization email invitations.",
  },
];

const REFRESH_SNIPPET = `// Refreshing an expired session (single-use rotating refresh token):
const next = await bouncer.refresh({ refreshToken: saved.refreshToken });

// Always persist the newly rotated refreshToken!
saveTokens({
  accessToken: next.accessToken,
  refreshToken: next.refreshToken!,
  user: next.user,
});`;

const LOGOUT_SNIPPET = `// Recommended web app signout (clear local app cookie + clear Bouncer browser session):
const { url } = await bouncer.logout({
  refreshToken: session.refreshToken,
  accessToken: session.accessToken,
  idTokenHint: session.idToken,
  postLogoutRedirectUri: "https://myapp.com/",
});

// Clear your app's own session cookie and redirect the browser to Bouncer's /oauth/logout:
return new Response(null, {
  status: 302,
  headers: {
    Location: url,
    "Set-Cookie": "app_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
  },
});`;

function DocsTypeScriptPage() {
  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });
  const issuer = meQuery.data?.issuer || "https://bouncer.semistrict.com";

  return (
    <div className="space-y-6" data-testid="options-reference">
      <div className="space-y-2">
        <h1 className="font-display text-3xl tracking-tight">TypeScript SDK</h1>
        <p className="text-sm text-muted-foreground leading-relaxed">
          Uses standard Fetch and Web Crypto plus <code>@noble/post-quantum</code>. Every
          sign-in method verifies the Post-Quantum ML-DSA-65 ID token and this client&apos;s
          config_id before returning.
        </p>
      </div>

      <CodeCard
        title="Installing"
        description="@bouncer/client is served from Bouncer's own npm registry. Map the @bouncer scope to it once per project; dependencies still come from npmjs.org."
        code={npmInstallSnippet(issuer)}
      />

      <OptionList title="new BouncerClient(options)" rows={CONSTRUCTOR_OPTIONS} />
      <OptionList title="bouncer.createAuthorizationUrl(options)" rows={AUTH_URL_OPTIONS} />
      <OptionList title="Methods" rows={METHODS} />
      <CodeCard
        title="Refreshing offline sessions"
        description="Refresh tokens rotate on every use and re-check waitlist/denied status."
        code={REFRESH_SNIPPET}
      />
      <CodeCard
        title="Signing out (RP-Initiated Logout)"
        description="Revoke tokens server-side and redirect the browser through /oauth/logout so Bouncer's remembered session cookie is also cleared."
        code={LOGOUT_SNIPPET}
      />
    </div>
  );
}
