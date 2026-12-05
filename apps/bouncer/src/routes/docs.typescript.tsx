import { useQuery } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import {
  C,
  CodeCard,
  DocsPageHeader,
  OptionList,
  type OptionRow,
  PolicyFieldList,
} from "@/components/DocsContent";
import {
  DEFAULT_DOCS_ISSUER,
  TS_GENERATE_KEY,
  TS_MANAGEMENT,
  TS_SERVER_QUICKSTART,
} from "@/lib/docs-snippets";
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
      'Your app\'s https origin (e.g. "https://myapp.com", port 443, no path): its client_id. A native client (CLI) uses its web app\'s origin.',
  },
  {
    name: "originKey",
    type: "{ seed: string | Uint8Array; kid?: string }",
    description:
      "The web app's ML-DSA-65 key (seed bqs_... from generateOriginKeyPair(), kept secret). With it the client serves bouncer.json, signs client assertions, and can call the management API. Leave it out in native clients.",
  },
  {
    name: "redirectUri",
    type: "string",
    description:
      "Default callback URL: on origin for the web app, http://127.0.0.1:<port>/... or http://localhost:<port>/... for a native client. Not needed for device login.",
  },
  {
    name: "offlineAccess",
    type: "boolean",
    defaultValue: "false",
    description: "Request rotating 30-day refresh tokens (offline_access scope) by default.",
  },
  {
    name: "cache",
    type: "BouncerClientCache",
    defaultValue: "shared",
    description:
      "Where the discovery document, JWKS and app token are cached. Every client in the isolate shares one cache by default, so building a client per request is cheap. Pass createBouncerClientCache() to isolate one.",
  },
  {
    name: "jwksCacheTtlMs",
    type: "number",
    defaultValue: "300000",
    description: "In-memory JWKS cache TTL; an unknown kid triggers one refetch.",
  },
  {
    name: "fetch",
    type: "typeof fetch",
    defaultValue: "globalThis.fetch",
    description: "Custom fetch implementation.",
  },
];

const AUTH_URL_OPTIONS: OptionRow[] = [
  { name: "redirectUri", type: "string", description: "Override redirectUri for this request." },
  {
    name: "offlineAccess",
    type: "boolean",
    description: "Override the offline_access scope for this request.",
  },
  {
    name: "state",
    type: "string",
    defaultValue: "random",
    description: "CSRF state echoed back to your redirectUri.",
  },
  {
    name: "prompt",
    type: '"login"',
    description: "Force a fresh email verification even if the user is remembered.",
  },
  { name: "loginHint", type: "string", description: "Pre-fill the email field." },
  {
    name: "maxAge",
    type: "number",
    description: "Maximum Bouncer session age in seconds (pass the same value to exchangeCode).",
  },
  {
    name: "organizationId",
    type: "string",
    description: "Pre-select an organization (skips the org picker).",
  },
];

const METHODS: OptionRow[] = [
  {
    name: "handleWellKnownRequest(request)",
    type: "Promise<Response | null>",
    description:
      "Serves GET /.well-known/bouncer.json (Content-Type: application/json, Cache-Control: public, max-age=300); null for other paths. Throws without originKey.",
  },
  {
    name: "getWellKnownBouncerJson()",
    type: "Promise<BouncerWellKnownDocument>",
    description:
      "The same document, to serve yourself: { origin, keys, policy }. Re-sealed when Bouncer's JWKS encryption key changes.",
  },
  {
    name: "createAuthorizationUrl(options?)",
    type: "Promise<{ url, state, codeVerifier, codeChallenge }>",
    description: "Builds the /oauth/authorize URL with PKCE S256. No network call.",
  },
  {
    name: "exchangeCode({ code, codeVerifier, redirectUri?, maxAge? })",
    type: "Promise<BouncerAuthResult>",
    description:
      "Exchanges the code (PKCE, plus a client assertion for the web app) and verifies the ML-DSA-65 id_token (signature, typ, iss, aud, sub, exp). Returns { user, claims, idToken, accessToken, refreshToken?, expiresIn }.",
  },
  {
    name: "refresh({ refreshToken, organizationId? })",
    type: "Promise<BouncerAuthResult>",
    description:
      "Rotates a refresh token (single use) and verifies the new id_token. organizationId switches the active org. Fails once the user is denied, deactivated or revoked.",
  },
  {
    name: "startDeviceLogin({ offlineAccess? })",
    type: "Promise<DeviceAuthorizationResponse>",
    description:
      "Native clients: starts RFC 8628 device login. Returns { device_code, user_code, verification_uri, verification_uri_complete, expires_in, interval }.",
  },
  {
    name: "pollDeviceLogin({ deviceCode, intervalSec?, signal? })",
    type: "Promise<BouncerAuthResult>",
    description: "Polls until the user approves (honoring slow_down) and verifies the id_token.",
  },
  {
    name: "pollDeviceLoginOnce({ deviceCode, intervalSec? })",
    type: 'Promise<{ status: "pending", intervalSec } | { status: "approved", result }>',
    description: "One poll, for apps that proxy device login through their own backend.",
  },
  {
    name: "getAppToken()",
    type: "Promise<string>",
    description:
      "The management API's app token (bat_..., client_credentials + client assertion). Cached until a minute before it expires; the management methods call it for you.",
  },
  {
    name: "listOrgs / createOrg / getOrg / updateOrg / deleteOrg",
    type: "Organizations",
    description:
      "Each management method takes a last options argument { actSub } to act for a user; without it the call runs as the app.",
  },
  {
    name: "listOrgMembers / addOrgMember / updateOrgMember / removeOrgMember",
    type: "Memberships",
    description: "Members are listed by pairwise user_sub, never by email.",
  },
  {
    name: "listOrgRoles / upsertOrgRole / deleteOrgRole",
    type: "Custom roles",
    description: "Policy roles plus org-scoped custom roles (org-*).",
  },
  {
    name: "listOrgInvitations / createOrgInvitation / revokeOrgInvitation",
    type: "Invitations",
    description: "Email invitations; listings show a masked hint only.",
  },
  {
    name: "listClients / createClient / getClient / updateClient / deleteClient",
    type: "Static OAuth clients",
    description: "Pre-registered OAuth clients (public PKCE or confidential agents) for your app or one org.",
  },
  {
    name: "verifyIdToken(idToken, { maxAge?, clockSkewSec? })",
    type: "Promise<BouncerIdTokenClaims>",
    description: "Re-verifies a stored id_token offline with the cached JWKS.",
  },
  {
    name: "verifyAccessToken(token, { resource?, audience?, requiredScopes? })",
    type: "Promise<BouncerAccessTokenClaims>",
    description:
      "Verifies an ML-DSA-65 at+jwt access token (e.g. in an MCP server). Pair with claimsToUser(claims).",
  },
  {
    name: "getProtectedResourceMetadata({ resource, scopesSupported? })",
    type: "object",
    description: "The RFC 9728 /.well-known/oauth-protected-resource document naming Bouncer.",
  },
  {
    name: "getClientCredentialsToken({ clientId, clientSecret, resource?, scope? })",
    type: "Promise<{ accessToken, tokenType, expiresIn, scope, claims? }>",
    description: "client_credentials for a static confidential client (cli_..., e.g. an agent).",
  },
  {
    name: "getUserInfo(accessToken) / revokeToken(token)",
    type: "Promise<...>",
    description: "/oauth/userinfo and /oauth/revoke.",
  },
  {
    name: "logout({ refreshToken?, accessToken?, idTokenHint?, postLogoutRedirectUri?, state? })",
    type: "Promise<{ url }>",
    description:
      "Revokes the given tokens and returns the /oauth/logout URL that also clears Bouncer's browser session. createLogoutUrl() builds the URL alone.",
  },
  {
    name: "toConfig()",
    type: "BouncerClientConfig",
    description: "Structured-cloneable config (without fetch or cache) to rebuild the client elsewhere.",
  },
];

const HELPERS: OptionRow[] = [
  {
    name: "generateOriginKeyPair({ seed?, kid? })",
    type: "Promise<{ seed, kid, publicKey, wellKnownKey }>",
    description: "Generates an ML-DSA-65 origin key, or derives the public half from an existing seed.",
  },
  {
    name: "signClientAssertion({ origin, originKey })",
    type: "Promise<string>",
    description:
      "One RFC 7523 client assertion (valid 60 s), sent with client_assertion_type = CLIENT_ASSERTION_TYPE.",
  },
  {
    name: "sealPolicy({ origin, policy, key }) / findPolicyEncryptionKey(jwks)",
    type: "Promise<SealedPolicy>",
    description: "Seals a policy plaintext to Bouncer's ML-KEM-768 JWKS key.",
  },
  {
    name: "verifyIdToken / verifyAccessToken / fetchJwks / claimsToUser",
    type: "standalone",
    description: "Token verification without a BouncerClient, e.g. in a resource server.",
  },
];

const REFRESH_SNIPPET = `// Refresh tokens are single use: always store the new one
const next = await bouncer.refresh({ refreshToken: saved.refreshToken });
saveTokens({ accessToken: next.accessToken, refreshToken: next.refreshToken!, user: next.user });`;

const LOGOUT_SNIPPET = `const { url } = await bouncer.logout({
  refreshToken: session.refreshToken,
  accessToken: session.accessToken,
  idTokenHint: session.idToken,
  postLogoutRedirectUri: "https://myapp.com/",
});

// Clear your own session cookie, then send the browser through Bouncer's /oauth/logout
return new Response(null, {
  status: 302,
  headers: { Location: url, "Set-Cookie": "app_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" },
});`;

const RESOURCE_SERVER_SNIPPET = `import { BouncerClient, claimsToUser } from "@bouncer/client";

const bouncer = new BouncerClient({ origin: "https://myapp.com" });

// Serve at /.well-known/oauth-protected-resource
const metadata = bouncer.getProtectedResourceMetadata({
  resource: "https://myapp.com/mcp",
  scopesSupported: ["mcp:read"],
});

// Verify an incoming at+jwt and map it to a user (or agent)
const claims = await bouncer.verifyAccessToken(token, {
  resource: "https://myapp.com/mcp",
  requiredScopes: ["mcp:read"],
});
const user = claimsToUser(claims);`;

function DocsTypeScriptPage() {
  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });
  const registryBase = meQuery.data?.issuer || DEFAULT_DOCS_ISSUER;

  return (
    <div className="space-y-6" data-testid="options-reference">
      <DocsPageHeader title="TypeScript SDK">
        <p>
          <C>@bouncer/client</C> uses standard <C>fetch</C>, Web Crypto and{" "}
          <C>@noble/post-quantum</C>, with no Node-only APIs. It serves your <C>bouncer.json</C>, signs client assertions, verifies every ML-DSA-65
          token, and manages the app token for the management API.
        </p>
      </DocsPageHeader>

      <CodeCard
        title="Installing"
        description="@bouncer/client is served from Bouncer's own npm registry. Map the @bouncer scope to it once per project; dependencies still come from npmjs.org."
        code={npmInstallSnippet(registryBase)}
      />
      <CodeCard title="Origin key" code={TS_GENERATE_KEY} />
      <CodeCard title="Web app" code={TS_SERVER_QUICKSTART} />

      <OptionList title="new BouncerClient(options)" rows={CONSTRUCTOR_OPTIONS} />
      <PolicyFieldList
        title="Policy options"
        description={
          <>
            Also <C>BouncerClient</C> options (in parentheses where the name differs). The web app
            seals them into <C>bouncer.json</C>; a native client&apos;s copy has no effect.
          </>
        }
      />
      <OptionList title="bouncer.createAuthorizationUrl(options)" rows={AUTH_URL_OPTIONS} />
      <OptionList title="Methods" rows={METHODS} />
      <OptionList title="Exported helpers" rows={HELPERS} />

      <CodeCard
        title="Management API"
        description="See Management API & orgs for endpoints, permissions and errors."
        code={TS_MANAGEMENT}
      />
      <CodeCard
        title="Refreshing offline sessions"
        description="Refresh tokens rotate on every use and re-check waitlist and denied status."
        code={REFRESH_SNIPPET}
      />
      <CodeCard
        title="Signing out (RP-Initiated Logout)"
        description="Revoke tokens server-side and redirect through /oauth/logout so Bouncer's remembered session is cleared too."
        code={LOGOUT_SNIPPET}
      />
      <CodeCard
        title="Resource servers (MCP) and agents"
        description="Verify Bouncer access tokens for your API without an origin key."
        code={RESOURCE_SERVER_SNIPPET}
      />
    </div>
  );
}
