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
  TS_AVATARS,
  TS_CROSS_APP_DELEGATION,
  TS_GENERATE_KEY,
  TS_IMPERSONATION,
  TS_LOW_LEVEL_SIGN_IN,
  TS_MANAGEMENT,
  TS_SERVER_QUICKSTART,
  TS_TOKEN_MODE,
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
      'Where your app runs, as an exact origin (no path). https on port 443 (e.g. "https://myapp.com") is a public app whose client_id is the origin; anything else (http://localhost:8787, a LAN or VPC address) is a private app. A native client (CLI) uses its web app\'s origin.',
  },
  {
    name: "privateApp",
    type: "boolean",
    defaultValue: "false for https on 443, true otherwise",
    description:
      "A private app: an origin Bouncer cannot reach, identified by its origin and key (client_id urn:bouncer:private:...), registered with Bouncer by the SDK, shown to users as unverified. Set true for an internal https name on 443 (tailnet, split DNS).",
  },
  {
    name: "insecureHttp",
    type: "boolean",
    defaultValue: "false",
    description:
      "Allow a private app on plain http off loopback (e.g. http://10.0.0.5:8080). Its sessions then cross the network unencrypted.",
  },
  {
    name: "clientId",
    type: "string",
    description:
      "A private app's client_id, for a native client. Without it the native client derives it from the app's own /.well-known/bouncer.json.",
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
    defaultValue: "<origin>/auth/callback (handleRequest only)",
    description:
      "Callback URL: on origin for the web app (handleRequest serves its path), http://127.0.0.1:<port>/... or http://localhost:<port>/... for a native client. Not needed for device login. createAuthorizationUrl and exchangeCode called directly have no default and throw missing_redirect_uri without it.",
  },
  {
    name: "web",
    type: "BouncerWebOptions",
    description: "Options of handleRequest and getSession (below).",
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

const WEB_OPTIONS: OptionRow[] = [
  {
    name: "basePath",
    type: "string",
    defaultValue: '"/auth"',
    description:
      "Prefix of the routes: login (?return_to, organization_id, login_hint, prompt=login|select_account), callback, logout, session, refresh, switch-org, device/start, device/poll, impersonate (?sub, organization_id, return_to), impersonate/stop.",
  },
  {
    name: "refreshAfterSec",
    type: "number",
    defaultValue: "300",
    description:
      "How long verified claims are trusted before getSession refreshes them with Bouncer: revocation, waitlisting and role changes reach the app within this window.",
  },
  {
    name: "sessionMaxAgeSec",
    type: "number",
    defaultValue: "2592000",
    description: "How long an unused session lasts (30 days, the refresh token's lifetime).",
  },
  {
    name: "cookieDomain",
    type: "string",
    description:
      "Share the session cookie with subdomains of this domain (the origin's host or a parent of it) and allow return_to URLs on them.",
  },
  {
    name: "afterLoginPath / afterLogoutPath",
    type: "string",
    defaultValue: '"/"',
    description:
      "Where sign-in lands without a return_to, and where Bouncer sends the browser after sign-out. A failed sign-in lands on return_to with ?bouncer_error=<code>.",
  },
  {
    name: "errorPath",
    type: "string",
    description:
      "Where a failed sign-in lands, with ?bouncer_error=<code>&return_to=<url> (default: the sign-in's return_to with ?bouncer_error=<code>).",
  },
  {
    name: "offlineAccess",
    type: "boolean",
    defaultValue: "true",
    description:
      "Ask for 30-day refresh tokens. false suits apps that read the identity once to start their own session: the session then ends with its ID token.",
  },
  {
    name: "cookieSessions",
    type: "boolean",
    defaultValue: "true",
    description: "false keeps only token mode (no login/callback routes, no cookie), for extension- or native-only apps.",
  },
  {
    name: "corsOrigins",
    type: "string[]",
    description:
      'Exact origins (e.g. "chrome-extension://<id>") allowed to call the routes cross-origin with a token-mode session; never credentialed.',
  },
  {
    name: "deviceLogin",
    type: "boolean",
    defaultValue: "false",
    description:
      "Serve device/start and device/poll, so a browser, extension or native app signs in through your backend without seeing the device code (needs nativeClients: true). device/start passes return_uri and device_name from its body to Bouncer.",
  },
  {
    name: "additionalResources",
    type: "string[]",
    description:
      "Other apps (origins or resource URIs, at most 10 on 5 apps) that every sign-in at login and device/start also asks the user to approve, so exchangeSessionForApp can get their access tokens. Each must list your origin in trustedClients. Needs offlineAccess and a public app; checked up front.",
  },
  {
    name: "protectedResource",
    type: "{ resource, scopesSupported?, resourceName? }",
    description:
      "Serve RFC 9728 metadata for an MCP server or API at /.well-known/oauth-protected-resource and /.well-known/oauth-protected-resource<path>.",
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
    type: '"login" | "select_account"',
    description:
      '"login" forces a fresh email verification even if the user is remembered; "select_account" lets the user pick another account signed in to their browser (a "Switch account" button).',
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
  {
    name: "additionalResources",
    type: "string[]",
    description:
      "Other apps whose trustedClients list yours, for the user to approve on the same card (cross-app delegation); exchange later with exchangeForApp. Requires offlineAccess.",
  },
];

const METHODS: OptionRow[] = [
  {
    name: "handleRequest(request)",
    type: "Promise<Response | null>",
    description:
      "Serves everything Bouncer needs from the web app: bouncer.json, protected resource metadata, and the sign-in, session and device-login routes under web.basePath; null for other requests. Sessions are sealed (AES-256-GCM, keys derived from the origin seed) and hold the refresh token and verified claims, never raw tokens. Rotating the seed signs everyone out.",
  },
  {
    name: "getSession(request, { refresh?, allowQueryToken?, expectSessionId? })",
    type: "Promise<{ user, sessionId, ended, actor, impersonationEnded, sessionMismatch, setCookie }>",
    description:
      "The signed-in user (or null) from the session cookie or a token-mode bearer session. Refreshes with Bouncer once claims are refreshAfterSec old; append setCookie to your response. refresh: false never calls Bouncer. While an admin impersonates, user is the impersonated user (user.act set) and actor the admin; expectSessionId refuses a write rendered for another session.",
  },
  {
    name: "exchangeSessionForApp(request, { resource, organizationId?, scope?, signal? })",
    type: "Promise<{ accessToken, tokenType, issuedTokenType, expiresIn, scope }>",
    description:
      "An access token for an app in web.additionalResources, from the request's own session (cookie or token mode) by RFC 8693 token exchange. Never rotates or rewrites the session, so there is no cookie to send; only exchange the session a request carries now (Bouncer revokes a sign-in whose rotated token is replayed after 30 s). Throws BouncerError session_ended, impersonating (Bouncer delegates nothing during an impersonation), or Bouncer's refusal (e.g. invalid_target).",
  },
  {
    name: "impersonationPath({ sub?, organizationId?, returnTo? })",
    type: "string",
    description:
      "The link that starts an impersonation (GET <basePath>/impersonate): Bouncer asks the admin to confirm with a fresh email sign-in, then returns them acting as that user (or lets them pick one). Needs impersonationSupported.",
  },
  {
    name: "stopImpersonation(request)",
    type: "Promise<{ user, sessionId, ended, setCookie }>",
    description:
      "Ends the request's impersonation from server code (POST <basePath>/impersonate/stop is the HTTP form) and returns the admin's own session.",
  },
  {
    name: "switchOrganization(request, organizationId)",
    type: "Promise<{ user, sessionId, ended, setCookie }>",
    description:
      "Re-scopes the cookie session to an organization from server code (POST <basePath>/switch-org is the HTTP form). A refusal throws and leaves the session as it was.",
  },
  {
    name: "verifyBearerRequest(request, { resource, requiredScopes? })",
    type: "Promise<{ ok: true, user, claims } | { ok: false, response }>",
    description:
      "Verifies an MCP or API request's at+jwt. On failure, response is the 401/403 with an RFC 9728 WWW-Authenticate pointing clients at your metadata. Waitlisted users are refused.",
  },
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
    name: "exchangeCode({ code, codeVerifier, redirectUri?, maxAge?, nonce?, clockSkewSec? })",
    type: "Promise<BouncerAuthResult>",
    description:
      "Exchanges the code (PKCE, plus a client assertion for the web app) and verifies the ML-DSA-65 id_token (signature, typ, iss, aud, sub, exp, and nonce when given). Returns { user, claims, idToken, accessToken, refreshToken?, expiresIn, scope, deviceCert?, device? }.",
  },
  {
    name: "refresh({ refreshToken, organizationId?, resource?, deviceKeys?, clockSkewSec? })",
    type: "Promise<BouncerAuthResult>",
    description:
      "Rotates a refresh token (single use) and verifies the new id_token. organizationId switches the active org; resource asks for a token for an RFC 8707 resource on your origin; deviceKeys renews a keyed device's certificate. Fails once the user is denied, deactivated or revoked.",
  },
  {
    name: "refreshAccessToken(params)",
    type: "Promise<{ accessToken, tokenType, expiresIn, scope, refreshToken?, idToken?, claims?, user? }>",
    description:
      "refresh() for grants that may carry no id_token (an unclaimed personal temporary account): same parameters, and the identity fields are present only when Bouncer issued an id_token.",
  },
  {
    name: "startDeviceLogin({ offlineAccess?, deviceName?, returnUri?, organizationId?, deviceKeys?, signDeviceProof?, additionalResources? })",
    type: "Promise<DeviceAuthorizationResponse>",
    description:
      "Native clients: starts RFC 8628 device login. deviceName shows on the approval page; returnUri (one of your device_return_uris) makes the approved card link back to your app; organizationId targets an org; deviceKeys with signDeviceProof asks Bouncer to certify the device (result.deviceCert); additionalResources asks the user to approve other apps for exchangeForApp. Returns { device_code, user_code, verification_uri, verification_uri_complete, expires_in, interval }.",
  },
  {
    name: "exchangeForApp({ refreshToken, resource, organizationId?, scope?, signal? })",
    type: "Promise<{ accessToken, tokenType, issuedTokenType, expiresIn, scope }>",
    description:
      "Native clients (also BouncerDeviceClient): an access token for an app approved with additionalResources at sign-in, by RFC 8693 token exchange of a live refresh token. Does not rotate it.",
  },
  {
    name: "pollDeviceLogin({ deviceCode, intervalSec?, signal? })",
    type: "Promise<BouncerAuthResult>",
    description: "Polls until the user approves (honoring slow_down) and verifies the id_token.",
  },
  {
    name: "pollDeviceLoginOnce({ deviceCode, intervalSec? })",
    type: 'Promise<{ status: "pending", intervalSec, slowDown } | { status: "approved", result }>',
    description: "One poll, for apps that proxy device login through their own backend.",
  },
  {
    name: "verifyDeviceCert(cert, { expectedSub, maxAgeSec?, clockSkewSec? })",
    type: "Promise<VerifiedDeviceCert>",
    description:
      "Checks a certificate another of the user's devices presents: issued by Bouncer for this app, to expectedSub (your own sub, from your own verified sign-in), unexpired.",
  },
  {
    name: "createTemporaryAccount({ scope?, resource?, workspaceName?, agentName?, returnUri?, tokenFormat?, signal? })",
    type: "Promise<TemporaryAccountResult>",
    description:
      "AI agents and CLIs (temporaryAccounts: true): solves Bouncer's proof-of-work challenge and provisions a temporary account without a browser. Returns { accessToken, refreshToken?, idToken?, user?, claims?, temporary: true, temporaryExpiresAt, claimUrl, orgId? }; a human opens claimUrl to keep the account. returnUri (one of your device_return_uris) puts a link back to your app on the claimed page; nothing redirects or calls back on its own. refreshToken comes with offline_access and idToken with openid on an org account (the default scope asks for both).",
  },
  {
    name: "provisionTemporaryAccount({ clientIp?, scope?, resource?, workspaceName?, agentName?, returnUri?, tokenFormat?, signal? })",
    type: "Promise<TemporaryAccountResult>",
    description:
      "The same from your backend, authenticated with your app token (needs originKey) and without proof-of-work, so it needs temporaryAccountPow: \"optional\". Your own route calls it for an agent (handleRequest serves no such route), forwarding the agent's IP as clientIp (sent as Bouncer-Client-IP, honored for verified public apps) for per-agent rate limiting.",
  },
  {
    name: "createImpersonationUrl({ targetSub?, organizationId?, redirectUri?, state? })",
    type: "Promise<{ url, state, codeVerifier, codeChallenge, nonce }>",
    description:
      "For apps that don't use handleRequest: the /impersonate URL that starts an impersonation; keep state, codeVerifier and nonce for exchangeCode at your callback.",
  },
  {
    name: "getAppToken()",
    type: "Promise<string>",
    description:
      "The management API's app token (bapp_..., client_credentials + client assertion). Cached until a minute before it expires; the management methods and verifyAccessToken (introspection) call it for you.",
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
    description:
      "Members are listed by pairwise user_sub, never by email, with the username and name their ID tokens carry (null unless the policy requests them and the member shared them).",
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
      "Verifies an access token in a resource server (e.g. an MCP server): opaque tokens (bat_..., or a temporary account's 12-character Crockford Base32 token) by introspection (authenticated with this app's app token, so it needs originKey), at+jwt offline via cached JWKS. The token must be issued for resource/audience (default: this origin). Pair with claimsToUser(claims); decide app-wide admin rights from app_role.",
  },
  {
    name: "introspectToken(token, { resource? })",
    type: "Promise<BouncerIntrospectionResponse>",
    description:
      "RFC 7662 POST /oauth/introspect, authenticated with this app's app token, for resource (default: this origin; must be on it): { active: true, ...claims } or { active: false }. Answered from Bouncer's KV cache; a revoked token stops being active within about a minute. Prefer verifyAccessToken, which also checks the claims.",
  },
  {
    name: "getProtectedResourceMetadata({ resource, scopesSupported?, resourceName? })",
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
      "Revokes the given tokens and returns the /oauth/logout URL that forgets this app's remembered account choice on Bouncer without signing out of Bouncer itself. await createLogoutUrl() builds the URL alone.",
  },
  {
    name: "getClientId() / ensureRegistered()",
    type: "Promise<string> / Promise<void>",
    description:
      "The app's client_id (its origin, or a private app's derived URN). ensureRegistered() registers a private web app's document with Bouncer now; the SDK otherwise does it before it is first needed.",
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
    name: "signClientAssertion({ clientId, originKey })",
    type: "Promise<string>",
    description:
      "One RFC 7523 client assertion (valid 60 s), sent with client_assertion_type = CLIENT_ASSERTION_TYPE.",
  },
  {
    name: "sealPolicy({ clientId, policy, key }) / findPolicyEncryptionKey(jwks)",
    type: "Promise<SealedPolicy>",
    description: "Seals a policy plaintext for an app's client_id to Bouncer's ML-KEM-768 JWKS key.",
  },
  {
    name: "derivePrivateClientId(origin, publicKey) / isPrivateClientId(id)",
    type: "Promise<string> / boolean",
    description: "Computes and recognizes a private app's client_id (urn:bouncer:private:...).",
  },
  {
    name: "renderAvatarSvg(avatar, { size?, title? }) / avatarColor(avatar)",
    type: "string",
    description:
      "Draws user.avatar as an SVG document, exactly what its url serves, with no request (also from @bouncer/client/avatar, without the post-quantum dependency).",
  },
  {
    name: "verifyIdToken / verifyAccessToken / introspectToken / verifyDeviceCert / fetchJwks / claimsToUser",
    type: "standalone",
    description: "Token and device-certificate verification without a BouncerClient, e.g. in a resource server.",
  },
  {
    name: "isOpaqueAccessToken / isJwtAccessToken / isShortAccessToken / normalizeShortAccessToken",
    type: "(token) => boolean | string | null",
    description:
      "Classify an access token. normalizeShortAccessToken accepts a 12-character Crockford Base32 token typed by hand (any case, dashes or spaces, I/L for 1, O for 0) and returns its canonical form, or null.",
  },
  {
    name: "createTemporaryAccount({ clientId, issuer?, ... }) / solvePowChallenge(salt, difficulty, signal?)",
    type: "Promise<TemporaryAccountResult> / Promise<string>",
    description:
      "Temporary accounts without a BouncerClient (a CLI that knows only the app's client_id), and the proof-of-work solver it uses: a solution s with SHA-256(\"salt:s\") starting with difficulty zero bits.",
  },
];

const RESOURCE_SERVER_SNIPPET = `const bouncer = new BouncerClient({
  origin: "https://myapp.com",
  originKey: { seed: env.BOUNCER_ORIGIN_SEED },
  web: { protectedResource: { resource: "https://myapp.com/mcp", scopesSupported: ["mcp:read"] } },
});

// handleRequest serves /.well-known/oauth-protected-resource[/mcp]; then, on /mcp:
const auth = await bouncer.verifyBearerRequest(request, {
  resource: "https://myapp.com/mcp",
  requiredScopes: ["mcp:read"],
});
if (!auth.ok) return auth.response; // 401/403 with WWW-Authenticate: Bearer resource_metadata="..."
// auth.user (or an agent: auth.claims.actor_type === "agent")`;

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
      <OptionList title="web options (handleRequest, getSession)" rows={WEB_OPTIONS} />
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
        title="Extensions and native apps (token mode)"
        description="The same sealed session, carried as a bearer token instead of a cookie."
        code={TS_TOKEN_MODE}
      />
      <CodeCard
        title="Avatars"
        description="A cute generated avatar per user and app, as user.avatar and the picture / avatar claims. No uploads and no third parties; each app sees a different one."
        code={TS_AVATARS}
      />
      <CodeCard
        title="Admin impersonation"
        description="With impersonationSupported: your admins act as a user after confirming on Bouncer. Tokens carry act and app_role member; it lasts at most 60 minutes and the user sees it on Bouncer."
        code={TS_IMPERSONATION}
      />
      <CodeCard
        title="Cross-app delegation"
        description="One sign-in for two apps: the target trusts the primary, the primary names the target at sign-in, and the user approves both on one card. The primary then exchanges its session for the target's access tokens."
        code={TS_CROSS_APP_DELEGATION}
      />
      <CodeCard
        title="Lower-level sign-in"
        description="Only for flows handleRequest does not cover; keep the state and verifier where only this browser can present them."
        code={TS_LOW_LEVEL_SIGN_IN}
      />
      <CodeCard
        title="Resource servers (MCP) and agents"
        description="Bouncer access tokens for your API, with the challenges MCP clients expect."
        code={RESOURCE_SERVER_SNIPPET}
      />
    </div>
  );
}
