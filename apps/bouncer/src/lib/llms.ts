import { npmInstallSnippet } from "@/npm/install";
import {
  MANAGEMENT_ERRORS,
  POLICY_FIELDS,
  POLICY_PLAINTEXT_EXAMPLE,
  TS_GENERATE_KEY,
  TS_DEVICE_CERTS,
  TS_MANAGEMENT,
  TS_NATIVE_CLIENT,
  TS_TEMPORARY_ACCOUNTS,
  WELL_KNOWN_EXAMPLE,
  clientAssertionSpec,
  managementRequests,
  nativeClientRequests,
  privateAppRegistrationSpec,
  sealSteps,
  tokenRequests,
} from "./docs-snippets";
import { CORS_HEADERS } from "./oidc";

export function markdownTextResponse(body: string): Response {
  return new Response(body, {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=300",
      ...CORS_HEADERS,
    },
  });
}

function policyFieldsTable(): string {
  const rows = POLICY_FIELDS.map(
    (f) =>
      `| \`${f.field}\` | \`${f.option}\` | ${f.type} | ${f.defaultValue ?? "unset"} | ${f.description} |`,
  );
  return [
    "| Field | `BouncerClient` option | Type | Default | Meaning |",
    "|---|---|---|---|---|",
    ...rows,
  ].join("\n");
}

function managementErrorsList(): string {
  return MANAGEMENT_ERRORS.map((e) => `- \`${e.status} ${e.code}\`: ${e.description}`).join("\n");
}

export function buildLlmsTxt(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `# Bouncer

> Passwordless email magic-link and OpenID Connect 1.0 identity provider at ${base}. No app registration and no client secrets: an app is its https origin and publishes \`/.well-known/bouncer.json\` (its ML-DSA-65 public key plus its policy sealed to Bouncer); an app Bouncer cannot reach (localhost, LAN, VPC, tailnet) is a private app that pushes the same document. Anonymous pairwise user IDs, private waitlist and admin lists, RBAC, multi-tenant Organizations, rotating refresh tokens, and CLI login. SDK: TypeScript (\`@bouncer/client\`); other languages use the raw protocol.

## How an app identifies itself

- The app's \`client_id\` is its origin, \`https://<host>\` (port 443, no path).
- The app holds an ML-DSA-65 (FIPS 204) origin key; its 32-byte seed (\`bqs_...\`) is a secret.
- The app serves \`GET https://<origin>/.well-known/bouncer.json\` = \`{ origin, keys: [ML-DSA-65 public keys], policy: <policy sealed to Bouncer's ML-KEM-768 key> }\`. The SDKs build and serve it. Only Bouncer can read the policy, so admin emails stay private.
- Each token request from the web app carries an RFC 7523 \`client_assertion\` signed with the origin key (the SDKs sign it).
- CLIs and desktop apps hold no key: they are public native clients of the web app (same origin as \`client_id\`, loopback redirect or device flow, PKCE), allowed by the policy field \`native_clients: true\`.
- The management API (\`/api/v1\`) takes only an app token (\`bapp_...\`) from \`grant_type=client_credentials\` + client assertion; \`Bouncer-Act-Sub: <sub>\` acts for one user.
- **Private apps** (an origin Bouncer cannot reach: \`http://localhost:8787\`, a LAN/VPC address, a tailnet name): set \`origin\` to where the app runs; anything but https on 443 is private (\`privateApp: true\` for an internal https name). Its \`client_id\` is \`urn:bouncer:private:\` + SHA-256 of origin and public key; the SDK registers its document with \`POST ${base}/oauth/private-app\` (no public exposure, no tunnel). Users see it as unverified; its tokens' only audience is its \`client_id\`; plain http off loopback needs \`insecureHttp: true\`; a CLI reads its \`client_id\` from the app's own \`bouncer.json\`.

## Setup Steps

1. **Fix the origin**: the exact https origin of the web app (e.g. \`https://myapp.com\`). Bouncer must be able to fetch \`https://<origin>/.well-known/bouncer.json\`; if it cannot (localhost, LAN, VPC, tailnet), the app is a private app and the SDK registers the document instead (see above).
   - Done when: \`origin\` is set in server configuration and the callback URL is on it.
2. **Generate the origin key and store the seed as a secret**: \`generateOriginKeyPair()\`. Store the \`bqs_...\` seed as \`BOUNCER_ORIGIN_SEED\` in the secret store; never commit it.
   - Done when: the server reads the seed from its secrets and passes it as \`originKey\` / \`OriginKey\` / \`origin_key\`.
3. **Declare the policy in client options** (all optional; sealed into \`bouncer.json\`):
   - Privacy policy (recommended for every app): publish one and set \`privacyPolicyUri: "https://myapp.com/privacy"\` (any absolute https URL, e.g. on a docs site or with a legal vendor; a private app may also use its own http origin). Bouncer links it as "Privacy Policy" on the sign-in and device approval screens before the user approves.
   - Open access: nothing to set. Invite-only: \`waitlist: true\`, \`admins: ["owner@example.com"]\`, \`waitlistMode: "bouncer" | "app"\` (\`"app"\` returns queued users with \`user.waitlisted === true\`).
   - Organizations and RBAC: \`orgs: true\`, \`roles: { editor: ["posts:write"] }\`, \`defaultRole\`, \`multipleRoles\`, \`autoDomainOrgs\` (default true with orgs: an organization per work email domain; \`false\` opts out).
   - Profile: \`requestName\`, \`requestUsername\`, \`minAge\` (1-120, private date-of-birth check).
   - Resource servers (MCP): \`accessTokenFormat: "jwt"\` opts out of opaque access tokens. CLIs: \`nativeClients: true\`. Temporary agent accounts: \`temporaryAccounts: true\` (+ optional \`temporaryAccountTtlSec: 300..86400\`, \`temporaryTokenFormat: "default" | "short"\`, \`temporaryAccountPow: "required" | "optional"\`, and server-side \`provisionTemporaryAccount({ clientIp, ... })\`). Long sessions: \`offlineAccess: true\` (rotating 30-day refresh tokens).
   - Support access: \`impersonationSupported: true\` lets your \`admins\` (and Bouncer's administrator) act as a user after confirming on Bouncer; never hand-roll an impersonation cookie.
   - Done when: the options are in code; no dashboard step exists.
4. **Serve \`/.well-known/bouncer.json\`**: \`const res = await bouncer.handleWellKnownRequest(request); if (res) return res;\`.
   - Done when: \`curl https://<origin>/.well-known/bouncer.json\` returns 200 JSON with \`origin\`, \`keys\`, \`policy\`.
5. **Wire login and callback**: \`createAuthorizationUrl()\` -> store \`state\` + \`codeVerifier\` in an \`HttpOnly; SameSite=Lax\` cookie -> redirect -> on callback check \`state\` and call \`exchangeCode({ code, codeVerifier })\` (signs the client assertion and verifies the ML-DSA-65 \`id_token\`).
   - Done when: \`exchangeCode\` returns \`{ user: { sub, appRole, isAdmin, role, roles, permissions, waitlisted, orgId?, orgName? }, idToken, accessToken, refreshToken? }\`.
6. **Sessions and signout**: key users by \`user.sub\` (\`usr_...\`, pairwise per origin, never an email); after \`refresh()\` always store the new \`refreshToken\`; sign out with \`bouncer.logout({ refreshToken, accessToken, idTokenHint, postLogoutRedirectUri })\` and redirect the browser to the returned \`${base}/oauth/logout?...\` URL.
   - Done when: signout clears both the app session and Bouncer's session cookie.
7. **CLIs (optional)**: \`new BouncerClient({ origin: "https://myapp.com" })\` without \`originKey\`; loopback (\`createAuthorizationUrl({ redirectUri: "http://127.0.0.1:<port>/callback" })\`) or device flow (\`startDeviceLogin\` + \`pollDeviceLogin\`).
8. **Management API (optional)**: SDK methods (\`createOrg\`, \`listOrgMembers\`, ...) get and cache the app token automatically; pass \`{ actSub: user.sub }\` to act for a user.

## Full Self-Contained Reference

- [Full Guide (${base}/llms-full.txt)](${base}/llms-full.txt): Copy-pasteable TypeScript code for web apps, CLIs and the management API, plus the raw protocol (\`bouncer.json\` format, policy sealing, client assertions, token requests, ID token verification) for other languages.

## Branch Guides (HTML Docs)

- [Quickstart](${base}/docs): Origin key, \`bouncer.json\`, policy fields, key rotation.
- [TypeScript SDK](${base}/docs/typescript): \`@bouncer/client\` options, methods and helpers.
- [CLIs & Native Apps](${base}/docs/cli): Loopback and device login as a public client of the web app.
- [Management API & Organizations](${base}/docs/orgs): App token, \`Bouncer-Act-Sub\`, orgs, memberships, custom \`org-*\` roles, invitations, errors.
- [Raw Protocol](${base}/docs/oidc): Implementing Bouncer in another language without an SDK.

## Protocol Endpoints

- Discovery: \`GET ${base}/.well-known/openid-configuration\`
- JWKS (ML-DSA-65 \`use: "sig"\` keys and the ML-KEM-768 \`use: "enc"\` policy key, JOSE \`kty: "AKP"\`): \`GET ${base}/.well-known/jwks.json\`
- Authorize (PKCE S256 required): \`GET ${base}/oauth/authorize\`
- Token (authorization_code, refresh_token, client_credentials, device_code): \`POST ${base}/oauth/token\`
- Device Authorization: \`POST ${base}/oauth/device_authorization\`
- Device Verification UI: \`${base}/device\`
- Temporary Account PoW Challenge: \`POST ${base}/oauth/temporary/challenge\`
- Temporary Account Provisioning: \`POST ${base}/oauth/temporary\`
- Temporary Account Claim UI: \`${base}/claim?token=...\`
- Private app registration: \`POST ${base}/oauth/private-app\` (client assertion carrying \`bouncer_json\`)
- UserInfo: \`GET ${base}/oauth/userinfo\`
- Token Introspection (RFC 7662, for resource servers): \`POST ${base}/oauth/introspect\`
- Revocation: \`POST ${base}/oauth/revoke\`
- End Session / Logout: \`GET / POST ${base}/oauth/logout\`
- Management API (\`Authorization: Bearer bapp_...\`): \`${base}/api/v1/orgs\` (\`/:orgId\`, \`/members\`, \`/roles\`, \`/invitations\`, \`/clients\`), \`${base}/api/v1/clients\`
- Invitation Accept UI: \`${base}/invite?token=...\`
- Each public app: \`GET https://<origin>/.well-known/bouncer.json\` (served by the app, fetched and cached by Bouncer)

## Core Invariants

- \`client_id\` is an exact https origin, or a private app's \`urn:bouncer:private:...\` derived from its origin and key; there is no client secret. The origin key's seed is the app's only secret.
- Bouncer reads an app's policy only from that app's own \`bouncer.json\`, cached for its \`Cache-Control: max-age\` (60-3600 s; the SDKs send 300). Policy changes take effect within that time; no tokens break.
- The policy is sealed to Bouncer's ML-KEM-768 key and bound to the origin; only Bouncer can read it (\`admins\` included).
- Past an invite-only app's waitlist without an admin's approval, only two ways: being one of its \`admins\`, or being on Bouncer's global waitlist bypass (emails and domains the superadmin keeps, for every app). Apps have no allowlist of their own: a policy still carrying the retired \`allowed_domains\` works, and Bouncer ignores the field.
- Web apps sign one client assertion per token request (never per API call). App tokens last 10 minutes and only while the signing key is still published, so removing a key from \`bouncer.json\` revokes its tokens.
- Native clients need \`native_clients: true\`, use the app's origin as \`client_id\`, hold no secret, and receive tokens with \`"client_auth": "none"\`. Their device login can certify the device's public keys (\`device_cert\`, see Device certificates), and can name a \`return_uri\` (one of the policy's \`device_return_uris\`, \`deviceReturnUris\` in the SDK: a custom scheme or a URL on the app's origin) that the approved card on \`/device\` links back to ("Return to <app>", never a redirect).
- \`/oauth/device_authorization\`, \`/oauth/token\`, \`/oauth/revoke\` and the discovery documents answer CORS for any origin, never with credentials (they read no cookies).
- Bouncer never sends user emails to apps: \`sub\` is pairwise per app (\`client_id\`) (\`usr_...\`), member listings return pairwise \`user_sub\` (plus \`username\` / \`name\` exactly as the member's ID tokens carry them, else null), invitation listings return a masked \`invited_hint\`.
- SDK sign-in methods (\`exchangeCode\`, \`refresh\`, \`pollDeviceLogin\`) verify the ML-DSA-65 \`id_token\` (signature, \`iss\`, \`aud\`, \`exp\`) before returning.
- Access tokens are opaque by default (~47-character \`bat_...\` strings, not ~4.6KB ML-DSA JWTs). Resource servers check them with the SDK's \`verifyAccessToken\`, which introspects opaque tokens with the app's own app token, verifies JWTs offline, and enforces the audience and scopes; don't hand-roll this. An app opts out to \`at+jwt\` for its resources with the policy field \`access_token_format: "jwt"\` (\`accessTokenFormat: "jwt"\` in the SDK). ID tokens are always ML-DSA-65 JWTs: verify once at sign-in, never store them in cookies.
- Refresh tokens are single use and rotate on every refresh; \`organization_id\` switches the active org; a session with no org moves into the user's only active org at a refresh (so \`org_id\` can appear mid-session); denying, revoking or deactivating a user fails later refreshes with \`access_denied\`.
- Temporary accounts (\`native_clients: true\` + \`temporary_accounts: true\`): agents solve a SHA-256 PoW challenge (\`/oauth/temporary/challenge\` -> \`/oauth/temporary\`) to get OAuth tokens + a single-use \`/claim?token=...\` URL. With \`orgs: true\`, claiming promotes the exact same \`org_id\` in-place and adds the human as org admin; with \`orgs: false\`, claiming transfers the pairwise \`sub\` to a human with no prior app identity and revokes agent tokens. Temporary tokens always have \`app_role: "member"\`, carry \`temporary: true\` + \`temporary_expires_at\` while unclaimed, and immediately clear \`temporary\` on introspection and refresh once claimed.
`;
}

export function buildLlmsFullTxt(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `${buildLlmsTxt(base)}
---

## Installing \`@bouncer/client\`

\`@bouncer/client\` is served from Bouncer's own npm registry, not npmjs.org:

\`\`\`sh
${npmInstallSnippet(base)}
\`\`\`

## Generating the Origin Key

\`\`\`sh
${TS_GENERATE_KEY}
\`\`\`

Rotation: deploy with a new seed (the \`kid\` changes with it). Bouncer re-fetches \`bouncer.json\` when it sees an unknown \`kid\` (at most once a minute), so the new key works at once; the old key's app tokens and assertions are rejected once Bouncer's cached copy expires. \`keys\` may list up to 10 keys, to overlap old and new while servers roll over.

## TypeScript Web Server (\`BouncerClient\`)

The SDK serves every route Bouncer needs, so the app hand-rolls no sign-in plumbing:

\`\`\`ts
import { BouncerClient } from "@bouncer/client";

const bouncer = new BouncerClient({
  origin: "https://myapp.com",
  originKey: { seed: env.BOUNCER_ORIGIN_SEED },   // bqs_..., the only secret
  name: "My App",                    // optional: shown on Bouncer's sign-in screens
  privacyPolicyUri: "https://myapp.com/privacy", // recommended: linked on Bouncer's consent screens
  waitlist: true,                    // optional: require admin approval
  admins: ["alice@example.com"],     // optional: sealed; only Bouncer can read it
  waitlistMode: "bouncer",           // optional: "bouncer" (hosted queue) or "app" (user.waitlisted: true)
  requestName: true,                 // optional: first & last name (email is still never shared)
  requestUsername: true,             // optional: per-app unique username (preferred_username)
  avatar: { styles: ["critter", "pixel"] }, // optional: generated avatars (user.avatar, picture claim)
  minAge: 18,                        // optional: private DOB check (1-120)
  nativeClients: true,               // optional: allow this app's CLIs (loopback + device login)
  web: {                             // optional: the web layer
    basePath: "/auth",               // default
    refreshAfterSec: 300,            // default: re-check claims with Bouncer every 5 minutes
    deviceLogin: true,               // serve /auth/device/start and /auth/device/poll
    protectedResource: { resource: "https://myapp.com/mcp", scopesSupported: ["mcp:read"] },
  },
});

export default {
  async fetch(request: Request): Promise<Response> {
    // /.well-known/bouncer.json, /.well-known/oauth-protected-resource[/mcp], and under /auth:
    // GET login?return_to=&organization_id=&login_hint=&prompt=login|select_account, GET callback,
    // GET|POST logout, GET session, POST refresh, POST switch-org, POST device/start, POST device/poll
    const handled = await bouncer.handleRequest(request);
    if (handled) return handled;

    if (new URL(request.url).pathname === "/mcp") {
      const auth = await bouncer.verifyBearerRequest(request, { resource: "https://myapp.com/mcp" });
      if (!auth.ok) return auth.response; // 401/403 with an RFC 9728 WWW-Authenticate
      return mcpHandler(request, auth.user);
    }

    // Session cookie (or a token-mode Authorization: Bearer session), refreshed with Bouncer
    // once its claims are refreshAfterSec old
    const { user, setCookie } = await bouncer.getSession(request);
    if (!user) return Response.redirect(new URL("/auth/login?return_to=/", request.url), 302);
    // user => { sub: "usr_...", appRole, isAdmin, role, roles, permissions, waitlisted, orgId?, orgName? }
    // isAdmin follows appRole (app admin); role is the org role whenever orgId is set.
    const response = await app(request, user);
    for (const cookie of setCookie) response.headers.append("Set-Cookie", cookie);
    return response;
  },
};
\`\`\`

How the web layer works:

- Sessions are sealed with AES-256-GCM under keys derived (HKDF-SHA256) from the origin seed, one per purpose, with the origin as AAD and an expiry inside. They hold the refresh token and the verified user, never raw JWTs. Rotating the seed signs everyone out.
- The session cookie is \`__Host-bouncer_session\` (\`__Secure-\` with \`web.cookieDomain\`; unprefixed on a loopback http origin): \`HttpOnly; SameSite=Lax; Secure; Path=/\`. Cookie-authenticated POSTs and sign-out must come from the origin's own pages (\`Origin\`, else \`Sec-Fetch-Site\`).
- Sign-in state lives in a per-sign-in cookie for 10 minutes. A failed sign-in lands on \`return_to\` with \`?bouncer_error=<code>\`. \`return_to\` must be a path on the origin (or an https URL on \`cookieDomain\`).
- Bouncer refusing a refresh (4xx) ends the session and clears the cookie. Bouncer being unreachable keeps the session until its ID token would have expired.
- Sign-out revokes the refresh token server-side, clears the app's cookies, and redirects to \`afterLogoutPath\` without signing out of Bouncer itself.
- Token mode, for clients without cookies (extensions, native apps through your backend): \`POST /auth/device/start\` (optional body \`{ return_uri, device_name }\`) returns \`{ user_code, verification_uri, verification_uri_complete, expires_in, interval, device_token }\` (the device code stays sealed); \`POST /auth/device/poll { device_token, mode: "token" }\` returns \`{ status: "pending", interval, slow_down }\` or \`{ status: "approved", user, session, refresh_at }\`. Send \`Authorization: Bearer <session>\`; before \`refresh_at\`, \`POST /auth/refresh\` with it returns a new one (\`401 { error: "session_ended" }\` once Bouncer refuses). The client side is \`BouncerTokenClient\` from \`@bouncer/client/token\` (fetch-only: \`startDeviceLogin\`, \`pollDeviceLogin\`, \`refresh\`, \`switchOrganization\`, \`getUser\`, \`logout\`). \`web.corsOrigins\` allows extension origins; \`web.cookieSessions: false\` keeps only token mode; \`web.offlineAccess: false\` skips refresh tokens for apps with their own session; \`web.errorPath\` is where failed sign-ins land.
- Only Bouncer's verdicts on the grant (\`invalid_grant\`, \`access_denied\`, \`waitlist_pending\`, consent or login required) end a session; \`getSession\` then returns \`ended: true\`. Each session has a stable \`sessionId\` (kept across refreshes), and \`switchOrganization(request, orgId)\` re-scopes it from server code.

Lower-level calls, for flows the web layer does not cover: \`createAuthorizationUrl\`, \`exchangeCode\` (PKCE + client assertion, verifies the ML-DSA-65 id_token), \`refresh({ refreshToken, organizationId? })\` (single use: keep the new token), \`logout\`, \`pollDeviceLoginOnce\` (\`{ status: "pending", intervalSec, slowDown }\`).

---

## Management API, Organizations, Roles & Permissions

The management API (\`${base}/api/v1\`) accepts only an app token: \`POST /oauth/token\` with \`grant_type=client_credentials\` and the app's client assertion returns \`{ "access_token": "bapp_...", "token_type": "Bearer", "expires_in": 600 }\`. User access tokens are not accepted. The SDKs fetch it, cache it until a minute before expiry, and retry once on 401.

A call runs as the app (full control of its organizations) unless it sends \`Bouncer-Act-Sub: <the user's sub>\`; then it runs with that user's permissions (their organizations, their org roles, and an org they create makes them its admin). Users in the policy's \`admins\` act with app-level rights.

\`\`\`ts
${TS_MANAGEMENT}
\`\`\`

\`\`\`http
${managementRequests(base)}
\`\`\`

Org-scoped permissions (granted to \`admin\` unless your \`roles\` override them): \`org:manage\`, \`org:members:manage\`, \`org:roles:manage\`. Enable organizations with the policy options \`orgs: true\`, \`roles\`, \`defaultRole\`, \`multipleRoles\`; \`refresh({ refreshToken, organizationId })\` switches the active org.

Admin impersonation (\`impersonationSupported: true\`; policy field \`impersonation_supported\`, off when absent): link an admin to \`bouncer.impersonationPath({ sub, organizationId })\` (\`GET /auth/impersonate\`). Bouncer requires a sign-in by emailed link or code from the last 10 minutes and an explicit confirm, then returns the admin acting as the user: \`getSession\` gives \`user\` with \`user.act = { sub: <admin's sub>, appRole: "admin" }\`, \`app_role: "member"\` (\`isAdmin\` false) and the user's exact org claims, plus \`actor\` (the admin). Show a banner and a Stop button (\`POST /auth/impersonate/stop\`), enforce permissions as \`user.sub\`, attribute audit entries to \`user.act.sub\`. At most 60 minutes, re-checked every minute; Bouncer ends it when the admin loses admin, the policy turns it off, or the user leaves the org. Bind writes to \`sessionId\` with \`getSession(request, { expectSessionId })\`. Without \`sub\` the admin picks the user on Bouncer (apps never learn emails), or enters an organization as themselves (\`act.sub === sub\`, org role admin). Users see every impersonation on their Bouncer home page; starts and ends are in the audit log.

Auto domain orgs (\`autoDomainOrgs\`, on by default with \`orgs: true\` in @bouncer/client ≥ 0.9.0; policy field \`auto_domain_orgs\`, off when absent): the first user from a work email domain gets a new organization and is its admin (\`role: "admin"\` in it, never \`app_role\`); later users from the domain join with \`defaultRole\`. Never for consumer mail (gmail.com, outlook.com, ...) or a domain one of the app's orgs already lists in \`domains\`. It is named \`"Team"\` (slug \`team\`) with \`auto_domain_org: true\` and \`domains: []\`: Bouncer never tells the app the domain. Its admin renames it with \`PATCH /api/v1/orgs/:orgId\`. Orgs are joined or created when the user approves a sign-in, on \`/authorize\` and \`/device\` alike; the device flow selects the org like the browser (the only one, or the user's pick on \`/device\`, or \`startDeviceLogin({ organizationId })\`) and CLI tokens carry its \`org_id\`.

Auto-join backfill: when an org starts auto-joining a domain (created or updated with \`domains\` and \`auto_join_domains: true\`, or a new auto domain org), Bouncer adds that domain's existing approved app members in the background (default role; waitlisted users never; existing memberships, \`inactive\` included, untouched). A session signed in before its user had an org gets that org at its next refresh when it is their only one.

### REST endpoints

- \`GET ${base}/api/v1/orgs\`: as the app, all orgs; acting for a user, theirs with membership and permissions.
- \`POST ${base}/api/v1/orgs\`: create (\`{ name, slug?, domains?, auto_join_domains?, metadata?, admin_email? }\`); \`domains\` / \`auto_join_domains\` need the app or an app admin.
- \`GET / PATCH / DELETE ${base}/api/v1/orgs/:orgId\`: read, update (\`org:manage\`), delete (\`org:manage\`).
- \`GET / POST ${base}/api/v1/orgs/:orgId/members\`: list (pairwise \`user_sub\`, \`username\` with \`request_username\`, \`name\` with \`request_name\` once shared, else null) or add/upsert by \`email\` (\`org:members:manage\`).
- \`PATCH / DELETE ${base}/api/v1/orgs/:orgId/members/:memberId\`: update \`role_slug\` / \`role_slugs\` / \`status\` / \`custom_attributes\`, or remove (\`org:members:manage\`).
- \`GET / POST ${base}/api/v1/orgs/:orgId/roles\`: list policy + custom roles, or upsert an \`org-*\` role (\`org:roles:manage\`).
- \`DELETE ${base}/api/v1/orgs/:orgId/roles/:slug\`: delete an \`org-*\` role; members fall back to the default role (\`org:roles:manage\`).
- \`GET / POST ${base}/api/v1/orgs/:orgId/invitations\`, \`DELETE .../invitations/:invitationId\`: list (masked \`invited_hint\`), send, revoke (\`org:members:manage\`).
- \`${base}/api/v1/clients\` and \`/api/v1/orgs/:orgId/clients\`: static OAuth clients (app admin; org-scoped clients need \`org:manage\`).

### Errors

Bodies are \`{ "error": "<code>", "error_description": "..." }\`.

${managementErrorsList()}

---

## TypeScript CLI (native client; loopback & device flow)

\`\`\`ts
${TS_NATIVE_CLIENT}
\`\`\`

---

## Temporary ("burner") accounts for AI agents

With \`nativeClients: true\` and \`temporaryAccounts: true\`, AI agents and CLIs can provision a short-lived temporary account without opening a browser, act immediately with OAuth 2.1 tokens, and print a single-use \`claimUrl\` (\`${base}/claim?token=...\`) for a human to claim later.

\`\`\`ts
${TS_TEMPORARY_ACCOUNTS}
\`\`\`

- \`orgs: true\`: Bouncer provisions a temporary organization (\`org_id\`) with the agent as org admin. Claiming promotes that exact \`org_id\` to permanent and adds the human (new or existing Bouncer user) as active org admin; optionally the human can check "Revoke agent tokens".
- \`orgs: false\`: Bouncer issues opaque-only \`bat_...\` tokens (no \`id_token\`) while unclaimed. Claiming transfers the temporary pairwise \`sub\` to a human with no prior account on the app (refusing if they already have one) and always revokes the agent's tokens.
- Both \`waitlist\` (requiring \`access.allowed === true\`) and \`min_age\` are enforced on \`/claim\`. Unclaimed temporary accounts expire automatically and are garbage-collected by Durable Object alarms.

---

## Device certificates (end-to-end encryption between a user's devices)

At device login a native client can have Bouncer certify its public keys, so the user's devices trust each other's keys offline without trusting the app's backend (which only relays). Use \`BouncerDeviceClient\` from \`@bouncer/client/device\` (Node, browsers, MV3 service workers); talk to Bouncer directly, never through your backend; don't hand-roll the proof or the checks.

\`\`\`ts
${TS_DEVICE_CERTS}
\`\`\`

- \`device_keys\`: a JSON object with \`suite\` (1-64 printable ASCII), \`key_id\` (1-128) and \`sig: { alg: "ML-DSA-65" | "ML-DSA-87", pub }\`; any other member is yours, certified verbatim. Sent as JSON text, parsed strictly (no duplicate names, integers only); hashed as its RFC 8785 canonical form (at most 12 KiB). Fingerprint: the first 10 bytes of SHA-256(canonical) as hex groups (\`3f9a-1c07-b2e4-90dd-5a61\`).
- Only for a native client of an app (\`native_clients: true\`), without \`resource\`, with scope \`openid offline_access\`, plus \`device_proof\` (a JWS by the \`sig\` key, \`typ: "bouncer-device-proof+jwt"\`) and an optional \`device_name\` (1-128 characters).
- The user confirms the fingerprint on Bouncer's approval page. \`/oauth/token\` (device_code and every refresh) returns \`device_cert\`: ML-DSA-65 JWS, \`typ: "bouncer-device-cert+jwt"\`, claims \`iss\`, \`sub\` (pairwise), \`client_id\`, \`device_id\` (\`dev_...\`), \`device_name\`, \`device_keys\`, \`iat\`, \`exp\` (24 h). No \`aud\`: it can never pass as an ID token. The ID and access tokens carry \`device_id\` (provenance only).
- Peers call \`verifyDeviceCert(cert, { clientId, expectedSub })\` with their own \`sub\` (required), re-check before each use, authenticate messages with the certified \`sig\` key (with a nonce or sequence number), and announce new devices. Users list and remove certified devices on Bouncer's home page; removal and \`/oauth/revoke\` stop new certificates.

---

## Raw Protocol (Any Language, No SDK)

All base64url values are unpadded (RFC 4648 §5). Signatures are FIPS 204 ML-DSA-65; the policy is sealed with FIPS 203 ML-KEM-768.

### 1. Origin key

An ML-DSA-65 key pair (from a 32-byte seed). Public key: 1952 bytes. Any \`kid\` (the SDKs use \`pq_\` + the first 12 characters of the base64url SHA-256 of the public key).

### 2. \`/.well-known/bouncer.json\`

\`\`\`http
${WELL_KNOWN_EXAMPLE}
\`\`\`

- \`origin\` must equal the origin the document is fetched from.
- \`keys\`: 1-10 entries; entries with another \`alg\` are ignored.
- \`policy\`: optional; without it the app gets the default policy (everything off, no admins).
- Bouncer fetches with \`redirect: manual\`, needs a 2xx JSON response of at most 64 KiB, and caches it for \`max-age\` clamped to 60-3600 s (300 when absent); failures are cached for 60 s.

### 3. Policy plaintext (version 1)

\`\`\`json
${POLICY_PLAINTEXT_EXAMPLE}
\`\`\`

Only \`v\` is required.

${policyFieldsTable()}

### 4. Sealing the policy

\`\`\`
${sealSteps(base)}
\`\`\`

### 5. Client assertion (RFC 7523)

\`\`\`
${clientAssertionSpec(base)}
\`\`\`

### 6. Authorize and token requests

\`\`\`http
${tokenRequests(base)}
\`\`\`

| Grant | Client authentication |
|---|---|
| \`authorization_code\` | Client assertion + PKCE. Native clients (loopback \`redirect_uri\`): PKCE only. |
| \`refresh_token\` | Client assertion if the original exchange used one. |
| \`client_credentials\` | Client assertion; returns an app token. |
| \`urn:ietf:params:oauth:grant-type:device_code\` | None; native clients only. |

Token response (200 JSON): \`{ "access_token", "token_type": "Bearer", "expires_in", "scope", "id_token": "<ML-DSA-65 JWT>", "refresh_token"? }\`.

### 7. Native clients

\`\`\`http
${nativeClientRequests(base)}
\`\`\`

### 7b. Private apps (origins Bouncer cannot reach)

\`\`\`http
${privateAppRegistrationSpec(base)}
\`\`\`

Two apps on one origin with different keys are different apps (own users, subs, tokens). Users see a private app as unverified. Its tokens' only audience is its \`client_id\` (a \`resource\` URL always means a public app's resource), introspection takes only \`resource=<client_id>\`, and its static clients take no \`allowed_resources\`. The key cannot rotate; Bouncer's superadmin can disable a leaked one.

### 8. ID token verification

1. Header \`alg === "ML-DSA-65"\`; find \`kid\` among the \`use: "sig"\` keys of \`GET ${base}/.well-known/jwks.json\` (\`kty: "AKP"\`, \`pub\`: 1952-byte public key); refetch once on an unknown \`kid\`.
2. Verify the ML-DSA-65 signature (3309 bytes) over ASCII \`header.payload\` with an empty context.
3. \`iss === "${base}"\`, \`aud === <your client_id>\` (your origin, or a private app's URN), \`exp\` in the future (60 s skew).
4. Read \`sub\` (pairwise per app), \`role\`, \`roles\`, \`permissions\`, \`waitlisted\`, \`org_id\` / \`org_name\`, \`client_auth\` (\`"none"\` for native clients), the user's per-app avatar (\`picture\`: an immutable SVG URL; \`avatar\`: \`{ v: 1, style, shape, palette, seed, color }\`, drawn locally by \`renderAvatarSvg\`), and the profile claims the policy requested (\`given_name\`, \`family_name\`, \`name\`, \`preferred_username\`, \`age_verified\`, \`min_age_verified\`).

Nothing else needs checking: the policy reaches Bouncer only from the app itself (its origin, or its own signed registration).

### 9. Access tokens for resource servers (MCP) & introspection

Access tokens are opaque (\`bat_\` + 43 base64url characters) unless the app that owns the resource sets \`access_token_format: "jwt"\` in its policy. Check them with the SDK's \`verifyAccessToken\` (\`BouncerClient.verifyAccessToken\`): it applies every check below. The wire protocol, for languages without an SDK:

\`\`\`
POST ${base}/oauth/introspect
Authorization: Bearer <your app token>
Content-Type: application/x-www-form-urlencoded

token=<access_token>&resource=<your RFC 8707 resource URI, or your origin for tokens issued to you without a resource>
\`\`\`

- The caller is the resource's own app, authenticated by its app token (\`client_credentials\` with its client assertion, cached for 10 minutes), so one signature covers many introspections. Missing or rejected app token: \`401 invalid_client\`.
- Active: \`200 { "active": true, "token_type": "Bearer", "iss", "sub", "aud", "client_id", "client_auth"?, "scope", "exp", "iat", "jti", "actor_type": "user" | "agent", "app_role", "role", "roles", "permissions", "org_id"?, "org_name"?, "waitlisted"?, "given_name"?, "family_name"?, "name"?, "preferred_username"?, "picture"?, "avatar"?, "agent_name"?, "agent_kind"? }\`
- Anything else (unknown, expired, revoked, minted for a different \`resource\`, or a \`resource\` that is not on the caller's own origin): \`200 { "active": false }\`. Missing \`token\` or \`resource\`: \`400 invalid_request\`.
- A token is active only for the exact audience it was minted for (string equality, as for a JWT \`aud\`), only when its grant is bound to the calling app, and only while that app is still its \`client_id\`'s app with a document that still resolves.
- Claims are fixed at mint time (like a JWT): role and org changes apply on the next refresh; names appear only with the consent the grant carried. Decide app-wide admin rights from \`app_role\`.
- Results are served from a globally replicated edge cache. Revocation (\`POST /oauth/revoke\`) takes effect for introspection within about a minute.
- JWT access tokens can also be introspected, but offline JWT verification cannot see revocation.

### 10. UserInfo, Revocation & RP-Initiated Logout

- \`GET ${base}/oauth/userinfo\` with \`Authorization: Bearer <access_token>\` -> \`{ "sub", "app_role", "role", "roles", "permissions", "waitlisted", "org_id"?, "org_name"?, ... }\` (user tokens only; agent tokens are refused)
- \`POST ${base}/oauth/revoke\` with \`token=<access_token or refresh_token>\` -> \`200 OK\`. A revoked access token stops introspecting as active within about a minute.
- \`GET\` or \`POST ${base}/oauth/logout\` (\`end_session_endpoint\`):
  - When \`client_id\` or \`id_token_hint\` is given, revokes any submitted tokens and forgets the account chosen for that app while keeping the user's Bouncer browser sessions signed in. Without either, revokes all Bouncer browser sessions and clears their cookies.
  - \`post_logout_redirect_uri\` must match the origin of \`client_id\` and/or the verified \`aud\` of \`id_token_hint\` (expired hints accepted; if both are given they must agree); otherwise \`400 invalid_request\`.
  - Echoes \`state\` on the redirect (\`302\` for \`GET\`, \`303\` for \`POST\`); works with \`Origin: null\`.
  - Without \`post_logout_redirect_uri\`, browsers go to \`${base}/login?logged_out=1\` and JSON callers get \`200 { "logged_out": true, "session_cleared": boolean, "session_revoked": boolean, "tokens_revoked": number }\`.
`;
}
