/**
 * Code samples and reference tables shared by the HTML docs (`/docs/*`) and the agent-facing
 * text docs (`/llms.txt`, `/llms-full.txt`), so both describe the app protocol
 * (docs/app-protocol.md) identically.
 */

export const DEFAULT_DOCS_ISSUER = "https://bouncer.semistrict.com";

// ---------------------------------------------------------------------------
// Policy (the plaintext an app seals into /.well-known/bouncer.json)
// ---------------------------------------------------------------------------

export interface PolicyField {
  /** JSON field in the policy plaintext. */
  field: string;
  /** The `BouncerClient` option. */
  option: string;
  type: string;
  defaultValue?: string;
  description: string;
}

export const POLICY_FIELDS: PolicyField[] = [
  {
    field: "name",
    option: "name",
    type: "string",
    defaultValue: "hostname",
    description: "Display name on Bouncer's sign-in screens (at most 80 characters).",
  },
  {
    field: "privacy_policy_uri",
    option: "privacyPolicyUri",
    type: "string (URL)",
    description:
      'Recommended: your privacy policy, linked as "Privacy Policy" on the sign-in and device approval screens before the user approves. Any absolute https:// URL (a docs site or legal vendor is fine), or one on your own origin when that is plain http (private and loopback apps); no credentials, at most 2048 characters.',
  },
  {
    field: "waitlist",
    option: "waitlist",
    type: "boolean",
    defaultValue: "false",
    description:
      "New users need approval unless covered by an organization signup rule or Bouncer’s global waitlist bypass. App admins always have access.",
  },
  {
    field: "waitlist_mode",
    option: "waitlistMode",
    type: '"bouncer" | "app"',
    defaultValue: '"bouncer"',
    description:
      '"bouncer" shows Bouncer\'s waitlist page and issues no tokens; "app" returns the queued user to your app with waitlisted: true so you can render your own queue screen.',
  },
  {
    field: "admins",
    option: "admins",
    type: "string[]",
    defaultValue: "[]",
    description:
      "Emails (at most 50) that get role admin, skip the waitlist, and manage it on Bouncer. Private: only Bouncer can decrypt the sealed policy.",
  },
  {
    field: "orgs",
    option: "orgs",
    type: "boolean",
    defaultValue: "false",
    description:
      "Organizations: org picker on sign-in, JIT domain auto-join, and org_id / org_name claims.",
  },
  {
    field: "auto_domain_orgs",
    option: "autoDomainOrgs",
    type: "boolean",
    defaultValue: "SDK: true with orgs; wire: false when absent",
    description:
      'With orgs: each work email domain gets its own organization. Its first user is its admin; coworkers join with the default role. Never for consumer mail (gmail.com, outlook.com, ...). Named "Team" (auto_domain_org: true) until its admin renames it; the domain is never shown to the app. Set false to opt out.',
  },
  {
    field: "default_role",
    option: "defaultRole",
    type: "string",
    defaultValue: '"member"',
    description: "Role given on invitation, domain auto-join, and when a custom role is deleted.",
  },
  {
    field: "multiple_roles",
    option: "multipleRoles",
    type: "boolean",
    defaultValue: "false",
    description: "Allow several roles per org membership (permissions are their union).",
  },
  {
    field: "roles",
    option: "roles",
    type: "Record<string, string[]>",
    defaultValue: "{}",
    description: 'Role → permissions map, e.g. { "editor": ["docs:write"] }.',
  },
  {
    field: "request_name",
    option: "requestName",
    type: "boolean",
    defaultValue: "false",
    description:
      "Ask the user to share a first and last name (given_name, family_name, name). The email is still never shared.",
  },
  {
    field: "request_username",
    option: "requestUsername",
    type: "boolean",
    defaultValue: "false",
    description: "Ask the user to pick a username unique within your app (preferred_username).",
  },
  {
    field: "min_age",
    option: "minAge",
    type: "integer 1–120",
    description:
      "Minimum age. Bouncer asks for the date of birth privately; tokens carry only age_verified and min_age_verified.",
  },
  {
    field: "native_clients",
    option: "nativeClients",
    type: "boolean",
    defaultValue: "false",
    description:
      "Allow public native clients of this origin (CLIs, desktop apps): loopback redirects and device login, with no client secret.",
  },
  {
    field: "device_return_uris",
    option: "deviceReturnUris",
    type: "string[] (≤ 10)",
    description:
      'With native_clients: where a device login may send the user back after they approve it. A login names one as return_uri (returnUri), and the approved card on /device links "Return to <app>" to it. A custom scheme your app registers (com.example.app:/signed-in) or a URL on your own origin.',
  },
  {
    field: "access_token_format",
    option: "accessTokenFormat",
    type: '"opaque" | "jwt"',
    defaultValue: '"opaque"',
    description:
      'Format of access tokens minted for this origin\'s resources (RFC 8707, e.g. an MCP server) and its agents. "opaque": ~47-character bat_ strings that verifyAccessToken introspects with your app token; "jwt": ~4.6KB ML-DSA-65 at+jwt verified offline. Tokens without a resource are always opaque.',
  },
  {
    field: "trusted_clients",
    option: "trustedClients",
    type: "string[] (≤ 20)",
    defaultValue: "[]",
    description:
      "Other public apps (exact https:// origins, or loopback http:// ones while your app is on loopback) whose single sign-in may also approve access to your app: they name you in additional_resources, the user approves both on one card, and they exchange their session for access tokens for you (cross-app delegation). Removing an app stops its exchanges and opaque tokens once Bouncer re-reads your bouncer.json (it caches it for minutes).",
  },
  {
    field: "impersonation_supported",
    option: "impersonationSupported",
    type: "boolean",
    defaultValue: "false",
    description:
      "Let your admins (and Bouncer's administrator) act as your users, or enter your organizations, after confirming on Bouncer with a fresh email sign-in. Tokens carry act and app_role member; each impersonation lasts at most 60 minutes, is in the audit log, and is shown to the user. Off: impossible by every path.",
  },
  {
    field: "temporary_accounts",
    option: "temporaryAccounts",
    type: "boolean",
    defaultValue: "false",
    description:
      "With native_clients: allow AI agents and CLIs to provision short-lived temporary (burner) accounts via Proof-of-Work without a browser login, returning OAuth tokens plus a single-use /claim URL for a human to claim later.",
  },
  {
    field: "temporary_account_ttl_seconds",
    option: "temporaryAccountTtlSec",
    type: "integer 300–86400",
    defaultValue: "3600",
    description:
      "With temporary_accounts: lifetime in seconds before an unclaimed temporary account (and temporary org, when orgs: true) expires and is cleaned up.",
  },
  {
    field: "temporary_token_format",
    option: "temporaryTokenFormat",
    type: '"default" | "short"',
    defaultValue: '"default"',
    description:
      'With temporary_accounts: "short" mints 12-character Crockford Base32 opaque access tokens bounded to the temporary account TTL so pure-curl AI agents never transcribe long tokens.',
  },
  {
    field: "temporary_account_pow",
    option: "temporaryAccountPow",
    type: '"required" | "optional"',
    defaultValue: '"required"',
    description:
      'With temporary_accounts: "optional" accepts single-call POST /oauth/temporary requests without PoW (still requiring PoW on Tor exits via an inline pow_required challenge) and pairs with BouncerClient.provisionTemporaryAccount().',
  },
  {
    field: "avatar",
    option: "avatar",
    type: "{ style?, styles?, palette?, shape? }",
    defaultValue: '{ style: "critter", shape: "circle" }',
    description:
      'How users\' generated avatars look in your app: style "critter" | "pixel" | "bubbles", the styles users may pick from on the consent screen (styles, default [style]), 2–8 distinct #rrggbb palette colors, and the plate shape "circle" | "squircle" | "square" | "none" (transparent). Every user gets one, different in every app.',
  },
  {
    field: "appearance",
    option: "appearance",
    type: "object",
    description:
      'How your sign-in and consent screens look on Bouncer, verified public apps only: style ("brutal" | "clean" | "flat"), radius ("none" | "sm" | "md" | "lg" | "full"), color_scheme / colorScheme ("auto" | "light" | "dark"), background_style / backgroundStyle ("solid" | "gradient" | "mesh"), fonts { display, sans, mono } from an allowlist of Google Fonts, light and dark palettes { background, card, primary, accent, border } as #rrggbb, and icon_url / iconUrl and background_image_url / backgroundImageUrl on your own origin (PNG, JPEG or WebP, proxied and blurred). Bouncer derives text contrast itself and never themes security notices.',
  },
];

export const TS_AVATARS = `// Every user has an avatar, generated for your app alone: two apps can't link it.
// Tune it in the policy: avatar: { styles: ["critter", "pixel"], palette: ["#ff8fab", "#5ccfe6"], shape: "none" }
const { user } = await bouncer.getSession(request);
user?.avatar?.url;   // <img src={user.avatar.url}>: an immutable SVG on Bouncer (the picture claim)
user?.avatar?.color; // its main color, for cursors, pins and name tags

// Or draw it yourself, no request: the same SVG, byte for byte (also @bouncer/client/avatar).
import { renderAvatarSvg } from "@bouncer/client";
const svg = renderAvatarSvg(user.avatar, { size: 32, title: user.username });

// user.avatar is plain JSON: send it with presence or chat messages to show other users.
// Users pick another on Bouncer's consent screen: "Change avatar" = sign in again.`;

export const TS_IMPERSONATION = `// Policy: impersonationSupported: true (admins as usual). Then, on an admin page:
//   <a href={bouncer.impersonationPath({ sub: user.sub, organizationId: user.orgId })}>Act as</a>
// GET /auth/impersonate sends the admin to Bouncer to confirm (fresh email sign-in), and back.
const { user, actor, sessionId, setCookie } = await bouncer.getSession(request);
if (user?.act) {
  // An admin acting as this user: show a banner, enforce permissions as user.sub,
  // attribute audit entries to user.act.sub. actor is the admin's own session user.
  // <form method="post" action="/auth/impersonate/stop"><button>Stop</button></form>
}
// Writes: bind forms to sessionId; a form rendered for the other side is refused.
const sid = form.get("session_id");
const write = await bouncer.getSession(request, { expectSessionId: typeof sid === "string" ? sid : "" });
if (!write.user) return new Response("Forbidden", { status: 403 });`;

// ---------------------------------------------------------------------------
// TypeScript (@bouncer/client)
// ---------------------------------------------------------------------------

export const TS_CROSS_APP_DELEGATION = `// Target app: trust the primary in its policy.
const loopin = new BouncerClient({ origin: "https://loopin.example.com", originKey, trustedClients: ["https://browsish.example.com"] });

// Primary web app: every sign-in also asks the user to approve Loopin (one card, one login).
const bouncer = new BouncerClient({
  origin: "https://browsish.example.com",
  originKey,
  web: { additionalResources: ["https://loopin.example.com"] },
});

// Any request of the signed-in browser (cookie) or token-mode client: a Loopin access token,
// by token exchange of the session's refresh token. The session is not rotated or rewritten.
// Only with the session the request carries now: a rotated one replayed after 30 s revokes the sign-in.
const { accessToken, expiresIn } = await bouncer.exchangeSessionForApp(request, {
  resource: "https://loopin.example.com/mcp",
});
// BouncerError: session_ended, impersonating, or Bouncer's refusal (e.g. invalid_target).

// Native clients: createAuthorizationUrl({ offlineAccess: true, additionalResources }) or
// startDeviceLogin({ additionalResources }), then
const token = await cli.exchangeForApp({ refreshToken, resource: "https://loopin.example.com" });`;

export const TS_GENERATE_KEY = `# Once: generate the app's ML-DSA-65 origin key and keep only its seed, as a secret
node -e 'import("@bouncer/client").then(async (m) => console.log((await m.generateOriginKeyPair()).seed))'
# bqs_...  -> store as BOUNCER_ORIGIN_SEED in your secret store (never commit it)`;

export const TS_SERVE_WELL_KNOWN = `// Serves /.well-known/bouncer.json and the sign-in routes; null for every other request
const handled = await bouncer.handleRequest(request);
if (handled) return handled;`;

export const TS_PRIVATE_APP = `// An app Bouncer cannot reach (localhost, LAN, VPC, tailnet): the same config, its own origin.
const bouncer = new BouncerClient({
  origin: "http://localhost:8787",                   // anything but https:443 is a private app
  // origin: "https://box.tail1234.ts.net", privateApp: true,   // internal name on 443
  // origin: "http://10.0.0.5:8080", insecureHttp: true,         // plain http on a network
  originKey: { seed: env.BOUNCER_ORIGIN_SEED },
  name: "Flamingo",
});
// client_id = urn:bouncer:private:<SHA-256 of origin + public key> (await bouncer.getClientId()).
// The SDK registers the app's document with Bouncer itself: nothing is exposed or tunnelled.`;

export function privateAppRegistrationSpec(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `# A private app pushes its bouncer.json instead of publishing it
client_id = "urn:bouncer:private:" + b64url(SHA-256("bouncer-private-app-v1" || 0x00 || origin || 0x00 || public_key))

POST ${base}/oauth/private-app
Content-Type: application/x-www-form-urlencoded

client_id=urn:bouncer:private:...
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<JWS signed by the document's key>
# payload = { iss: client_id, sub: client_id, aud: "${base}/oauth/private-app", iat, exp, jti,
#             bouncer_json: { origin, keys: [exactly one ML-DSA-65 key], policy: <sealed to client_id> } }

HTTP/1.1 200 OK
{ "client_id": "urn:bouncer:private:...", "origin": "http://localhost:8787" }
# Then use client_id everywhere (authorize, token, device, logout). Its tokens' only audience is client_id.`;
}

export const TS_SERVER_QUICKSTART = `import { BouncerClient } from "@bouncer/client";

const bouncer = new BouncerClient({
  origin: "https://myapp.com",                       // your app = its https origin = client_id
  originKey: { seed: env.BOUNCER_ORIGIN_SEED },      // ML-DSA-65 seed (bqs_...), the only secret
  // Policy: sealed into /.well-known/bouncer.json so only Bouncer can read it
  name: "My App",
  privacyPolicyUri: "https://myapp.com/privacy",    // recommended: linked on Bouncer's consent screens
  waitlist: true,
  admins: ["alice@example.com"],
});

export default {
  async fetch(request: Request): Promise<Response> {
    // /.well-known/bouncer.json, /auth/login, /auth/callback, /auth/logout, /auth/session, ...
    const handled = await bouncer.handleRequest(request);
    if (handled) return handled;

    // The signed-in user from the sealed session cookie, refreshed with Bouncer every 5 minutes
    const { user, setCookie } = await bouncer.getSession(request);
    if (!user) return Response.redirect(new URL("/auth/login?return_to=/", request.url), 302);
    // user -> { sub: "usr_...", appRole: "admin" | "member", isAdmin, role, orgId?, waitlisted, ... }
    // isAdmin = app admin (appRole); role is the org role whenever orgId is set.

    const response = new Response(\`Hello \${user.sub}\`);
    for (const cookie of setCookie) response.headers.append("Set-Cookie", cookie);
    return response;
  },
};`;

export const TS_TOKEN_MODE = `// Clients without cookies (browser extensions, native apps calling your backend):
// enable the device-login proxy and use the sealed session as a bearer token.
const bouncer = new BouncerClient({ origin, originKey, nativeClients: true, web: { deviceLogin: true } });

// Client side:
// POST /auth/device/start                 -> { user_code, verification_uri_complete, interval, device_token }
//   body (optional): { return_uri, device_name }  (return_uri: one of your deviceReturnUris)
// POST /auth/device/poll { device_token, mode: "token" }
//   -> { status: "pending", interval, slow_down } | { status: "approved", user, session, refresh_at }
// Authorization: Bearer <session>         -> your routes (getSession accepts it)
// POST /auth/refresh  (Bearer <session>)  -> { user, session, refresh_at }  (401 session_ended)
// POST /auth/logout   (Bearer <session>)  -> { logged_out: true, logout_url }

// Server side, e.g. a WebSocket that cannot set headers (?session_token=...):
const { user } = await bouncer.getSession(request, { allowQueryToken: true });

// Client side, fetch-only (browser, extension): no hand-rolled calls
import { BouncerTokenClient } from "@bouncer/client/token";
const auth = new BouncerTokenClient({ appOrigin: "https://myapp.com" });
const device = await auth.startDeviceLogin(); // show device.userCode
const session = await auth.pollDeviceLogin({ deviceToken: device.deviceToken, interval: device.interval });
// Authorization: Bearer session.token; auth.refresh(session.token) before session.refreshAt`;

export const TS_LOW_LEVEL_SIGN_IN = `// handleRequest is built from these; use them for a flow it does not cover.
const { url, state, codeVerifier } = await bouncer.createAuthorizationUrl({ redirectUri });
// ...keep state + codeVerifier somewhere only this browser can present, redirect to url, then:
const auth = await bouncer.exchangeCode({ code, codeVerifier, redirectUri }); // PKCE + client assertion
const next = await bouncer.refresh({ refreshToken: auth.refreshToken! });     // single use: keep next
const { url: logoutUrl } = await bouncer.logout({ refreshToken: next.refreshToken });`;

export const TS_MANAGEMENT = `// The SDK gets an app token (client_credentials + client assertion), caches it until a
// minute before it expires, and replaces it once if Bouncer answers 401.

// As the app: full control of your app's organizations
const org = await bouncer.createOrg({ name: "Acme Corp", domains: ["acme.com"], auto_join_domains: true });

// Acting for a signed-in user (Bouncer-Act-Sub): their org roles and permissions apply,
// and an org they create makes them its admin
const mine = await bouncer.listOrgs({ actSub: user.sub });
const invitation = await bouncer.createOrgInvitation(org.id, { email: "bob@partner.com", role_slug: "editor" }, { actSub: user.sub });
if (!invitation.email_sent) share(invitation.accept_invitation_url); // not emailed; it stands

// The raw token, if you call /api/v1 yourself
const appToken = await bouncer.getAppToken(); // "bapp_...", valid 10 minutes`;

export const TS_NATIVE_CLIENT = `import { createServer } from "node:http";
import { BouncerClient } from "@bouncer/client";

// A native client of https://myapp.com: same origin, no originKey, nothing secret in the binary.
// The web app's policy must set nativeClients: true.
const cli = new BouncerClient({ origin: "https://myapp.com", offlineAccess: true });

// A) Desktop: RFC 8252 loopback redirect on any free port
const server = createServer();
await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
const redirectUri = \`http://127.0.0.1:\${(server.address() as { port: number }).port}/callback\`;
const { url, state, codeVerifier } = await cli.createAuthorizationUrl({ redirectUri });
console.log("Open in browser:", url);
// On GET /callback: check state, then
// const auth = await cli.exchangeCode({ code, codeVerifier, redirectUri });

// B) Headless / SSH: RFC 8628 device flow
const device = await cli.startDeviceLogin();
console.log(\`Visit \${device.verification_uri} and enter \${device.user_code}\`);
const auth = await cli.pollDeviceLogin({ deviceCode: device.device_code, intervalSec: device.interval });
console.log(auth.user.sub, auth.claims.client_auth); // client_auth: "none"`;

export const TS_TEMPORARY_ACCOUNTS = `// 1. Web app: opt in via policy (requires nativeClients: true)
const bouncer = new BouncerClient({
  origin: "https://myapp.com",
  originKey: { seed: env.BOUNCER_ORIGIN_SEED },
  orgs: true,
  nativeClients: true,
  temporaryAccounts: true,
  temporaryAccountTtlSec: 3600,     // 300..86400 (default 3600)
  temporaryTokenFormat: "short",    // optional: 12-character tokens an agent can type
  temporaryAccountPow: "optional",  // optional: no proof-of-work (pure curl, provisionTemporaryAccount)
});

// 2. Agent / CLI: provision a temporary account without a browser
import { createTemporaryAccount } from "@bouncer/client/device";

const temp = await createTemporaryAccount({
  clientId: "https://myapp.com",
  workspaceName: "Agent Preview",
  agentName: "My CLI Agent",
});
// Use temp.accessToken right away; show temp.claimUrl to the human to make it permanent:
console.log("Claim this workspace:", temp.claimUrl);
// temp.orgId (when orgs: true) is promoted in-place when claimed — zero data migration.

// 2b. Or from your backend, for an agent calling your own route (needs temporaryAccountPow: "optional"):
const forAgent = await bouncer.provisionTemporaryAccount({ clientIp: agentIp, agentName: "My CLI Agent" });

// 3. Server: verifyBearerRequest / verifyAccessToken works unchanged; claims.temporary is true
// (and user.temporary from claimsToUser) while unclaimed. Tokens issued after the claim omit it;
// a JWT issued before keeps it until it expires, and introspection may answer from its cache
// for about a minute.`;

export const TS_DEVICE_CERTS = `// Device certificates: Bouncer certifies each device's public keys at device login, so the
// user's devices trust each other's keys without trusting your backend. Talk to Bouncer directly
// (never through your backend). The slim entry runs in Node, browsers and MV3 service workers.
import { BouncerDeviceClient, type DeviceKeys, mlDsaDeviceProofSigner } from "@bouncer/client/device";

const bouncer = new BouncerDeviceClient({ clientId: "https://myapp.com" });
const deviceKeys: DeviceKeys = {
  suite: "myapp-v1", key_id: "k_2026-12",
  sig: { alg: "ML-DSA-87", pub: sigPublicKeyB64 },     // Bouncer checks the device holds this key
  kem: { alg: "ML-KEM-1024+P-384", pub: kemPublicKeyB64 }, // yours: certified as-is
};

const start = await bouncer.startDeviceLogin({
  deviceName: "Ada's laptop",
  deviceKeys,
  signDeviceProof: mlDsaDeviceProofSigner("ML-DSA-87", sigSecretKey),
});
console.log(\`Visit \${start.verification_uri}, enter \${start.user_code}, check \${start.device_fingerprint}\`);

// Pass deviceKeys whenever you poll or refresh: the certificate must certify exactly them.
const auth = await bouncer.pollDeviceLogin({ deviceCode: start.device_code, intervalSec: start.interval, deviceKeys });
auth.deviceCert; // hand it to your other devices (it renews on every refresh, lives 24 h)

// On another device: trust a peer's keys only for your own user, re-checked before each use.
const peer = await bouncer.verifyDeviceCert(peerCert, { expectedSub: auth.user.sub });
peer.deviceKeys.kem; peer.deviceId; peer.fingerprint;`;

// ---------------------------------------------------------------------------
// Raw protocol (no SDK)
// ---------------------------------------------------------------------------

export const WELL_KNOWN_EXAMPLE = `GET https://myapp.com/.well-known/bouncer.json
200 OK
Content-Type: application/json
Cache-Control: public, max-age=300

{
  "origin": "https://myapp.com",
  "keys": [
    { "kid": "pq_AbCdEf123456", "alg": "ML-DSA-65", "use": "sig", "public_key": "<base64url, 1952 bytes>" }
  ],
  "policy": {
    "alg": "ML-KEM-768+A256GCM",
    "kid": "<kid of Bouncer's ML-KEM-768 key>",
    "ek": "<base64url ML-KEM-768 ciphertext, 1088 bytes>",
    "iv": "<base64url, 12 bytes>",
    "ct": "<base64url AES-256-GCM ciphertext + 16-byte tag>"
  }
}`;

export const POLICY_PLAINTEXT_EXAMPLE = `{
  "v": 1,
  "name": "My App",
  "privacy_policy_uri": "https://myapp.com/privacy",
  "waitlist": true,
  "waitlist_mode": "bouncer",
  "admins": ["owner@example.com"],
  "orgs": true,
  "default_role": "member",
  "multiple_roles": false,
  "roles": { "editor": ["docs:write"] },
  "request_name": false,
  "request_username": false,
  "min_age": 18,
  "native_clients": true,
  "device_return_uris": ["com.example.myapp:/signed-in"],
  "access_token_format": "opaque",
  "temporary_accounts": true,
  "temporary_account_ttl_seconds": 3600
}`;

export function sealSteps(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `# Bouncer's encryption key: the "use": "enc" entry of GET ${base}/.well-known/jwks.json
{ "kty": "AKP", "alg": "ML-KEM-768", "use": "enc", "kid": "kem_...", "pub": "<base64url, 1184 bytes>" }

# Seal policy JSON P for the app C: its client_id (its origin "https://myapp.com", or a private app's urn:bouncer:private:...):
1. (ek, ss) = ML-KEM-768.Encaps(pub)                                      # FIPS 203
2. key = HKDF-SHA256(ikm = ss, salt = "" (empty), info = "bouncer-policy-v1:" || C, L = 32)
3. iv  = 12 random bytes
   ct  = AES-256-GCM.Seal(key, iv, plaintext = UTF-8(P), aad = UTF-8(C))  # ct includes the tag
4. policy = { "alg": "ML-KEM-768+A256GCM", "kid": <enc key kid>, "ek", "iv", "ct" }  # base64url, no padding

# Re-seal whenever the JWKS "enc" kid changes (Bouncer keeps retired keys, so old seals keep working meanwhile).`;
}

export function clientAssertionSpec(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `# RFC 7523 client assertion: a fresh one per token request, signed with a key from bouncer.json
header  = { "alg": "ML-DSA-65", "typ": "JWT", "kid": "pq_AbCdEf123456" }
payload = {
  "iss": "https://myapp.com",
  "sub": "https://myapp.com",
  "aud": "${base}/oauth/token",
  "iat": <now>,
  "exp": <now + 60>,             # at most 120 s after iat
  "jti": "<random>"
}
client_assertion = b64url(header) + "." + b64url(payload) + "." + b64url(ML-DSA-65.Sign(sk, ascii(b64url(header) + "." + b64url(payload))))
# FIPS 204 ML-DSA-65, empty context, 3309-byte signature`;
}

export function tokenRequests(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `# Every web-app token request carries these three parameters:
client_id=https://myapp.com
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<compact JWS above>

# 1. Authorize (browser redirect; PKCE S256 required)
GET ${base}/oauth/authorize?response_type=code
  &client_id=https://myapp.com
  &redirect_uri=https://myapp.com/auth/callback       # same origin as client_id
  &scope=openid offline_access                        # or just openid
  &state=<random>
  &code_challenge=<b64url(SHA-256(code_verifier))>&code_challenge_method=S256
  [&organization_id=org_...] [&prompt=login|select_account] [&login_hint=...] [&max_age=...]

# 2. Code exchange (application/x-www-form-urlencoded)
POST ${base}/oauth/token
grant_type=authorization_code&code=...&redirect_uri=...&code_verifier=...
  &client_id=...&client_assertion_type=...&client_assertion=...

# 3. Refresh (single-use, rotating; same client authentication as the original exchange)
POST ${base}/oauth/token
grant_type=refresh_token&refresh_token=...[&organization_id=org_...]
  &client_id=...&client_assertion_type=...&client_assertion=...

# 4. App token for the management API
POST ${base}/oauth/token
grant_type=client_credentials&client_id=...&client_assertion_type=...&client_assertion=...
-> { "access_token": "bapp_...", "token_type": "Bearer", "expires_in": 600 }`;
}

export function nativeClientRequests(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `# Native clients (policy native_clients: true): client_id is still the app's https origin,
# there is no client assertion, and tokens carry "client_auth": "none".

# Loopback (RFC 8252): any port on 127.0.0.1 or localhost
GET ${base}/oauth/authorize?response_type=code&client_id=https://myapp.com
  &redirect_uri=http://127.0.0.1:54321/callback&scope=openid offline_access
  &state=...&code_challenge=...&code_challenge_method=S256
POST ${base}/oauth/token
grant_type=authorization_code&code=...&redirect_uri=http://127.0.0.1:54321/callback
  &code_verifier=...&client_id=https://myapp.com

# Device flow (RFC 8628)
POST ${base}/oauth/device_authorization
client_id=https://myapp.com&scope=openid offline_access   # optional: &organization_id=org_...
-> { "device_code", "user_code": "ABCD-2345", "verification_uri": "${base}/device",
     "verification_uri_complete", "expires_in": 600, "interval": 2 }
POST ${base}/oauth/token     # every interval seconds
grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=...&client_id=https://myapp.com
# keep polling on authorization_pending; stop on waitlist_pending, access_denied, expired_token

# Device certificates: add the device's keys (JSON text) and its proof of holding device_keys.sig
POST ${base}/oauth/device_authorization
client_id=https://myapp.com&scope=openid offline_access&device_name=Ada's laptop
# optional: &return_uri=com.example.myapp:/signed-in (one of the policy's device_return_uris)
  &device_keys={"suite":"myapp-v1","key_id":"k_1","sig":{"alg":"ML-DSA-87","pub":"..."},...}
  &device_proof=<JWS typ bouncer-device-proof+jwt: iss client_id, aud ${base}/oauth/device_authorization,
                 iat, exp <= iat+120, jti, device_keys_sha256 = b64url(SHA-256(JCS(device_keys)))>
-> { ..., "device_fingerprint": "3f9a-1c07-b2e4-90dd-5a61" }
# the token response (device_code and every refresh) adds
#   "device_cert": <JWS typ bouncer-device-cert+jwt: iss, sub, client_id, device_id, device_name,
#                   device_keys, iat, exp = iat + 86400>

# Temporary ("burner") accounts (policy native_clients: true and temporary_accounts: true):
POST ${base}/oauth/temporary/challenge
Content-Type: application/json
{ "client_id": "https://myapp.com" }
-> { "challenge", "algorithm": "sha256", "salt", "difficulty", "expires_in": 300 }
# Solve: find solution where SHA-256(salt + ":" + solution) has <difficulty> leading zero bits
POST ${base}/oauth/temporary
Content-Type: application/json
{ "client_id": "https://myapp.com", "challenge": "...", "solution": "...",
  # all optional: "workspace_name": "Agent Preview", "agent_name": "My CLI", "scope": "openid offline_access",
  # "resource": "https://myapp.com/mcp", "token_format": "short", "return_uri": "<one of device_return_uris>"
}
-> { "access_token", "token_type": "Bearer", "expires_in", "scope", "refresh_token"?, "id_token"?,
     "temporary": true, "temporary_expires_at": <unix_s>, "claim_url": "${base}/claim?token=...", "org_id"?: "org_..." }
# The default scope is "openid offline_access": refresh_token comes with offline_access, and
# id_token with openid on an org account (orgs: true, which also returns org_id). An unclaimed
# personal account (orgs: false) never gets an id_token and its access tokens are opaque
# (12-character Crockford Base32 with "token_format": "short", else bat_...).

# Pure curl (policy temporary_account_pow: "optional"): one call, no challenge or solution
curl -s ${base}/oauth/temporary -H 'Content-Type: application/json' \\
  -d '{"client_id":"https://myapp.com","token_format":"short"}'
# From a Tor exit Bouncer still asks for proof-of-work, inline:
-> 400 { "error": "pow_required", "challenge": { "challenge", "algorithm", "salt", "difficulty", "expires_in" } }
#    solve it and resend with "challenge" and "solution"

# App-proxied (also needs temporary_account_pow: "optional"): your backend calls for an agent
POST ${base}/oauth/temporary
Authorization: Bearer bapp_...            # your app token
Bouncer-Client-IP: 203.0.113.7            # the agent's IP, for its rate limit (verified public apps)
{ "workspace_name": "Agent Preview" }      # client_id defaults to the app token's`;
}

export function managementRequests(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `# As the app (full control of its organizations)
GET ${base}/api/v1/orgs
Authorization: Bearer bapp_...

# Acting for one user: their org roles and permissions apply
POST ${base}/api/v1/orgs
Authorization: Bearer bapp_...
Bouncer-Act-Sub: usr_...            # the user's sub as issued to your app
Content-Type: application/json

{ "name": "Acme Corp" }             # the acting user becomes the org's admin

# Errors: { "error": "<code>", "error_description": "..." }`;
}

export const MANAGEMENT_ERRORS: { code: string; status: string; description: string }[] = [
  {
    code: "unauthorized",
    status: "401",
    description:
      "Missing, expired or invalid app token, or the key that signed its assertion is no longer in bouncer.json. Get a new app token (the SDKs retry once).",
  },
  {
    code: "invalid_act_sub",
    status: "403",
    description: "Bouncer-Act-Sub names a sub Bouncer never issued to this app.",
  },
  {
    code: "forbidden",
    status: "403",
    description:
      "The acting user lacks the permission (e.g. org:members:manage), is waitlisted or denied, is an unclaimed temporary account, is under the policy's min_age, or the change needs the app itself or an app admin.",
  },
  { code: "not_found", status: "404", description: "No such org, member, role, invitation or client in this app." },
  { code: "conflict", status: "409", description: "A client with that custom client_id already exists." },
  {
    code: "invalid_client_metadata",
    status: "400",
    description: "A client's grant_types, response_types, scopes or other metadata are invalid.",
  },
  { code: "invalid_redirect_uri", status: "400", description: "A client's redirect_uris are not allowed." },
  {
    code: "invalid_request",
    status: "400",
    description: "Malformed body or parameter (see error_description).",
  },
  {
    code: "invalid_role",
    status: "400",
    description: "Role slug is neither in the policy's roles nor an org custom role.",
  },
  {
    code: "multiple_roles_disabled",
    status: "400",
    description: "More than one role given while the policy has multiple_roles: false.",
  },
  { code: "rate_limit_exceeded", status: "429", description: "Too many requests; honor Retry-After." },
];
