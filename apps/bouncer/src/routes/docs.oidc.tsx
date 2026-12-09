import { useQuery } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import {
  C,
  CodeBlock,
  CodeCard,
  DocsPageHeader,
  OptionList,
  type OptionRow,
  PolicyFieldList,
  ProseCard,
} from "@/components/DocsContent";
import { CopyButton } from "@/components/CopyButton";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  DEFAULT_DOCS_ISSUER,
  POLICY_PLAINTEXT_EXAMPLE,
  WELL_KNOWN_EXAMPLE,
  clientAssertionSpec,
  nativeClientRequests,
  privateAppRegistrationSpec,
  sealSteps,
  tokenRequests,
} from "@/lib/docs-snippets";
import { getMeFn } from "@/lib/server-fns";

export const Route = createFileRoute("/docs/oidc")({
  component: DocsOidcPage,
});

const GRANTS: OptionRow[] = [
  {
    name: "authorization_code",
    type: "client assertion + PKCE",
    description: "Native clients (loopback redirect_uri, native_clients: true): PKCE only.",
  },
  {
    name: "refresh_token",
    type: "client assertion",
    description: "When the original exchange used one; native clients send client_id alone.",
  },
  {
    name: "client_credentials",
    type: "client assertion",
    description: "An app: returns an app token (bapp_..., 10 minutes) for the management API.",
  },
  {
    name: "client_credentials",
    type: "client_secret_basic / client_secret_post",
    description:
      "A static confidential (agent) client registered with client_credentials: returns an agent access token for its allowed_resources.",
  },
  {
    name: "urn:ietf:params:oauth:grant-type:device_code",
    type: "none, or the client's own",
    description:
      "An app's native clients (native_clients: true) send client_id alone; a registered OAuth client authenticates as it does at the token endpoint and is held to its scopes and allowed_resources.",
  },
];

function DocsOidcPage() {
  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });
  const base = meQuery.data?.issuer || DEFAULT_DOCS_ISSUER;

  const endpoints = [
    ["Discovery", `${base}/.well-known/openid-configuration`],
    ["Authorization server metadata (RFC 8414)", `${base}/.well-known/oauth-authorization-server`],
    ["JWKS (ML-DSA-65 sig, ML-KEM-768 enc)", `${base}/.well-known/jwks.json`],
    ["Authorize", `${base}/oauth/authorize`],
    ["Token", `${base}/oauth/token`],
    ["Device Authorization", `${base}/oauth/device_authorization`],
    ["Device Verification UI", `${base}/device`],
    ["Temporary account challenge (AI agents)", `${base}/oauth/temporary/challenge`],
    ["Temporary account", `${base}/oauth/temporary`],
    ["Temporary account claim UI", `${base}/claim`],
    ["UserInfo", `${base}/oauth/userinfo`],
    ["Introspect (RFC 7662, app token)", `${base}/oauth/introspect`],
    ["Revoke", `${base}/oauth/revoke`],
    ["End Session (Logout)", `${base}/oauth/logout`],
    ["Dynamic client registration (RFC 7591)", `${base}/oauth/register`],
    ["Private app registration", `${base}/oauth/private-app`],
    ["Impersonation confirm UI", `${base}/impersonate`],
    ["Management API (app token)", `${base}/api/v1`],
    ["Invitation Accept UI", `${base}/invite?token=...`],
  ];

  return (
    <div className="space-y-6">
      <DocsPageHeader title="Raw Protocol (No SDK)">
        <p>
          Everything a non-SDK integration needs: OpenID Connect 1.0 with PKCE S256, RFC 7523
          client assertions, RFC 8252 loopback and RFC 8628 device login. Signatures are FIPS 204
          ML-DSA-65; the policy is sealed with FIPS 203 ML-KEM-768. All base64url values are
          unpadded.
        </p>
      </DocsPageHeader>

      <Card className="min-w-0">
        <CardHeader>
          <CardTitle className="text-base">Endpoints</CardTitle>
          <CardDescription>Token endpoints answer CORS requests.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2 font-mono text-xs">
          {endpoints.map(([label, url]) => (
            <div
              key={label}
              className="flex items-start justify-between gap-2 rounded-md border-2 border-border bg-muted px-3 py-2"
            >
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="text-muted-foreground text-[11px]">{label}</div>
                <div className="text-foreground break-all">{url}</div>
              </div>
              <div className="shrink-0">
                <CopyButton value={url} />
              </div>
            </div>
          ))}
        </CardContent>
      </Card>

      <ProseCard title="1. Origin key">
        <p>
          Generate a FIPS 204 ML-DSA-65 key pair (from a 32-byte seed) and keep the private key or
          seed secret. The public key is 1952 bytes. Pick any <C>kid</C> (the SDKs use{" "}
          <C>pq_</C> + the first 12 characters of the base64url SHA-256 of the public key).
        </p>
      </ProseCard>

      <CodeCard
        title="2. Serve /.well-known/bouncer.json"
        description={
          <>
            <C>origin</C> must equal the origin it is served from; <C>keys</C> holds 1–10
            ML-DSA-65 keys (other <C>alg</C>s are ignored); without <C>policy</C> the app gets the
            default policy (everything off, no admins). 2xx JSON, at most 64 KiB, no redirect.
            Bouncer caches it for <C>max-age</C> clamped to 60–3600 s (300 without one) and caches
            failures for 60 s.
          </>
        }
        code={WELL_KNOWN_EXAMPLE}
      />

      <CodeCard
        title="3. Policy plaintext (version 1)"
        description='Only "v" is required. Every other field defaults to off / empty / "member" / "bouncer".'
        code={POLICY_PLAINTEXT_EXAMPLE}
      />
      <PolicyFieldList title="Policy fields" />

      <CodeCard
        title="4. Seal the policy to Bouncer"
        description="Binding the client_id into both the key and the AAD means a sealed policy copied to another app (another origin, or a private app on the same origin) does not decrypt."
        code={sealSteps(base)}
      />

      <CodeCard
        title="5. Sign a client assertion"
        description="One per token request, never per API call. Bouncer checks iss = sub = client_id, aud, a lifetime of at most 120 s, and the signature against your published key."
        code={clientAssertionSpec(base)}
      />

      <CodeCard title="6. Sign users in and get tokens" code={tokenRequests(base)} />
      <OptionList title="Client authentication per grant" rows={GRANTS} />

      <CodeCard
        title="6b. Private apps (origins Bouncer cannot reach)"
        description="An app on localhost, a LAN or VPC address or a tailnet name pushes its document instead of publishing it. Its client_id is derived from its origin and key, so two apps on http://localhost:8787 with different keys are different apps; users see it as unverified. Every step above applies with that client_id."
        code={privateAppRegistrationSpec(base)}
      />

      <CodeCard
        title="7. Native clients"
        description={
          <>
            See <Link to="/docs/cli" className="underline">CLIs &amp; native apps</Link>.
          </>
        }
        code={nativeClientRequests(base)}
      />

      <ProseCard title="8. Verify the ID token">
        <ol className="list-decimal pl-5 space-y-1.5">
          <li>
            Header <C>alg</C> is <C>ML-DSA-65</C>; find its <C>kid</C> among the{" "}
            <C>{`"use": "sig"`}</C> keys of <C>{`${base}/.well-known/jwks.json`}</C> (
            <C>{`"kty": "AKP"`}</C>, <C>pub</C> = 1952-byte public key). Refetch the JWKS once on
            an unknown <C>kid</C>.
          </li>
          <li>
            Verify the ML-DSA-65 signature (3309 bytes) over the ASCII <C>header.payload</C> with
            an empty context.
          </li>
          <li>
            <C>{`iss === "${base}"`}</C>, <C>aud</C> is your <C>client_id</C> (your origin, or a
            private app&apos;s URN), <C>exp</C> is in the future (allow 60 s of skew).
          </li>
          <li>
            Read <C>sub</C> (pairwise per app), <C>app_role</C> (decide app-wide admin rights from
            this), <C>role</C>, <C>roles</C>, <C>permissions</C> (org-scoped whenever{" "}
            <C>org_id</C> is set), <C>waitlisted</C>, <C>org_id</C> / <C>org_name</C>,{" "}
            <C>client_auth</C> (<C>{`"none"`}</C> for native clients), the user&apos;s avatar (
            <C>picture</C>, an SVG URL, and <C>avatar</C>, its spec) and the profile claims your
            policy requested. Also present when they apply: <C>act</C> (an admin impersonating{" "}
            <C>sub</C>), <C>temporary</C> / <C>temporary_expires_at</C> (an unclaimed temporary
            account) and <C>device_id</C> (a certified device).
          </li>
        </ol>
        <p>
          There is nothing else to check: Bouncer reads your policy only from your app itself (its
          origin, or its own signed registration), so another site cannot start logins under a
          policy of its own.
        </p>
      </ProseCard>

      <ProseCard
        title="9. Access tokens & introspection (resource servers)"
        description={
          <>
            Access tokens are opaque by default: ~47-character <C>bat_...</C> strings instead of
            ~4.6KB ML-DSA-65 JWTs (temporary accounts can get 12-character Crockford Base32 tokens
            instead, with <C>token_format: &quot;short&quot;</C>; both introspect the same way).
            Check them with the TypeScript SDK&apos;s <C>verifyAccessToken</C>, which does
            everything below; the wire protocol is for other languages.
          </>
        }
      >
        <CodeBlock
          code={`// A resource server (e.g. an MCP server on https://myapp.com) checks an incoming token,
// authenticated with its own app token (client_credentials + client assertion, cached 10 min):
POST ${base}/oauth/introspect
Authorization: Bearer <app token>
Content-Type: application/x-www-form-urlencoded

token=bat_...&resource=https%3A%2F%2Fmyapp.com%2Fmcp

// -> 200 { "active": true, "token_type": "Bearer", "iss": "${base}",
//          "sub": "usr_...", "aud": "https://myapp.com/mcp", "client_id": "...",
//          "client_auth"?: "none", "scope": "mcp:read", "exp": 1767225600,
//          "iat": 1767222000, "jti": "at_...", "actor_type": "user", "app_role": "member",
//          "role": "admin", "roles": ["admin"], "permissions": ["mcp:read"],
//          "org_id"?: "org_...", "org_name"?: "...", "name"?: "..." }
// -> 200 { "active": false }   unknown, expired, revoked, issued for another resource,
//                              or a resource that is not on your own origin
// -> 401 invalid_client         missing or rejected app token`}
        />
        <ul className="list-disc pl-5 space-y-1.5">
          <li>
            <C>resource</C> is your own audience: your RFC 8707 resource URI, or your origin for
            tokens issued to you without a resource. It must be on the origin of the app token, and
            a token is active only for exactly the audience it was minted for.
          </li>
          <li>
            A token stays active only while the app its grant is bound to is still its
            origin&apos;s app and its <C>bouncer.json</C> still resolves.
          </li>
          <li>
            Claims are fixed when the token is minted, like a JWT: role and org changes apply at
            the next refresh, and names appear only with the consent the grant carried. Decide
            app-wide admin rights from <C>app_role</C>.
          </li>
          <li>
            Results are served from a globally replicated edge cache. After{" "}
            <C>POST /oauth/revoke</C>, a token stops introspecting as active within about a minute
            (immediately for <C>/oauth/userinfo</C>). JWT access tokens introspect too, but
            offline JWT verification cannot see revocation.
          </li>
          <li>
            Your policy picks the format of tokens minted for your resources and agents with{" "}
            <C>access_token_format</C> (<C>&quot;jwt&quot;</C> opts out of opaque tokens). Tokens
            without a resource are always opaque. ID tokens are always ML-DSA-65 JWTs: verify them
            once at sign-in and don&apos;t store them in cookies.
          </li>
        </ul>
      </ProseCard>

      <ProseCard
        title="10. RP-Initiated Logout"
        description={
          <>
            Advertised as <C>end_session_endpoint</C> in the discovery document.
          </>
        }
      >
        <CodeBlock
          code={`// 1. Clear your own session and revoke tokens: POST ${base}/oauth/revoke (token=...)
// 2. Optionally send the browser to Bouncer to forget this app's remembered account choice
//    (leaving the user signed in to Bouncer itself; omit client_id/id_token_hint to sign out of Bouncer):
GET ${base}/oauth/logout
  ?client_id=https%3A%2F%2Fmyapp.com
  &post_logout_redirect_uri=https%3A%2F%2Fmyapp.com%2F
  &id_token_hint=<optional id_token>
  &state=<optional state>

// POST works too (form or JSON, optionally with refresh_token / token to revoke),
// including from pages that send Origin: null.`}
        />
        <p>
          <C>post_logout_redirect_uri</C> must have the origin of <C>client_id</C> and/or the
          verified <C>aud</C> of <C>id_token_hint</C> (expired hints are accepted). Without it,
          browsers land on <C>/login?logged_out=1</C> and JSON callers get{" "}
          <C>{`{ "logged_out": true }`}</C>.
        </p>
      </ProseCard>
    </div>
  );
}
