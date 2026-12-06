import { Link, createFileRoute } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
import {
  C,
  CodeCard,
  DocsPageHeader,
  PolicyFieldList,
  ProseCard,
} from "@/components/DocsContent";
import { Button } from "@/components/ui/button";
import {
  TS_GENERATE_KEY,
  TS_PRIVATE_APP,
  TS_SERVE_WELL_KNOWN,
  TS_SERVER_QUICKSTART,
} from "@/lib/docs-snippets";

export const Route = createFileRoute("/docs/")({
  component: DocsQuickstartPage,
});

const NEXT_LINKS = [
  { to: "/docs/typescript", label: "TypeScript SDK" },
  { to: "/docs/cli", label: "CLIs & native apps" },
  { to: "/docs/orgs", label: "Management API & orgs" },
  { to: "/docs/oidc", label: "Raw protocol" },
] as const;

function DocsQuickstartPage() {
  return (
    <div className="space-y-6">
      <DocsPageHeader title="Quickstart" badge="No registration · No client secret">
        <p>
          Your app is its https origin (<C>https://myapp.com</C>), which is also its OAuth{" "}
          <C>client_id</C>. Instead of registering, it publishes{" "}
          <C>/.well-known/bouncer.json</C>: its ML-DSA-65 public key and its policy (waitlist,
          admins, roles...) encrypted so that only Bouncer can read it. Users get a stable,
          app-specific ID (<C>usr_...</C>); apps never receive their email.
        </p>
      </DocsPageHeader>

      <CodeCard
        title="1. Generate your origin key"
        description="One ML-DSA-65 key per app. The seed is the private key: keep it in your secret store, like any credential."
        code={TS_GENERATE_KEY}
      />

      <CodeCard
        title="2. Configure the client and sign users in"
        description="The SDK signs one client assertion per token request and verifies every id_token."
        code={TS_SERVER_QUICKSTART}
      />

      <ProseCard
        title="3. Serve /.well-known/bouncer.json"
        description="The SDK builds the document (public key + sealed policy) and re-seals it when Bouncer rotates its encryption key."
      >
        <CodeCard title="TypeScript" code={TS_SERVE_WELL_KNOWN} />
        <p>
          Bouncer must be able to fetch <C>https://&lt;origin&gt;/.well-known/bouncer.json</C>{" "}
          directly (a 2xx JSON response, no redirect, at most 64 KiB). It caches the document for
          its <C>Cache-Control: max-age</C> (clamped to 60–3600 s; the SDK sends 300), so policy
          changes take effect within that time.
        </p>
      </ProseCard>

      <ProseCard
        title="Local, LAN and self-hosted apps"
        description="An app Bouncer cannot reach still signs users in with the hosted Bouncer: no public exposure, no tunnel, no Bouncer of your own."
      >
        <CodeCard title="TypeScript" code={TS_PRIVATE_APP} />
        <p>
          Any origin other than <C>https</C> on port 443 is a <strong className="text-foreground">private app</strong>{" "}
          (set <C>privateApp: true</C> for an internal <C>https</C> name). Nobody can prove they
          control <C>http://localhost:8787</C>, so its <C>client_id</C> is derived from its origin
          and its key, and the SDK registers its document with Bouncer instead of Bouncer fetching
          it. Two apps on one origin with different keys are different apps, with their own users.
        </p>
        <p>
          Users see it as an <strong className="text-foreground">unverified app</strong> at its
          origin. Its tokens&apos; only audience is its <C>client_id</C>, so third-party MCP
          clients cannot target it. Plain <C>http</C> on a network needs{" "}
          <C>insecureHttp: true</C>: prefer <C>https</C> (a tailnet certificate works). The key is
          its identity and cannot rotate; see{" "}
          <Link to="/docs/oidc" className="underline">Raw protocol</Link> for the wire format.
        </p>
      </ProseCard>

      <ProseCard title="How it fits together">
        <p>
          <strong className="text-foreground">Identity.</strong> The <C>keys</C> in your{" "}
          <C>bouncer.json</C> are the only proof of your origin: whoever can serve files there
          speaks for your app, just as they could get a TLS certificate for it.
        </p>
        <p>
          <strong className="text-foreground">Policy.</strong> Your policy is sealed to the
          ML-KEM-768 key in Bouncer&apos;s JWKS and bound to your origin, so it cannot be read by
          anyone else or copied to another site. Admin emails stay private.
        </p>
        <p>
          <strong className="text-foreground">Privacy policy.</strong> Publish one and set{" "}
          <C>privacyPolicyUri</C> (<C>privacy_policy_uri</C>): Bouncer links it as{" "}
          <strong className="text-foreground">Privacy Policy</strong> on the sign-in and device
          approval screens, before the user approves. Any absolute <C>https</C> URL works, on your
          origin, a docs site or a legal vendor; Bouncer names its host when it is not yours.
        </p>
        <p>
          <strong className="text-foreground">Authentication.</strong> Each token request (code
          exchange, refresh, app token) carries an RFC 7523 client assertion signed with your key.
          Nothing is signed per API call.
        </p>
        <p>
          <strong className="text-foreground">CLIs.</strong> A binary cannot hold your key, so
          with <C>native_clients: true</C> it signs in as a public client of your origin (loopback
          redirect or device code). See <Link to="/docs/cli" className="underline">CLIs &amp; native apps</Link>.
        </p>
        <p>
          <strong className="text-foreground">Management API.</strong> The SDK trades a client
          assertion for a short-lived app token and calls <C>/api/v1</C> as the app, or for a user
          via <C>Bouncer-Act-Sub</C>. See{" "}
          <Link to="/docs/orgs" className="underline">Management API &amp; orgs</Link>.
        </p>
      </ProseCard>

      <PolicyFieldList
        title="Policy fields"
        description={
          <>
            Set them as <C>BouncerClient</C> options (names in parentheses). Every field is optional.
          </>
        }
      />

      <ProseCard title="Rotating your origin key">
        <p>
          Generate a new seed and deploy with it. The key ID is derived from the public key, so it
          changes too. When an assertion names a key ID Bouncer has not cached, it re-fetches your{" "}
          <C>bouncer.json</C> (at most once a minute), so the new key works right away.
        </p>
        <p>
          An app token stays valid only while the key that obtained it is still published. Once
          Bouncer&apos;s cached copy expires, tokens and assertions from the old key are rejected;
          the SDKs then fetch a new app token. If a seed leaks, replace it at once.
        </p>
        <p>
          <C>keys</C> may list up to 10 keys. When several servers roll over one by one, publish
          the old and new key side by side until all of them sign with the new one (the SDKs
          publish the key they sign with, so keep that window short or serve the document
          yourself).
        </p>
      </ProseCard>

      <div className="flex flex-wrap gap-2">
        {NEXT_LINKS.map((link) => (
          <Link key={link.to} to={link.to}>
            <Button variant="outline" size="sm">
              {link.label}
              <ArrowRight className="size-3.5" />
            </Button>
          </Link>
        ))}
      </div>
    </div>
  );
}
