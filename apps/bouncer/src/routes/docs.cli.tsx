import { useQuery } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { C, CodeCard, DocsPageHeader, ProseCard } from "@/components/DocsContent";
import {
  DEFAULT_DOCS_ISSUER,
  TS_DEVICE_CERTS,
  TS_NATIVE_CLIENT,
  TS_TEMPORARY_ACCOUNTS,
  nativeClientRequests,
} from "@/lib/docs-snippets";
import { getMeFn } from "@/lib/server-fns";

export const Route = createFileRoute("/docs/cli")({
  component: DocsCliPage,
});

const ENABLE_SNIPPET = `// In the web app (the one holding the origin key):
const bouncer = new BouncerClient({
  origin: "https://myapp.com",
  originKey: { seed: env.BOUNCER_ORIGIN_SEED },
  nativeClients: true, // sealed into bouncer.json as "native_clients": true
});`;

function DocsCliPage() {
  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });
  const base = meQuery.data?.issuer || DEFAULT_DOCS_ISSUER;

  return (
    <div className="space-y-6">
      <DocsPageHeader title="CLIs & Native Apps">
        <p>
          A CLI or desktop app cannot keep your origin key secret, so it never gets one. It is a{" "}
          <em>public native client</em> of your web app: it uses the app&apos;s https origin as its{" "}
          <C>client_id</C>, proves the login with PKCE or a device code, and ships with nothing
          secret in the binary.
        </p>
      </DocsPageHeader>

      <CodeCard
        title="1. Allow native clients in the web app's policy"
        description="Without native_clients: true, Bouncer rejects loopback redirects and device login for your origin."
        code={ENABLE_SNIPPET}
      />

      <div className="grid gap-4 sm:grid-cols-2">
        <ProseCard title="Loopback redirect (desktop)">
          <p>
            RFC 8252: listen on <C>127.0.0.1</C> on any free port and use{" "}
            <C>http://127.0.0.1:&lt;port&gt;/callback</C> (or <C>localhost</C>) as the redirect.
            The code exchange needs the PKCE verifier and no client assertion.
          </p>
        </ProseCard>
        <ProseCard title="Device code (SSH, headless)">
          <p>
            RFC 8628: print a short code like <C>ABCD-2345</C>, the user enters it at{" "}
            <C>/device</C> on any device, and the CLI polls until approved.
          </p>
          <p>
            <C>startDeviceLogin</C> + <C>pollDeviceLogin</C> in the TypeScript SDK.
          </p>
        </ProseCard>
      </div>

      <CodeCard
        title="2. TypeScript CLI (see examples/cli-ts)"
        code={TS_NATIVE_CLIENT}
      />

      <ProseCard title="Back to a desktop app">
        <p>
          After approving, the <C>/device</C> card tells the user to return to their terminal. A
          desktop app declares where to send them back instead, <C>deviceReturnUris</C> in its
          policy (a custom scheme it registers, like <C>com.example.myapp:/signed-in</C>, or a URL
          on its origin), and names one with <C>startDeviceLogin({"{"} returnUri {"}"})</C>. The
          card then shows a <strong>Return to &lt;app&gt;</strong> link the user clicks; Bouncer
          never redirects, and refuses any <C>return_uri</C> the policy does not declare.
        </p>
      </ProseCard>

      <ProseCard title="Tokens and refresh">
        <p>
          The user signs in to your app: same pairwise <C>sub</C>, same role, waitlist and org
          rules as on the web. ID and access tokens from these flows carry{" "}
          <C>{`"client_auth": "none"`}</C>, so your API can tell them from web-app logins.
        </p>
        <p>
          With <C>offline_access</C> the CLI gets a rotating 30-day refresh token. Refresh tokens
          are single use: store the new one after every refresh. If you later turn{" "}
          <C>native_clients</C> off, these refresh tokens stop working.
        </p>
      </ProseCard>

      <CodeCard
        title="3. Device certificates (end-to-end encryption between devices)"
        description="Bouncer certifies each device's public keys at device login, so the user's devices verify each other's keys offline, without trusting your backend."
        code={TS_DEVICE_CERTS}
      />

      <ProseCard title="What certified devices must do">
        <p>
          The approval page shows the device name and a key fingerprint the user confirms against the
          device in front of them. A certificate binds the user&apos;s pairwise <C>sub</C>, your{" "}
          <C>client_id</C>, a <C>device_id</C> and the keys; it renews on every refresh and expires
          after 24 hours. Users see and remove their certified devices on Bouncer&apos;s home page.
        </p>
        <p>
          Verify every peer certificate with your own <C>sub</C> as <C>expectedSub</C>, re-check it
          before each use, sign handshakes and messages with the certified <C>sig</C> key (with a
          nonce or sequence number against replays), and announce new devices to the user&apos;s
          other devices.
        </p>
      </ProseCard>

      <CodeCard
        title="4. Temporary ('burner') accounts for AI agents"
        description="Opt-in zero-friction provisioning via Proof-of-Work: agents deploy right away and print a single-use /claim URL for a human to claim later."
        code={TS_TEMPORARY_ACCOUNTS}
      />

      <ProseCard title="How claiming works">
        <p>
          With <C>orgs: true</C>, Bouncer creates a temporary organization (<C>org_id</C>) with the
          agent as org admin; when any human claims it at <C>/claim</C>, Bouncer promotes that exact
          same <C>org_id</C> to permanent and adds the human as org admin (zero data migration).
          With <C>orgs: false</C>, claiming transfers the temporary pairwise <C>sub</C> to a human
          who has no prior account on the app and revokes the agent&apos;s tokens.
        </p>
        <p>
          Unclaimed accounts carry <C>temporary: true</C> and <C>temporary_expires_at</C>, are
          never <C>app_role: &quot;admin&quot;</C>, and expire automatically if unclaimed.
        </p>
      </ProseCard>

      <CodeCard
        title="On the wire"
        description="For CLIs written without an SDK."
        code={nativeClientRequests(base)}
      />
    </div>
  );
}
