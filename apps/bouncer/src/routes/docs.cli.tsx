import { createFileRoute } from "@tanstack/react-router";
import { CodeCard } from "@/components/DocsContent";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export const Route = createFileRoute("/docs/cli")({
  component: DocsCliPage,
});

const TS_CLI_SNIPPET = `import { createServer } from "node:http";
import { BouncerClient } from "@bouncer/client";

// Option A: Localhost loopback (opens browser on desktop, ephemeral port)
const bouncer = new BouncerClient({
  origin: "http://127.0.0.1",
  offlineAccess: true,
  waitlist: true,
  admins: ["alice@example.com"],
});

const server = createServer();
await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
const port = (server.address() as { port: number }).port;
const redirectUri = \`http://127.0.0.1:\${port}/callback\`;

const { url, state, codeVerifier } = await bouncer.createAuthorizationUrl({ redirectUri });
console.log("Open in browser:", url);

// Option B: Headless / SSH Device Code Flow (works with any origin!)
const deviceClient = new BouncerClient({
  origin: "https://mycli.example.com",
  offlineAccess: true,
});
const device = await deviceClient.startDeviceLogin();
console.log(\`Visit \${device.verification_uri} and enter code: \${device.user_code}\`);
const auth = await deviceClient.pollDeviceLogin({ deviceCode: device.device_code });
console.log("Signed in:", auth.user.sub, "role:", auth.user.role);`;

function DocsCliPage() {
  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <h1 className="font-display text-3xl tracking-tight">CLI &amp; Refresh Tokens</h1>
        <p className="text-sm text-muted-foreground leading-relaxed">
          Bouncer supports both desktop browser loopback (RFC 8252) and headless Device Code Flow
          (RFC 8628), plus rotating 30-day refresh tokens via{" "}
          <code className="font-mono font-semibold text-foreground">offline_access</code>.
        </p>
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">1. Localhost Loopback (Desktop)</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground leading-relaxed space-y-2">
            <p>
              Use <code className="font-mono text-foreground">origin: &quot;http://127.0.0.1&quot;</code>{" "}
              (or <code className="font-mono text-foreground">&quot;http://localhost&quot;</code>)
              with any ephemeral port callback like{" "}
              <code className="font-mono text-foreground">http://127.0.0.1:54321/callback</code>.
            </p>
            <p>PKCE S256 and policy commitment verification work identically to web apps.</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">2. Device Code Flow (SSH / Headless)</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground leading-relaxed space-y-2">
            <p>
              Works with any origin (e.g.{" "}
              <code className="font-mono text-foreground">https://mycli.example.com</code>). Prints
              a short code like <code className="font-mono text-foreground">ABCD-1234</code> for{" "}
              <code className="font-mono text-foreground">/device</code> and polls until approved.
            </p>
            <p>Full waitlist + hashed admin policy enforcement is supported here too.</p>
          </CardContent>
        </Card>
      </div>

      <CodeCard
        title="TypeScript CLI example (see examples/cli-ts)"
        description="Supports --device for headless/SSH terminals or default loopback browser login."
        code={TS_CLI_SNIPPET}
      />
    </div>
  );
}
