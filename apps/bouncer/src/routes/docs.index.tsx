import { Link, createFileRoute } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
import { CodeCard, TS_SERVER_QUICKSTART } from "@/components/DocsContent";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export const Route = createFileRoute("/docs/")({
  component: DocsQuickstartPage,
});

function DocsQuickstartPage() {
  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <Badge variant="warning">No registration · No secrets</Badge>
        <h1 className="font-display text-3xl tracking-tight">Quickstart</h1>
        <p className="text-sm text-muted-foreground leading-relaxed max-w-2xl">
          Bouncer only has one mode: origin-based OpenID Connect. You never register an app, never
          manage client secrets, and apps never receive user emails — only a stable, anonymous
          app-specific user ID (<code className="font-mono font-semibold text-foreground">usr_...</code>).
        </p>
      </div>

      <CodeCard
        title="TypeScript server quickstart"
        description="Install @bouncer/client and start authenticating users immediately."
        code={TS_SERVER_QUICKSTART}
      />

      <Card>
        <CardHeader>
          <CardTitle className="text-base">How your config reaches Bouncer</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm text-muted-foreground leading-relaxed break-words">
          <p>
            1. Your client sends its config (<code className="font-mono text-foreground">waitlist</code>,{" "}
            <code className="font-mono text-foreground">admins</code>,{" "}
            <code className="font-mono text-foreground">allowedDomains</code>, roles, ...) in the body of{" "}
            <code className="font-mono text-foreground">POST /oauth/config</code> and gets back an
            opaque <code className="font-mono text-foreground">config_id</code>. Bouncer stores the
            admin emails and domains as sent, so it sees them in plain text; they never appear in
            URLs.
          </p>
          <p>
            2. <code className="font-mono text-foreground">/oauth/authorize</code> and the device flow
            carry only the <code className="font-mono text-foreground">config_id</code>. Bouncer
            enforces that config&apos;s waitlist and roles and signs the{" "}
            <code className="font-mono text-foreground">config_id</code> into the Post-Quantum
            ML-DSA-65 <code className="font-mono text-foreground">id_token</code> (and into RFC 8707
            access tokens).
          </p>
          <p>
            3. <code className="font-mono text-foreground">exchangeCode()</code>,{" "}
            <code className="font-mono text-foreground">refresh()</code> and the device-login methods
            verify the signature and that <code className="font-mono text-foreground">claims.config_id</code>{" "}
            is your client&apos;s own. Anyone can start a login for your origin with a config of their
            own, so that check is what makes <code className="font-mono text-foreground">role</code>{" "}
            and <code className="font-mono text-foreground">admin_hash</code> trustworthy.
          </p>
        </CardContent>
      </Card>

      <div className="flex flex-wrap gap-2">
        <Link to="/docs/orgs">
          <Button variant="outline" size="sm">
            Organizations &amp; RBAC
            <ArrowRight className="size-3.5" />
          </Button>
        </Link>
        <Link to="/docs/typescript">
          <Button variant="outline" size="sm">
            TypeScript SDK Reference
            <ArrowRight className="size-3.5" />
          </Button>
        </Link>
        <Link to="/docs/cli">
          <Button variant="outline" size="sm">
            CLI &amp; Refresh Tokens
            <ArrowRight className="size-3.5" />
          </Button>
        </Link>
        <Link to="/docs/go">
          <Button variant="outline" size="sm">
            Go Client
            <ArrowRight className="size-3.5" />
          </Button>
        </Link>
        <Link to="/docs/rust">
          <Button variant="outline" size="sm">
            Rust Client
            <ArrowRight className="size-3.5" />
          </Button>
        </Link>
      </div>
    </div>
  );
}
