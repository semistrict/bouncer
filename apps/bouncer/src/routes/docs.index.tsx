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
          <CardTitle className="text-base">How waitlist &amp; admins work without secrets</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm text-muted-foreground leading-relaxed break-words">
          <p>
            1. Your client hashes each email in <code className="font-mono text-foreground">admins</code>{" "}
            with your origin (<code className="font-mono text-foreground break-all">SHA-256(&quot;bouncer:admin:v1:&quot; + origin + &quot;:&quot; + email)</code>)
            so admin emails never appear in plaintext in redirect URLs.
          </p>
          <p>
            2. It encodes <code className="font-mono text-foreground">{`{ v: 1, waitlist, admin_hashes }`}</code>{" "}
            as <code className="font-mono text-foreground">bouncer_policy</code> and sends it on{" "}
            <code className="font-mono text-foreground">/oauth/authorize</code>.
          </p>
          <p>
            3. Bouncer isolates the waitlist bucket to{" "}
            <code className="font-mono text-foreground">(origin, policy_hash)</code>, enforces the
            waitlist, and signs <code className="font-mono text-foreground">policy_hash</code> into
            the Post-Quantum ML-DSA-65 <code className="font-mono text-foreground">id_token</code>.
          </p>
          <p>
            4. <code className="font-mono text-foreground">exchangeCode()</code> automatically
            verifies the ML-DSA-65 signature and confirms{" "}
            <code className="font-mono text-foreground">claims.policy_hash</code> matches your
            client&apos;s exact config. If anyone tampers with the URL,{" "}
            <code className="font-mono text-foreground">exchangeCode()</code> throws immediately.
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
