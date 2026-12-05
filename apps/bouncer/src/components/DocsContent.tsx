import { Link } from "@tanstack/react-router";
import { ArrowRight, Check, Copy, ExternalLink } from "lucide-react";
import { useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

export function CopyCodeButton({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      onClick={() => {
        void navigator.clipboard.writeText(value);
        setCopied(true);
        setTimeout(() => setCopied(false), 1800);
      }}
    >
      {copied ? <Check className="size-3.5 text-emerald-600" /> : <Copy className="size-3.5" />}
      {copied ? "Copied" : "Copy"}
    </Button>
  );
}

export function CodeCard({
  title,
  description,
  code,
}: {
  title: string;
  description?: string;
  code: string;
}) {
  return (
    <Card className="min-w-0 overflow-hidden">
      <CardHeader className="pb-3 flex flex-wrap items-start justify-between gap-2 space-y-0">
        <div className="min-w-0 flex-1">
          <CardTitle className="text-sm">{title}</CardTitle>
          {description && <CardDescription className="text-xs">{description}</CardDescription>}
        </div>
        <div className="shrink-0">
          <CopyCodeButton value={code} />
        </div>
      </CardHeader>
      <CardContent className="min-w-0">
        <pre className="w-full max-w-full overflow-x-auto rounded-md border-2 border-border bg-neutral-950 p-3 sm:p-4 text-[11px] sm:text-xs text-neutral-100 font-mono leading-relaxed">
          <code>{code}</code>
        </pre>
      </CardContent>
    </Card>
  );
}

export interface OptionRow {
  name: string;
  type: string;
  defaultValue?: string;
  required?: boolean;
  description: string;
}

export function OptionList({
  title,
  description,
  rows,
}: {
  title: string;
  description?: string;
  rows: OptionRow[];
}) {
  return (
    <Card className="min-w-0">
      <CardHeader className="pb-3">
        <CardTitle className="text-base font-mono break-words">{title}</CardTitle>
        {description && <CardDescription>{description}</CardDescription>}
      </CardHeader>
      <CardContent className="divide-y">
        {rows.map((row) => (
          <div key={row.name} className="py-3 first:pt-0 last:pb-0 space-y-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <code className="font-mono text-xs font-semibold text-foreground break-all">
                {row.name}
              </code>
              <code className="font-mono text-[11px] text-muted-foreground break-all">
                {row.type}
              </code>
              {row.required && <Badge variant="secondary">required</Badge>}
              {row.defaultValue && (
                <Badge variant="outline" className="font-mono text-[10px]">
                  default: {row.defaultValue}
                </Badge>
              )}
            </div>
            <p className="text-xs text-muted-foreground leading-relaxed">{row.description}</p>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

export const TS_SERVER_QUICKSTART = `import { BouncerClient } from "@bouncer/client";

const bouncer = new BouncerClient({
  origin: "https://myapp.com",
  redirectUri: "https://myapp.com/auth/callback",
  // Optional: enable waitlist & hashed admin emails (no registration required)
  waitlist: true,
  admins: ["alice@example.com"],
});

// 1. Start login (save state & codeVerifier in an HttpOnly cookie):
const { url, state, codeVerifier } = await bouncer.createAuthorizationUrl({
  offlineAccess: true, // optional: also returns a rotating refresh_token
});

// 2. On callback — exchanges code and verifies ML-DSA-65 signature + policy automatically:
const { user, idToken, refreshToken } = await bouncer.exchangeCode({ code, codeVerifier });
// user -> { sub: "usr_...", role: "admin" | "member", isAdmin: boolean }

// 3. On signout — revokes tokens & redirects browser to clear Bouncer's session cookie:
const { url: logoutUrl } = await bouncer.logout({
  refreshToken,
  idTokenHint: idToken,
  postLogoutRedirectUri: "https://myapp.com/",
});`;

export function HomeLandingOverview() {
  return (
    <div className="min-w-0 space-y-6">
      <div className="inline-flex max-w-full flex-wrap items-center gap-x-2 gap-y-0.5 rounded-md bg-highlight text-highlight-foreground brutal-pill px-3 py-1 text-[11px] sm:text-xs font-mono font-bold uppercase">
        OpenID Connect 1.0 · No registration · No secrets
      </div>
      <h1 className="font-display text-3xl sm:text-4xl tracking-tight text-foreground leading-[1.08]">
        Email magic-link login.
      </h1>
      <p className="text-base text-muted-foreground font-medium leading-relaxed max-w-xl">
        Zero app registration and zero client secrets. Pass your origin to get a private,
        app-specific user ID — emails are never shared with apps. Turn on waitlists and admin
        emails right in your client config, enforced with cryptographic commitments.
      </p>

      <div className="grid gap-4 sm:grid-cols-3 pt-1">
        <div className="rounded-lg bg-card p-4 brutal-card space-y-1.5">
          <div className="font-display text-sm">Zero registration</div>
          <p className="text-xs text-muted-foreground leading-relaxed">
            Use your origin URL directly. No dashboard setup, no API keys, no email leakage.
          </p>
        </div>
        <div className="rounded-lg bg-card p-4 brutal-card space-y-1.5">
          <div className="font-display text-sm">Signed waitlist policy</div>
          <p className="text-xs text-muted-foreground leading-relaxed">
            Pass <code className="font-mono font-semibold text-foreground">waitlist</code> and{" "}
            <code className="font-mono font-semibold text-foreground">admins</code>; Bouncer signs
            the policy hash into the token.
          </p>
        </div>
        <div className="rounded-lg bg-card p-4 brutal-card space-y-1.5">
          <div className="font-display text-sm">Web &amp; CLIs</div>
          <p className="text-xs text-muted-foreground leading-relaxed">
            Refresh tokens, localhost loopback, and device code login in TypeScript, Go, and Rust.
          </p>
        </div>
      </div>

      <CodeCard
        title="TypeScript server quickstart"
        description="No registration needed — exchangeCode() verifies the Post-Quantum ML-DSA-65 signature and policy automatically."
        code={TS_SERVER_QUICKSTART}
      />

      <div className="flex flex-wrap items-center gap-3 text-xs">
        <Link to="/docs">
          <Button variant="outline" size="sm">
            Read the docs
            <ArrowRight className="size-3.5" />
          </Button>
        </Link>
        <a
          href="/.well-known/openid-configuration"
          className="inline-flex items-center gap-1 font-mono text-muted-foreground hover:text-foreground underline underline-offset-4"
        >
          /.well-known/openid-configuration
          <ExternalLink className="size-3" />
        </a>
        <a
          href="/.well-known/jwks.json"
          className="inline-flex items-center gap-1 font-mono text-muted-foreground hover:text-foreground underline underline-offset-4"
        >
          /.well-known/jwks.json
          <ExternalLink className="size-3" />
        </a>
      </div>
    </div>
  );
}
