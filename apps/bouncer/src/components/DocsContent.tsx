import { Link } from "@tanstack/react-router";
import { ArrowRight, Check, Copy, ExternalLink } from "lucide-react";
import { type ReactNode, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { MANAGEMENT_ERRORS, POLICY_FIELDS, TS_SERVER_QUICKSTART } from "@/lib/docs-snippets";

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
      {copied ? <Check className="size-3.5 text-primary" /> : <Copy className="size-3.5" />}
      {copied ? "Copied" : "Copy"}
    </Button>
  );
}

/** Inline code in docs prose. */
export function C({ children }: { children: ReactNode }) {
  return <code className="font-mono text-foreground break-words">{children}</code>;
}

export function CodeBlock({ code }: { code: string }) {
  return (
    <pre className="w-full max-w-full overflow-x-auto rounded-md border-2 border-border bg-muted p-3 sm:p-4 text-[11px] sm:text-xs text-foreground font-mono leading-relaxed">
      <code>{code}</code>
    </pre>
  );
}

export function CodeCard({
  title,
  description,
  code,
}: {
  title: string;
  description?: ReactNode;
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
        <CodeBlock code={code} />
      </CardContent>
    </Card>
  );
}

/** A card of explanatory prose. */
export function ProseCard({
  title,
  description,
  children,
}: {
  title: string;
  description?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle className="text-base">{title}</CardTitle>
        {description && <CardDescription>{description}</CardDescription>}
      </CardHeader>
      <CardContent className="space-y-3 text-sm text-muted-foreground leading-relaxed break-words">
        {children}
      </CardContent>
    </Card>
  );
}

export function DocsPageHeader({
  title,
  badge,
  children,
}: {
  title: string;
  badge?: string;
  children: ReactNode;
}) {
  return (
    <div className="space-y-2">
      {badge && <Badge variant="warning">{badge}</Badge>}
      <h1 className="font-display text-3xl tracking-tight">{title}</h1>
      <div className="text-sm text-muted-foreground leading-relaxed max-w-2xl space-y-2">
        {children}
      </div>
    </div>
  );
}

export interface OptionRow {
  name: string;
  type: string;
  defaultValue?: string;
  required?: boolean;
  /** Another name for the same thing (e.g. the SDK option for a policy JSON field). */
  alias?: string;
  description: string;
}

export function OptionList({
  title,
  description,
  rows,
}: {
  title: string;
  description?: ReactNode;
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
              {row.alias && (
                <code className="font-mono text-[11px] text-muted-foreground break-all">
                  ({row.alias})
                </code>
              )}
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

/** The policy fields an app seals into `/.well-known/bouncer.json`. */
export function PolicyFieldList({ title, description }: { title: string; description?: ReactNode }) {
  return (
    <OptionList
      title={title}
      description={description}
      rows={POLICY_FIELDS.map((f) => ({
        name: f.field,
        alias: f.option === f.field ? undefined : f.option,
        type: f.type,
        defaultValue: f.defaultValue,
        description: f.description,
      }))}
    />
  );
}

export function ManagementErrorList() {
  return (
    <OptionList
      title="Management API errors"
      description={
        <>
          Bodies are <C>{`{ "error": "<code>", "error_description": "..." }`}</C>.
        </>
      }
      rows={MANAGEMENT_ERRORS.map((e) => ({
        name: e.code,
        type: e.status,
        description: e.description,
      }))}
    />
  );
}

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
        No app registration and no client secret: your app is its https origin. It publishes its
        post-quantum public key and an encrypted policy at{" "}
        <code className="font-mono font-semibold text-foreground">/.well-known/bouncer.json</code>.
        Users get a private, app-specific ID; apps never see their email.
      </p>

      <div className="grid gap-4 sm:grid-cols-3 pt-1">
        <div className="rounded-lg bg-card p-4 brutal-card space-y-1.5">
          <div className="font-display text-sm">Your origin is your identity</div>
          <p className="text-xs text-muted-foreground leading-relaxed">
            No dashboard and no API keys. Your app proves it owns its origin with an ML-DSA-65
            signature on each token request.
          </p>
        </div>
        <div className="rounded-lg bg-card p-4 brutal-card space-y-1.5">
          <div className="font-display text-sm">Private policy</div>
          <p className="text-xs text-muted-foreground leading-relaxed">
            <code className="font-mono font-semibold text-foreground">waitlist</code>,{" "}
            <code className="font-mono font-semibold text-foreground">admins</code> and roles are
            sealed to Bouncer&apos;s ML-KEM-768 key, so only Bouncer can read your admins&apos;
            emails.
          </p>
        </div>
        <div className="rounded-lg bg-card p-4 brutal-card space-y-1.5">
          <div className="font-display text-sm">Web &amp; CLIs</div>
          <p className="text-xs text-muted-foreground leading-relaxed">
            Refresh tokens, loopback and device login for your CLIs, in TypeScript, Go, and Rust.
          </p>
        </div>
      </div>

      <CodeCard
        title="TypeScript server quickstart"
        description="exchangeCode() signs the client assertion and verifies the post-quantum ML-DSA-65 id_token for you."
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
          className="inline-flex items-center gap-1 font-mono text-muted-foreground hover:text-foreground underline underline-offset-4 break-all"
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
