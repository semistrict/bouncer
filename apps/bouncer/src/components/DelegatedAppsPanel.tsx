import { Layers } from "lucide-react";
import type { PrivacyPolicyLink as PrivacyPolicyLinkInfo } from "@/lib/client-party";
import { HostUrlDisplay } from "./HostUrlDisplay";
import { ImpersonationNotice } from "./ImpersonationNotice";
import { PrivacyPolicyLink } from "./PrivacyPolicyLink";
import { Badge } from "./ui/badge";

export interface DelegatedAppSummary {
  name: string;
  origin: string;
  privacyPolicy: PrivacyPolicyLinkInfo | null;
  impersonationSupported: boolean;
  waitlist: boolean;
}

/**
 * Shown on `/device` and `/authorize` when the requesting app asked for `additional_resources`
 * on target app(s) whose sealed policy lists it in `trusted_clients`. Makes the cross-app access
 * unmistakable before the user approves once.
 */
export function DelegatedAppsPanel({
  primaryAppName,
  apps,
}: {
  primaryAppName: string;
  apps: DelegatedAppSummary[];
}) {
  if (apps.length === 0) return null;
  return (
    <div
      className="rounded-md border-2 border-border bg-card px-3 py-2.5 space-y-2 text-xs"
      data-testid="delegated-apps-panel"
    >
      <div className="flex items-center justify-between gap-2 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
        <span className="inline-flex items-center gap-1.5">
          <Layers className="size-3.5" />
          Also allows access to
        </span>
        <Badge variant="success" className="text-[10px] px-1.5 py-0">
          Verified
        </Badge>
      </div>
      <p className="text-[11px] text-muted-foreground leading-snug">
        Approving <span className="font-semibold text-foreground">{primaryAppName}</span> also lets
        it request access tokens for your account on:
      </p>
      <ul className="space-y-2">
        {apps.map((app) => (
          <li
            key={app.origin}
            className="rounded border border-border/70 bg-muted/40 px-2.5 py-2 space-y-1"
            data-testid="delegated-app-item"
          >
            <div className="flex flex-wrap items-center justify-between gap-1.5">
              <span className="font-semibold text-foreground break-words">{app.name}</span>
              {app.waitlist && (
                <Badge variant="warning" className="text-[10px] px-1.5 py-0">
                  Waitlist
                </Badge>
              )}
            </div>
            <HostUrlDisplay url={app.origin} />
            {app.privacyPolicy && <PrivacyPolicyLink link={app.privacyPolicy} showAppHost />}
            {app.impersonationSupported && <ImpersonationNotice appName={app.name} />}
          </li>
        ))}
      </ul>
    </div>
  );
}
