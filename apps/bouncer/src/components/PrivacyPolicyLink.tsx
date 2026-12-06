import { ExternalLink, FileText } from "lucide-react";
import type { PrivacyPolicyLink as PrivacyPolicyLinkInfo } from "@/lib/client-party";

/**
 * The "Privacy Policy" link of the app a sign-in is for, shown before the user approves. It opens
 * in a new tab without an opener or a referrer, so the policy page can neither steer the consent
 * tab nor read its URL. Where it leads is named when that is not the app's own host, and always
 * for a private app, whose link nobody vouches for.
 */
export function PrivacyPolicyLink({
  link,
  showAppHost = false,
}: {
  link: PrivacyPolicyLinkInfo | null;
  /** Name the app the policy belongs to (when the page is about another party, e.g. its client). */
  showAppHost?: boolean;
}) {
  if (!link) return null;
  return (
    <p
      className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-muted-foreground"
      data-testid="privacy-policy"
    >
      <FileText className="size-3.5 shrink-0" aria-hidden />
      <a
        href={link.url}
        target="_blank"
        rel="noopener noreferrer"
        className="inline-flex items-center gap-0.5 font-semibold text-foreground underline underline-offset-2 hover:text-foreground/70"
        data-testid="privacy-policy-link"
      >
        Privacy Policy
        <ExternalLink className="size-3" aria-hidden />
        <span className="sr-only"> (opens in a new tab)</span>
      </a>
      {showAppHost && (
        <span>
          of <span className="font-mono break-all">{link.appHost}</span>
        </span>
      )}
      {(link.offSite || link.unverified) && (
        <span className="font-mono break-all" data-testid="privacy-policy-host">
          on {link.host}
        </span>
      )}
      {link.unverified && (
        <span
          className="basis-full text-amber-800 dark:text-amber-300"
          data-testid="privacy-policy-unverified"
        >
          Linked by this unverified app: Bouncer has not checked it.
        </span>
      )}
    </p>
  );
}
