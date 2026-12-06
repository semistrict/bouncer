import { ShieldAlert, ShieldOff } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";

/** What the sign-in pages know about a party (lib/client-party.ts `PartyDisplay`). */
export interface PartyTrust {
  name: string;
  /** The name it gives itself, unlabelled. */
  claimedName: string;
  origin: string | null;
  unverified: boolean;
  fingerprint: string | null;
  unencrypted: boolean;
}

/** The badge of a party Bouncer could not verify (a private app, or a client of one). */
export function UnverifiedBadge({ party, testId }: { party: PartyTrust; testId?: string }) {
  if (!party.unverified) return null;
  return (
    <Badge variant="warning" className="gap-1" data-testid={testId ?? "unverified-badge"}>
      <ShieldAlert className="size-3" />
      Unverified app
      {party.fingerprint && <span className="font-normal opacity-80">· {party.fingerprint}</span>}
    </Badge>
  );
}

function whereItRuns(origin: string): string {
  const host = new URL(origin).hostname;
  if (host === "localhost" || host === "127.0.0.1" || host === "[::1]") return "on this device";
  return "at an address Bouncer cannot reach or check";
}

/**
 * The warning a private app always gets: its name and origin are claims nobody verified, so the
 * user is told what Bouncer knows and what it does not.
 */
export function UnverifiedAppNotice({ party, testId }: { party: PartyTrust; testId?: string }) {
  if (!party.unverified) return null;
  return (
    <Alert variant="warning" className="text-xs" data-testid={testId ?? "unverified-notice"}>
      <ShieldOff className="size-4 shrink-0 mt-0.5" />
      <span className="min-w-0 break-words space-y-1">
        <span className="block">
          <strong>Bouncer can't verify who runs this app.</strong> It calls itself{" "}
          <span className="font-mono">“{party.claimedName}”</span>
          {party.origin && (
            <>
              {" "}and says it runs {whereItRuns(party.origin)}:{" "}
              <span className="font-mono break-all">{party.origin}</span>
            </>
          )}
          . Continue only if you trust it, for example because you started it yourself.
        </span>
        {party.unencrypted && (
          <span className="block" data-testid="unencrypted-notice">
            Its connection is <strong>not encrypted</strong> (plain http on a network).
          </span>
        )}
      </span>
    </Alert>
  );
}
