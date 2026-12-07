import { UserCog } from "lucide-react";
import { Alert } from "@/components/ui/alert";

/**
 * Tells a user signing in that the app's admins can act as them (its policy has
 * `impersonation_supported`), and that Bouncer shows them every time.
 */
export function ImpersonationNotice({ appName }: { appName: string }) {
  return (
    <Alert variant="info" className="text-xs" data-testid="impersonation-notice">
      <UserCog className="size-4 shrink-0 mt-0.5 text-muted-foreground" />
      <span className="min-w-0 break-words">
        Admins of <strong className="break-all">{appName}</strong> can sign in as you to help you. Bouncer shows
        you every time on your Bouncer home page.
      </span>
    </Alert>
  );
}
