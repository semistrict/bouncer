import { parseHostDisplay } from "@/lib/host-display";
import { cn } from "@/lib/utils";

interface HostUrlDisplayProps {
  url: string;
  className?: string;
  testId?: string;
}

/**
 * Renders the full, untruncated URL (protocol + subdomain + PSL registrable domain + port + path)
 * with visual emphasis on the true registrable domain boundary from the Public Suffix List
 * (including shared multi-tenant hosts like `herokuapp.com`, `github.io`, `vercel.app`, etc.).
 */
export function HostUrlDisplay({ url, className, testId }: HostUrlDisplayProps) {
  const info = parseHostDisplay(url);

  return (
    <span
      className={cn("font-mono text-xs leading-relaxed break-all", className)}
      data-testid={testId}
    >
      <span className="text-muted-foreground">{info.protocol}</span>
      {info.subdomainPrefix && (
        <span className="text-foreground/85 font-medium">{info.subdomainPrefix}</span>
      )}
      <span className="text-foreground font-semibold underline decoration-foreground/30 underline-offset-2">
        {info.registrableDomain}
      </span>
      {info.port && <span className="text-foreground font-semibold">{info.port}</span>}
      {info.pathAndQuery && <span className="text-muted-foreground">{info.pathAndQuery}</span>}
    </span>
  );
}
