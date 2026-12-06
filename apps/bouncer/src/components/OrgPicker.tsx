import { Building2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import type { PickerOrg } from "@/lib/orgs";

/**
 * The org a sign-in is for, on `/authorize` and `/device`: a picker when the user could sign in to
 * several, a banner when to exactly one, nothing when a request names its org (or there is none).
 */
export function OrgPicker({
  orgs,
  requestedOrgId,
  selected,
  onSelect,
}: {
  orgs: PickerOrg[];
  requestedOrgId: string | null;
  selected: string;
  onSelect: (choice: string) => void;
}) {
  if (requestedOrgId) return null;
  if (orgs.length === 1) {
    const [org] = orgs;
    return (
      <div
        className="rounded-md border-2 border-border bg-card px-3 py-2 flex items-center justify-between gap-2 text-xs"
        data-testid="selected-org-banner"
      >
        <span className="inline-flex items-center gap-1.5 min-w-0">
          <Building2 className="size-3.5 shrink-0" />
          <span className="font-semibold truncate">{org.name}</span>
          <OrgHint org={org} />
        </span>
        <Badge variant="outline" className="font-mono text-[11px] shrink-0">
          {org.roles.join(", ")}
        </Badge>
      </div>
    );
  }
  if (orgs.length === 0) return null;
  return (
    <div className="space-y-2" data-testid="org-picker">
      <div className="text-xs font-semibold text-foreground flex items-center gap-1.5">
        <Building2 className="size-3.5" />
        Choose organization
      </div>
      <div className="space-y-1.5">
        {orgs.map((org) => {
          const active = selected === org.id;
          return (
            <button
              key={org.id}
              type="button"
              onClick={() => onSelect(org.id)}
              data-testid={`org-option-${org.id}`}
              className={`w-full rounded-md border-2 px-3 py-2.5 text-left flex items-center justify-between gap-2 transition-colors ${
                active
                  ? "border-border bg-highlight text-highlight-foreground shadow-[2px_2px_0_0_var(--brutal-shadow)]"
                  : "border-border bg-card hover:bg-muted text-foreground"
              }`}
            >
              <div className="min-w-0">
                <div className="text-sm font-semibold truncate">
                  {org.name} <OrgHint org={org} />
                </div>
                <div className="text-[11px] font-mono opacity-80 truncate">
                  {org.roles.join(", ")}
                </div>
              </div>
              {active && <Badge variant="secondary">Selected</Badge>}
            </button>
          );
        })}
      </div>
    </div>
  );
}

/** What only the signed-in user sees: their own domain, and whether approving joins or creates the org. */
function OrgHint({ org }: { org: PickerOrg }) {
  const text =
    org.kind === "creates"
      ? `new organization for your ${org.ownDomain} address`
      : org.ownDomain
        ? `your ${org.ownDomain} organization`
        : org.kind === "joins"
          ? "joins automatically"
          : null;
  if (!text) return null;
  return (
    <span className="text-[11px] font-normal text-muted-foreground" data-testid="org-hint">
      · {text}
    </span>
  );
}

/** The choice to start with, or to keep: the requested org, the only org, or the current pick if it is still offered. */
export function initialOrgChoice(
  orgs: PickerOrg[],
  requestedOrgId: string | null,
  current: string,
): string {
  if (requestedOrgId) return requestedOrgId;
  if (orgs.some((o) => o.id === current)) return current;
  return orgs[0]?.id ?? "";
}
