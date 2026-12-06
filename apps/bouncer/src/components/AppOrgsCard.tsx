import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw, SearchCheck } from "lucide-react";
import { useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import type { OrgAutoJoinCheck } from "@/lib/org-backfill";
import { checkOrgAutoJoinFn, getAppOrgsFn, requestOrgBackfillFn } from "@/lib/server-fns";
import { formatRelativeTime } from "@/lib/utils";

type AppOrg = Awaited<ReturnType<typeof getAppOrgsFn>>["orgs"][number];

/**
 * App console: the app's organizations, their member counts and auto-join backfill
 * (docs/auto-join-backfill-design.md). Counts only; members are listed by the management API.
 * `viewerId` (the signed-in user) scopes the cached list: what the superadmin sees (an auto domain
 * org's domain) is never shown to the next account in the same tab.
 */
export function AppOrgsCard({ appId, viewerId }: { appId: string; viewerId: string }) {
  const orgsQuery = useQuery({
    queryKey: ["app-orgs", viewerId, appId],
    queryFn: () => getAppOrgsFn({ data: { appId } }),
  });
  const orgs = orgsQuery.data?.orgs ?? [];

  return (
    <Card data-testid="app-orgs-card">
      <CardHeader>
        <CardTitle className="text-base">Organizations ({orgs.length})</CardTitle>
        <CardDescription>
          An organization with auto-join takes in its email domains&apos; app members: at sign-in,
          and, for members who signed in before it did, by a backfill that runs in the background.
        </CardDescription>
      </CardHeader>
      <CardContent className="divide-y">
        {orgsQuery.error && (
          <Alert variant="destructive">
            {orgsQuery.error instanceof Error ? orgsQuery.error.message : "Failed to load"}
          </Alert>
        )}
        {orgsQuery.isSuccess && orgs.length === 0 && (
          <p className="text-sm text-muted-foreground">No organizations yet.</p>
        )}
        {orgs.map((org) => (
          <OrgRow
            key={org.id}
            appId={appId}
            viewerId={viewerId}
            org={org}
            canCheck={orgsQuery.data!.canCheck}
          />
        ))}
      </CardContent>
    </Card>
  );
}

function OrgRow({
  appId,
  viewerId,
  org,
  canCheck,
}: {
  appId: string;
  viewerId: string;
  org: AppOrg;
  canCheck: boolean;
}) {
  const queryClient = useQueryClient();
  const backfillMutation = useMutation({
    mutationFn: () => requestOrgBackfillFn({ data: { appId, orgId: org.id } }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["app-orgs", viewerId, appId] }),
  });
  // The superadmin's check, kept by this row only (never in a shared cache).
  const checkMutation = useMutation({ mutationFn: () => runCheck(appId, org.id) });
  const domains = [...org.domains, ...(org.autoDomain ? [org.autoDomain] : [])];
  const error = backfillMutation.error ?? checkMutation.error;

  return (
    <div className="py-3 space-y-2 text-sm" data-testid={`app-org-${org.id}`}>
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{org.name}</span>
            {org.autoDomainOrg && <Badge variant="secondary">auto domain org</Badge>}
            <Badge variant="outline">{org.autoJoinDomains ? "auto-join" : "no auto-join"}</Badge>
            {org.backfill && (
              <Badge
                variant={org.backfill.failures > 0 ? "destructive" : "warning"}
                data-testid={`app-org-backfill-${org.id}`}
              >
                {org.backfill.failures > 0
                  ? `backfill failing (${org.backfill.failures})`
                  : "backfill pending"}
              </Badge>
            )}
          </div>
          <div className="text-xs font-mono text-muted-foreground break-all">{org.id}</div>
          {domains.length > 0 && (
            <div className="text-xs text-muted-foreground break-all">{domains.join(", ")}</div>
          )}
          <div className="text-xs text-muted-foreground" data-testid={`app-org-members-${org.id}`}>
            {org.memberCount} {org.memberCount === 1 ? "member" : "members"}
            {org.backfill && ` · backfill requested ${formatRelativeTime(org.backfill.requestedAt)}`}
          </div>
        </div>
        {org.autoJoinDomains && (
          <div className="flex gap-2 shrink-0">
            {canCheck && (
              <Button
                variant="outline"
                size="sm"
                disabled={checkMutation.isPending}
                onClick={() => checkMutation.mutate()}
                data-testid={`app-org-check-button-${org.id}`}
              >
                <SearchCheck className="size-3.5" />
                {checkMutation.isPending ? "Checking…" : "Check"}
              </Button>
            )}
            <Button
              variant="outline"
              size="sm"
              onClick={() => backfillMutation.mutate()}
              disabled={backfillMutation.isPending}
              data-testid={`app-org-backfill-button-${org.id}`}
            >
              <RefreshCw className="size-3.5" />
              Add matching members now
            </Button>
          </div>
        )}
      </div>
      {error && <Alert variant="destructive">{error instanceof Error ? error.message : "Failed"}</Alert>}
      {canCheck && checkMutation.data && <CheckResult orgId={org.id} result={checkMutation.data} />}
    </div>
  );
}

/** Totals of a complete check, page by page (each page one server call). */
async function runCheck(appId: string, orgId: string): Promise<OrgAutoJoinCheck> {
  const total: OrgAutoJoinCheck = {
    candidates: 0,
    active: 0,
    kept: 0,
    missing: 0,
    excluded: { not_approved: 0, no_account: 0, email_changed: 0 },
  };
  let after: string | null = null;
  do {
    const page: Awaited<ReturnType<typeof checkOrgAutoJoinFn>> = await checkOrgAutoJoinFn({
      data: { appId, orgId, after },
    });
    total.candidates += page.counts.candidates;
    total.active += page.counts.active;
    total.kept += page.counts.kept;
    total.missing += page.counts.missing;
    for (const reason of Object.keys(total.excluded) as Array<keyof OrgAutoJoinCheck["excluded"]>) {
      total.excluded[reason] += page.counts.excluded[reason];
    }
    after = page.next;
  } while (after !== null);
  return total;
}

function CheckResult({ orgId, result }: { orgId: string; result: OrgAutoJoinCheck }) {
  const excluded = result.excluded;
  return (
    <div className="text-xs rounded border px-2.5 py-1.5" data-testid={`app-org-check-${orgId}`}>
      <span className={result.missing > 0 ? "font-semibold text-red-700 dark:text-red-400" : ""}>
        {result.missing} missing
      </span>
      {` · ${result.candidates} app members at its domains: ${result.active} active, ${result.kept} kept`}
      {` (inactive or pending) · not admitted: ${excluded.not_approved} not approved,`}
      {` ${excluded.no_account} without an account, ${excluded.email_changed} with a changed email`}
    </div>
  );
}
