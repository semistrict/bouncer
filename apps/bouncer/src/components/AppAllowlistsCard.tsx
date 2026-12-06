import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { listAppAllowlistsFn, listWaitlistBypassFn, moveAppAllowlistFn } from "@/lib/server-fns";
import { QueryStatus, countOf, hasData } from "@/components/QueryStatus";
import { WAITLIST_BYPASS_QUERY_KEY } from "./WaitlistBypassCard";

const QUERY_KEY = ["app-allowlists"];

/**
 * Superadmin console, transitional: apps whose live policy still lists `allowed_domains`, each
 * with a button that adds its domains to the global waitlist bypass before Bouncer stops reading
 * the field (`lib/app-allowlist-migration.ts`).
 */
export function AppAllowlistsCard() {
  const queryClient = useQueryClient();
  const listQuery = useQuery({ queryKey: QUERY_KEY, queryFn: () => listAppAllowlistsFn() });
  // The global list, shared with WaitlistBypassCard, so an entry added there counts here at once.
  const bypassQuery = useQuery({
    queryKey: WAITLIST_BYPASS_QUERY_KEY,
    queryFn: () => listWaitlistBypassFn(),
  });
  const listed = new Set((bypassQuery.data?.entries ?? []).map((e) => e.entry));
  const apps = (listQuery.data?.apps ?? []).map((app) => ({
    ...app,
    missing: app.domains.filter((d) => !listed.has(d)),
  }));
  const unreadable = listQuery.data?.unreadable ?? [];

  const moveMutation = useMutation({
    // Sends the domains on screen: the server adds only those, should the policy have changed.
    mutationFn: (app: { appId: string; domains: string[] }) => moveAppAllowlistFn({ data: app }),
    onSettled: () =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: QUERY_KEY }),
        queryClient.invalidateQueries({ queryKey: WAITLIST_BYPASS_QUERY_KEY }),
      ]),
  });

  return (
    <Card data-testid="app-allowlists-card">
      <CardHeader>
        <CardTitle>App allowlists to move ({countOf(listQuery, apps.length)})</CardTitle>
        <CardDescription>
          These apps&apos; policies still list{" "}
          <code className="font-mono">allowed_domains</code>. Bouncer is retiring that field so
          the global waitlist bypass is the only allowlist. Moving an app&apos;s domains there lets
          their users skip the waitlist of every app, not only that one.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <QueryStatus query={listQuery} what="app policies" testId="app-allowlists-list" />
        <QueryStatus query={bypassQuery} what="global waitlist bypass list" testId="app-allowlists-bypass" />
        {moveMutation.error && (
          <Alert variant="destructive" data-testid="app-allowlists-error">
            {moveMutation.error instanceof Error
              ? moveMutation.error.message
              : "Failed to move the domains"}
          </Alert>
        )}
        {hasData(listQuery) && apps.length === 0 && (
          <p className="text-sm text-muted-foreground">No app lists allowed_domains.</p>
        )}
        {apps.length > 0 && (
          <div className="divide-y text-sm">
            {apps.map((app) => (
              <div
                key={app.appId}
                className="py-2.5 flex items-center justify-between gap-2"
                data-testid={`app-allowlist-row-${app.clientId}`}
              >
                <div className="min-w-0 space-y-0.5">
                  <div className="font-medium truncate">{app.name}</div>
                  {/* Every domain in full: the superadmin approves exactly these. */}
                  <div className="font-mono text-xs text-muted-foreground break-all">
                    {app.domains.join(", ")}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {!hasData(bypassQuery)
                      ? "Checking the global list…"
                      : app.missing.length === 0
                      ? "All on the global list"
                      : `${app.missing.length} of ${app.domains.length} not on the global list`}
                  </div>
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => moveMutation.mutate({ appId: app.appId, domains: app.domains })}
                  disabled={!hasData(bypassQuery) || app.missing.length === 0 || moveMutation.isPending}
                  data-testid={`app-allowlist-move-${app.clientId}`}
                >
                  <ArrowUpRight className="size-3.5" />
                  Add to global list
                </Button>
              </div>
            ))}
          </div>
        )}
        {unreadable.length > 0 && (
          <p className="text-xs text-muted-foreground" data-testid="app-allowlists-unreadable">
            Bouncer could not read the policy of {unreadable.length} app
            {unreadable.length === 1 ? "" : "s"} just now, which may list domains too:{" "}
            {unreadable.map((a) => a.name).join(", ")}.
          </p>
        )}
      </CardContent>
    </Card>
  );
}
