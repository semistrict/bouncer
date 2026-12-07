import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, ShieldAlert, User } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { endAppImpersonationsFn, listAppImpersonationsFn } from "@/lib/impersonation-fns";

/**
 * An app's admin impersonations (docs/impersonation-design.md) for its admins and the superadmin:
 * who acted as whom, where and when, with live ones endable at once (the full log of starts and
 * ends is the audit log).
 */
export function ImpersonationsCard({ appId }: { appId: string }) {
  const queryClient = useQueryClient();
  const queryKey = ["app-impersonations", appId];
  const listQuery = useQuery({ queryKey, queryFn: () => listAppImpersonationsFn({ data: { appId } }) });
  const end = useMutation({
    mutationFn: (impersonationId?: string) =>
      endAppImpersonationsFn({ data: { appId, ...(impersonationId ? { impersonationId } : {}) } }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey }),
  });
  const rows = listQuery.data ?? [];
  const live = rows.filter((r) => r.live);

  return (
    <Card data-testid="impersonations-card">
      <CardHeader className="pb-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 space-y-0">
        <div>
          <CardTitle className="text-base flex items-center gap-2">
            <ShieldAlert className="size-4" />
            Impersonations ({live.length} live)
          </CardTitle>
          <CardDescription>
            Admins acting as users of this app, or entering its organizations. Each lasts at most 60 minutes; the
            users see it on their Bouncer home page.
          </CardDescription>
        </div>
        {live.length > 0 && (
          <Button
            variant="destructive"
            size="sm"
            disabled={end.isPending}
            onClick={() => end.mutate(undefined)}
            data-testid="end-all-impersonations"
          >
            End all
          </Button>
        )}
      </CardHeader>
      <CardContent className="divide-y">
        {listQuery.error && <Alert variant="destructive">{listQuery.error.message}</Alert>}
        {end.error && <Alert variant="destructive">{end.error.message}</Alert>}
        {rows.length === 0 && !listQuery.isPending && (
          <p className="text-sm text-muted-foreground py-2">No impersonations yet.</p>
        )}
        {rows.map((r) => (
          <div key={r.id} className="py-2.5 flex items-center justify-between gap-3" data-testid={`impersonation-${r.id}`}>
            <div className="min-w-0 space-y-0.5">
              <div className="text-sm flex items-center gap-1.5 min-w-0">
                {r.kind === "user" ? <User className="size-3.5 shrink-0" /> : <Building2 className="size-3.5 shrink-0" />}
                <span className="font-mono truncate">{r.actorEmail}</span>
                <span className="text-muted-foreground shrink-0">{r.kind === "user" ? "as" : "entered"}</span>
                <span className="font-mono truncate">{r.kind === "user" ? r.subjectEmail : (r.orgName ?? r.orgId)}</span>
                {r.kind === "user" && r.orgId && (
                  <span className="text-muted-foreground truncate">in {r.orgName ?? r.orgId}</span>
                )}
              </div>
              <div className="text-xs text-muted-foreground">
                {new Date(r.startedAt).toLocaleString()}
                {r.endedAt
                  ? ` — ended ${new Date(r.endedAt).toLocaleTimeString()} (${r.endReason})`
                  : r.live
                    ? ` — until ${new Date(r.expiresAt).toLocaleTimeString()}`
                    : " — expired"}
              </div>
            </div>
            {r.live ? (
              <Button
                variant="outline"
                size="sm"
                disabled={end.isPending}
                onClick={() => end.mutate(r.id)}
                data-testid={`end-impersonation-${r.id}`}
              >
                End
              </Button>
            ) : (
              <Badge variant="outline" className="shrink-0">
                Ended
              </Badge>
            )}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
