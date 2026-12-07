import { useQuery } from "@tanstack/react-query";
import { UserCog } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { listMyImpersonationsFn } from "@/lib/impersonation-fns";

/**
 * Every time an admin of an app acted as the signed-in user (docs/impersonation-design.md):
 * which app, when, and whether an app admin or Bouncer's administrator. Hidden while there are none.
 */
export function MyImpersonationsCard({ userId }: { userId: string }) {
  const query = useQuery({ queryKey: ["my-impersonations", userId], queryFn: () => listMyImpersonationsFn() });
  const notices = query.data ?? [];
  if (notices.length === 0) return null;
  return (
    <Card data-testid="my-impersonations-card">
      <CardHeader className="pb-3">
        <CardTitle className="text-base flex items-center gap-2">
          <UserCog className="size-4" />
          Admin access to your account
        </CardTitle>
        <CardDescription>
          Times an app's administrators used the app as you, for example to help with a problem. Contact the app if you
          did not expect one.
        </CardDescription>
      </CardHeader>
      <CardContent className="divide-y">
        {notices.map((n) => (
          <div key={n.id} className="py-2.5 flex items-center justify-between gap-3" data-testid={`my-impersonation-${n.id}`}>
            <div className="min-w-0">
              <div className="text-sm truncate">
                {n.byBouncerAdmin ? "Bouncer's administrator" : "An administrator"} of{" "}
                <span className="font-semibold">{n.appName}</span>
              </div>
              <div className="text-xs text-muted-foreground">
                {new Date(n.startedAt!).toLocaleString()}
                {n.endedAt ? ` — until ${new Date(n.endedAt).toLocaleTimeString()}` : ""}
              </div>
            </div>
            {n.live && (
              <Badge variant="warning" className="shrink-0">
                Now
              </Badge>
            )}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
