import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Trash2 } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { QueryStatus, hasData } from "@/components/QueryStatus";
import { listMyDevicesFn, removeMyDeviceFn } from "@/lib/server-fns";
import { formatRelativeTime } from "@/lib/utils";

/**
 * "Your devices": every device whose end-to-end encryption keys Bouncer certifies for the user
 * (docs/app-protocol.md, "Device certificates"). It is the one view of them an app's relay cannot
 * filter, and Remove works without holding any of the device's tokens.
 */
export function DevicesCard({ userId }: { userId: string }) {
  const queryClient = useQueryClient();
  // Keyed by account: another user signing in on this browser never sees this list.
  const queryKey = ["my-devices", userId];
  const devicesQuery = useQuery({ queryKey, queryFn: () => listMyDevicesFn() });
  const removeMutation = useMutation({
    mutationFn: (d: { appId: string; deviceId: string }) => removeMyDeviceFn({ data: d }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey });
    },
  });
  const devices = devicesQuery.data ?? [];
  if (!hasData(devicesQuery) && devicesQuery.isError) {
    return (
      <Card data-testid="my-devices-error">
        <CardContent className="space-y-3 py-4">
          <Alert variant="destructive">Your certified devices could not be loaded.</Alert>
          <Button variant="outline" size="sm" onClick={() => devicesQuery.refetch()}>
            Try again
          </Button>
        </CardContent>
      </Card>
    );
  }
  // Hidden only once the list is known to be empty, never while it loads.
  if (devicesQuery.isPending) return <QueryStatus query={devicesQuery} what="your devices" testId="my-devices" />;
  if (devices.length === 0 && !devicesQuery.isError) return null;

  return (
    <Card data-testid="my-devices">
      <CardHeader>
        <CardTitle className="text-base flex items-center gap-2">
          <KeyRound className="size-4" />
          Your devices ({devices.length})
        </CardTitle>
        <CardDescription>
          Devices whose end-to-end encryption keys Bouncer vouches for. Remove one you no longer use
          or do not recognize: it gets no new certificate, and other devices stop trusting it within
          24 hours.
        </CardDescription>
      </CardHeader>
      <CardContent className="divide-y">
        {devicesQuery.isError && (
          <div className="mb-3">
            <QueryStatus query={devicesQuery} what="latest list of your devices" testId="my-devices-refresh" />
          </div>
        )}
        {removeMutation.isError && (
          <Alert variant="destructive" className="mb-3" data-testid="my-device-remove-error">
            The device was not removed and can still renew its certificate. Try again.
          </Alert>
        )}
        {devices.map((d) => (
          <div
            key={`${d.appId} ${d.deviceId}`}
            className="flex items-center justify-between gap-4 py-3 first:pt-0 last:pb-0"
            data-testid="my-device"
          >
            <div className="min-w-0 space-y-0.5">
              <div className="flex flex-wrap items-center gap-1.5 text-sm font-medium">
                <span className="break-all">{d.deviceName ?? "Unnamed device"}</span>
                <span className="text-muted-foreground font-normal">in</span>
                <span className="break-all">{d.appName}</span>
                {d.unverifiedApp && <Badge variant="warning">Unverified app</Badge>}
              </div>
              <div className="font-mono text-xs text-foreground" data-testid="my-device-fingerprint">
                {d.fingerprint}
              </div>
              <div className="text-xs text-muted-foreground">
                Added {formatRelativeTime(d.createdAt)} · Last active {formatRelativeTime(d.lastRefreshedAt)}
              </div>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={() => removeMutation.mutate({ appId: d.appId, deviceId: d.deviceId })}
              disabled={removeMutation.isPending}
              data-testid="my-device-remove"
            >
              <Trash2 className="size-3.5" />
              Remove
            </Button>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
