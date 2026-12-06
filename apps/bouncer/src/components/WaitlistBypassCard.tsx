import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AtSign, Globe, Plus, Trash2 } from "lucide-react";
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
import { Input } from "@/components/ui/input";
import { QueryStatus, countOf, hasData } from "@/components/QueryStatus";
import {
  addWaitlistBypassFn,
  listWaitlistBypassFn,
  removeWaitlistBypassFn,
} from "@/lib/server-fns";
import { formatRelativeTime } from "@/lib/utils";
import { waitlistBypassKind } from "@/lib/waitlist-bypass-core";

export const WAITLIST_BYPASS_QUERY_KEY = ["waitlist-bypass"];

/** Superadmin console: emails and domains that skip the waitlist of every app. */
export function WaitlistBypassCard() {
  const queryClient = useQueryClient();
  const [entry, setEntry] = useState("");
  const [note, setNote] = useState("");

  const listQuery = useQuery({ queryKey: WAITLIST_BYPASS_QUERY_KEY, queryFn: () => listWaitlistBypassFn() });
  const entries = listQuery.data?.entries ?? [];

  const onListChanged = async (data: Awaited<ReturnType<typeof listWaitlistBypassFn>>) => {
    // A list fetch still in flight read the list before this change: it must not land after it.
    await queryClient.cancelQueries({ queryKey: WAITLIST_BYPASS_QUERY_KEY });
    queryClient.setQueryData(WAITLIST_BYPASS_QUERY_KEY, data);
    // Edits can overlap and answer out of order: the list each returns may already be stale, so
    // the server's current list has the last word.
    void queryClient.invalidateQueries({ queryKey: WAITLIST_BYPASS_QUERY_KEY });
  };

  const addMutation = useMutation({
    mutationFn: () => addWaitlistBypassFn({ data: { entry, note: note || undefined } }),
    onSuccess: async (data) => {
      await onListChanged(data);
      setEntry("");
      setNote("");
    },
  });

  const removeMutation = useMutation({
    mutationFn: (value: string) => removeWaitlistBypassFn({ data: { entry: value } }),
    onSuccess: onListChanged,
  });

  return (
    <Card data-testid="waitlist-bypass-card">
      <CardHeader>
        <CardTitle>Global waitlist bypass ({countOf(listQuery, entries.length)})</CardTitle>
        <CardDescription>
          These emails and email domains skip the waitlist of every app on Bouncer, as
          if each app listed them in <code className="font-mono">allowed_domains</code>. An app
          admin&apos;s explicit denial still wins, and removing an entry keeps users it already let
          in.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form
          className="flex flex-col sm:flex-row gap-2.5"
          onSubmit={(e) => {
            e.preventDefault();
            addMutation.mutate();
          }}
        >
          <Input
            placeholder="acme.com or alice@example.com"
            value={entry}
            onChange={(e) => setEntry(e.target.value)}
            data-testid="waitlist-bypass-entry-input"
            required
          />
          <Input
            placeholder="Note (optional)"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            maxLength={200}
            data-testid="waitlist-bypass-note-input"
          />
          <Button
            type="submit"
            disabled={addMutation.isPending}
            data-testid="waitlist-bypass-add-button"
          >
            <Plus className="size-4" />
            {addMutation.isPending ? "Adding…" : "Add"}
          </Button>
        </form>
        {addMutation.error && (
          <Alert variant="destructive" data-testid="waitlist-bypass-error">
            {addMutation.error instanceof Error
              ? addMutation.error.message
              : "Failed to add the entry"}
          </Alert>
        )}

        <QueryStatus query={listQuery} what="waitlist bypass list" testId="waitlist-bypass-list" />
        {hasData(listQuery) && entries.length === 0 ? (
          <p className="text-sm text-muted-foreground" data-testid="waitlist-bypass-empty">
            No entries yet.
          </p>
        ) : (
          <div className="divide-y text-sm">
            {entries.map((e) => {
              const kind = waitlistBypassKind(e.entry);
              return (
                <div
                  key={e.entry}
                  className="py-2.5 flex items-center justify-between gap-2"
                  data-testid={`waitlist-bypass-row-${e.entry}`}
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-2 min-w-0">
                      <Badge variant="outline" className="gap-1 shrink-0">
                        {kind === "domain" ? (
                          <Globe className="size-3" />
                        ) : (
                          <AtSign className="size-3" />
                        )}
                        {kind === "domain" ? "Domain" : "Email"}
                      </Badge>
                      <span className="font-mono text-xs truncate">{e.entry}</span>
                    </div>
                    <div className="text-xs text-muted-foreground truncate">
                      {e.note ? `${e.note} · ` : ""}Added by {e.createdBy}{" "}
                      {formatRelativeTime(e.createdAt)}
                    </div>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => removeMutation.mutate(e.entry)}
                    disabled={removeMutation.isPending}
                    data-testid={`waitlist-bypass-remove-${e.entry}`}
                  >
                    <Trash2 className="size-3.5" />
                    Remove
                  </Button>
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
