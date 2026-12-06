import type { UseQueryResult } from "@tanstack/react-query";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

/** A list's count for its title: "…" until `query` has loaded, so a loading list never reads as empty. */
export function countOf(query: Pick<UseQueryResult, "isSuccess">, count: number): string {
  return query.isSuccess ? String(count) : "…";
}

/**
 * What a list shows before it has its data: a loading line, or the error with a retry. Renders
 * nothing once `query` has loaded; only then may the caller show its rows or its empty state.
 * `what` names the list in lower case ("organizations").
 */
export function QueryStatus({
  query,
  what,
  testId,
}: {
  query: Pick<UseQueryResult, "isPending" | "isError" | "error" | "refetch">;
  what: string;
  testId: string;
}) {
  if (query.isPending) {
    return (
      <p className="text-sm text-muted-foreground" data-testid={`${testId}-loading`}>
        Loading {what}…
      </p>
    );
  }
  if (query.isError) {
    return (
      <div className="space-y-2" data-testid={`${testId}-error`}>
        <Alert variant="destructive">
          The {what} could not be loaded
          {query.error instanceof Error && query.error.message ? `: ${query.error.message}` : "."}
        </Alert>
        <Button variant="outline" size="sm" onClick={() => void query.refetch()}>
          Try again
        </Button>
      </div>
    );
  }
  return null;
}
