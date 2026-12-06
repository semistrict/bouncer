import type { UseQueryResult } from "@tanstack/react-query";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

/**
 * Whether `query` has data to show: once loaded, a failed refetch keeps it (QueryStatus shows the
 * error beside it). Only then may a list show its rows, count or empty state.
 */
export function hasData(query: Pick<UseQueryResult, "data">): boolean {
  return query.data !== undefined;
}

/** A list's count for its title: "…" until `query` has data, so a loading list never reads as empty. */
export function countOf(query: Pick<UseQueryResult, "data">, count: number): string {
  return hasData(query) ? String(count) : "…";
}

/**
 * A list's status line: loading until it first has data, and any failed load (first or refetch)
 * with a retry. Renders nothing otherwise; the caller shows rows or its empty state only while
 * `hasData(query)`.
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
