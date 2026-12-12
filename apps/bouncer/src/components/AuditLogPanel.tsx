import { useInfiniteQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { Globe, LogIn, RefreshCw, ScrollText, Search, X } from "lucide-react";
import { useEffect, useState } from "react";
import type { AuditLogCategory, AuditLogCursor, AuditLogRecord } from "@/do";
import {
  GLOBAL_ONLY_APP_FILTER,
  HOT_AUDIT_RETENTION_MONTHS,
  MAX_SHARD_AUDIT_LOGS,
  appSignInMethods,
  browserSignInMethods,
} from "@/lib/audit-core";
import { getAppAuditLogsFn, getGlobalAuditLogsFn } from "@/lib/server-fns";
import { formatRelativeTime } from "@/lib/utils";
import { Alert } from "./ui/alert";
import { Badge, type BadgeProps } from "./ui/badge";
import { Button } from "./ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card";
import { Input } from "./ui/input";

const APP_SIGN_INS_FILTER = "__apps__";

const CATEGORY_LABELS: Record<AuditLogCategory, string> = {
  auth: "Auth",
  session: "Sessions",
  app: "Apps",
  member: "Members",
  oauth: "OAuth",
  client: "Clients",
  org: "Orgs",
  impersonation: "Impersonation",
};

const GLOBAL_CATEGORIES: readonly AuditLogCategory[] = [
  "auth",
  "session",
  "app",
  "member",
  "oauth",
  "client",
  "org",
  "impersonation",
];

const APP_CATEGORIES: readonly AuditLogCategory[] = [
  "app",
  "member",
  "oauth",
  "client",
  "org",
  "impersonation",
];

function actionBadgeVariant(action: string): BadgeProps["variant"] {
  if (
    action.includes("denied") ||
    action.includes("revoked") ||
    action.includes("deleted") ||
    action.includes("removed") ||
    action.includes("failed") ||
    action.includes("reuse")
  ) {
    return "destructive";
  }
  if (action.includes("waitlisted") || action.includes("rotated") || action.includes("impersonation")) {
    return "warning";
  }
  if (
    action.includes("created") ||
    action.includes("approved") ||
    action.includes("invited") ||
    action.includes("login") ||
    action.includes("issued") ||
    action.includes("accepted") ||
    action.includes("added")
  ) {
    return "success";
  }
  return "outline";
}

function formatMetadataEntries(metadata: AuditLogRecord["metadata"]): Array<[string, string]> {
  const entries: Array<[string, string]> = [];
  for (const [k, v] of Object.entries(metadata)) {
    if (v === null || v === undefined || v === "") continue;
    entries.push([k, String(v)]);
  }
  return entries;
}

function SignInRow({ entry }: { entry: AuditLogRecord }) {
  const time = new Date(entry.createdAt);
  const method = entry.appId
    ? appSignInMethods[String(entry.metadata.grantType)]
    : browserSignInMethods[entry.action];

  return (
    <div
      className="grid gap-1.5 py-3 first:pt-0 last:pb-0 text-sm sm:grid-cols-[1fr_1fr_auto] sm:items-center sm:gap-4"
      data-testid="sign-in-row"
      data-audit-app-id={entry.appId ?? ""}
    >
      <span className="font-mono text-xs break-all">
        {entry.actorEmail || entry.actorLabel || entry.actorId}
      </span>
      <div className="min-w-0">
        <div className="font-semibold break-all">
          {entry.appId ? entry.appName || entry.appOrigin || entry.appId : "Bouncer"}
        </div>
        {entry.appName && entry.appOrigin && (
          <div className="text-xs text-muted-foreground break-all">{entry.appOrigin}</div>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2 sm:flex-col sm:items-end sm:gap-1">
        <div className="flex flex-wrap gap-1">
          {entry.metadata.waitlisted === true && <Badge variant="warning">Waitlisted</Badge>}
          <Badge variant="outline">{method}</Badge>
        </div>
        <time className="text-xs text-muted-foreground tabular-nums" dateTime={time.toISOString()}>
          {time.toLocaleString()}
        </time>
      </div>
    </div>
  );
}

export interface AuditLogPanelProps {
  scope: "global" | "app" | "sign-ins";
  appId?: string;
  apps?: Array<{ id: string; name: string; origin: string }>;
  title?: string;
  description?: string;
  testId?: string;
}

export function AuditLogPanel({
  scope,
  appId,
  apps = [],
  title,
  description,
  testId,
}: AuditLogPanelProps) {
  const [category, setCategory] = useState<AuditLogCategory | "all">("all");
  const [selectedAppId, setSelectedAppId] = useState<string>("");
  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
    }, 200);
    return () => clearTimeout(timer);
  }, [searchInput]);

  const signIns = scope === "sign-ins";
  const isGlobal = scope !== "app";
  const categories = isGlobal ? GLOBAL_CATEGORIES : APP_CATEGORIES;

  const queryKey = isGlobal
    ? ["global-audit-logs", scope, category, selectedAppId, debouncedSearch]
    : ["app-audit-logs", appId, category, debouncedSearch];

  const auditQuery = useInfiniteQuery({
    queryKey,
    initialPageParam: null as AuditLogCursor | null,
    queryFn: ({ pageParam }) => {
      const common = {
        limit: signIns ? 10 : 50,
        category: category === "all" ? undefined : category,
        search: debouncedSearch || undefined,
        beforeCreatedAt: pageParam?.createdAt,
        beforeId: pageParam?.id,
      };
      if (isGlobal) {
        const appsOnly = signIns && selectedAppId === APP_SIGN_INS_FILTER;
        return getGlobalAuditLogsFn({
          data: {
            ...common,
            category: appsOnly ? "oauth" : common.category,
            appId: appsOnly ? undefined : selectedAppId || undefined,
            signInsOnly: signIns,
          },
        });
      }
      return getAppAuditLogsFn({
        data: {
          ...common,
          appId: appId!,
        },
      });
    },
    getNextPageParam: (lastPage) => lastPage.nextCursor ?? undefined,
    enabled: isGlobal || Boolean(appId),
  });

  const entries = auditQuery.data?.pages.flatMap((page) => page.items) ?? [];

  return (
    <Card data-testid={testId ?? (isGlobal ? "global-audit-logs-panel" : "app-audit-logs-panel")}>
      <CardHeader className="pb-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
          <div>
            <CardTitle className="text-base flex items-center gap-2">
              {signIns ? <LogIn className="size-4" /> : <ScrollText className="size-4" />}
              {title ?? (isGlobal ? "Global Audit Log" : "App Audit Log")}
            </CardTitle>
            <CardDescription>
              {description ??
                (isGlobal
                  ? "Platform-wide authentication, session, app, member, OAuth, and organization events."
                  : "Activity log for this app, including access decisions, member changes, OAuth tokens, clients, and organizations.")}
            </CardDescription>
          </div>
          <Button
            size="sm"
            variant="outline"
            onClick={() => auditQuery.refetch()}
            disabled={auditQuery.isFetching}
            data-testid="audit-log-refresh"
          >
            <RefreshCw className={`size-3.5 ${auditQuery.isFetching ? "animate-spin" : ""}`} />
            Refresh
          </Button>
        </div>

        <div className="flex flex-col sm:flex-row gap-2.5">
          <div className="relative flex-1 min-w-0">
            <Search className="size-3.5 text-muted-foreground absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <Input
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              aria-label={signIns ? "Search sign-ins" : "Search audit logs"}
              placeholder={signIns ? "Search email or app…" : "Search action, actor email, target, app…"}
              className="pl-8 pr-8"
              data-testid="audit-log-search"
            />
            {searchInput && (
              <button
                type="button"
                onClick={() => {
                  setSearchInput("");
                  setDebouncedSearch("");
                }}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                aria-label="Clear search"
              >
                <X className="size-3.5" />
              </button>
            )}
          </div>

          {isGlobal && (
            <select
              value={selectedAppId}
              onChange={(e) => setSelectedAppId(e.target.value)}
              aria-label="Filter by app"
              data-testid="audit-log-app-filter"
              className="flex h-10 min-w-0 sm:w-60 rounded-md border-2 border-border bg-background px-3 py-1 text-sm"
            >
              <option value="">{signIns ? "All apps & Bouncer" : "All apps & global"}</option>
              {signIns && <option value={APP_SIGN_INS_FILTER}>App sign-ins only</option>}
              <option value={GLOBAL_ONLY_APP_FILTER}>
                {signIns ? "Bouncer logins only" : "Global events only"}
              </option>
              {apps.map((app) => (
                <option key={app.id} value={app.id}>
                  {app.name} ({app.origin})
                </option>
              ))}
            </select>
          )}
        </div>

        {!signIns && (
          <div className="flex flex-wrap gap-1.5" data-testid="audit-log-category-filters">
            <Button
              size="sm"
              variant={category === "all" ? "default" : "outline"}
              onClick={() => setCategory("all")}
              data-testid="audit-filter-all"
            >
              All
            </Button>
            {categories.map((cat) => (
              <Button
                key={cat}
                size="sm"
                variant={category === cat ? "default" : "outline"}
                onClick={() => setCategory(cat)}
                data-testid={`audit-filter-${cat}`}
              >
                {CATEGORY_LABELS[cat]}
              </Button>
            ))}
          </div>
        )}
      </CardHeader>

      <CardContent className="space-y-3">
        {auditQuery.isError && (
          <Alert variant="destructive">
            {auditQuery.error instanceof Error
              ? auditQuery.error.message
              : "Failed to load audit logs"}
          </Alert>
        )}

        {auditQuery.isPending ? (
          <div className="py-10 text-center text-sm text-muted-foreground">
            {signIns ? "Loading sign-ins…" : "Loading audit logs…"}
          </div>
        ) : entries.length === 0 ? (
          !auditQuery.isError && (
            <div
              className="py-10 text-center text-sm text-muted-foreground"
              data-testid="audit-log-empty"
            >
              {signIns
                ? "No sign-ins match the current filters."
                : "No audit log entries match the current filters."}
            </div>
          )
        ) : (
          <div className="divide-y" data-testid="audit-log-list">
            {entries.map((entry) => {
              if (signIns) return <SignInRow key={entry.id} entry={entry} />;
              const metaEntries = formatMetadataEntries(entry.metadata);
              const actorDisplay =
                entry.actorEmail || entry.actorLabel || entry.actorId || entry.actorType;
              const targetDisplay = entry.targetLabel || entry.targetId;
              return (
                <div
                  key={entry.id}
                  className="py-3 first:pt-0 last:pb-0 space-y-1.5"
                  data-testid="audit-log-row"
                  data-audit-action={entry.action}
                  data-audit-app-id={entry.appId ?? ""}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                      <Badge variant={actionBadgeVariant(entry.action)}>{entry.action}</Badge>
                      <Badge variant="outline" className="text-[11px]">
                        {CATEGORY_LABELS[entry.category] ?? entry.category}
                      </Badge>
                      {scope === "global" &&
                        (entry.appId ? (
                          <Link
                            to="/apps/$appId"
                            params={{ appId: entry.appId }}
                            className="inline-flex"
                          >
                            <Badge variant="secondary" className="text-[11px] hover:underline">
                              {entry.appName || entry.appOrigin || entry.appId}
                            </Badge>
                          </Link>
                        ) : (
                          <Badge variant="secondary" className="text-[11px]">
                            <Globe className="size-3" />
                            Global
                          </Badge>
                        ))}
                    </div>

                    <div className="flex items-center gap-2 text-xs text-muted-foreground shrink-0">
                      {entry.ipCountry && <span className="font-mono">{entry.ipCountry}</span>}
                      <time
                        dateTime={new Date(entry.createdAt).toISOString()}
                        title={new Date(entry.createdAt).toISOString()}
                      >
                        {formatRelativeTime(entry.createdAt)}
                      </time>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-muted-foreground">
                    <span className="inline-flex items-center gap-1.5 min-w-0">
                      <span>Actor:</span>
                      <span className="font-mono text-foreground break-all">{actorDisplay}</span>
                      {entry.actorType !== "user" && (
                        <span className="rounded border border-border px-1 py-0 text-[10px] font-mono uppercase">
                          {entry.actorType}
                        </span>
                      )}
                    </span>

                    {targetDisplay && (
                      <span className="inline-flex items-center gap-1.5 min-w-0">
                        <span>→</span>
                        {entry.targetType && <span>{entry.targetType}:</span>}
                        <span className="font-mono text-foreground break-all">{targetDisplay}</span>
                      </span>
                    )}

                    {entry.orgId && (
                      <span className="inline-flex items-center gap-1 font-mono">
                        <span>org:</span>
                        <span className="text-foreground">{entry.orgId}</span>
                      </span>
                    )}
                  </div>

                  {metaEntries.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-0.5">
                      {metaEntries.map(([key, value]) => (
                        <span
                          key={key}
                          className="inline-flex items-center gap-1 rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground max-w-full break-all"
                        >
                          <span className="font-semibold text-foreground">{key}</span>
                          <span>=</span>
                          <span>{value}</span>
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {auditQuery.hasNextPage && (
          <div className="pt-2 flex justify-center">
            <Button
              size="sm"
              variant="outline"
              onClick={() => auditQuery.fetchNextPage()}
              disabled={auditQuery.isFetchingNextPage}
              data-testid="audit-log-load-more"
            >
              {auditQuery.isFetchingNextPage ? "Loading…" : "Load more"}
            </Button>
          </div>
        )}
        {signIns && (
          <p className="text-xs text-muted-foreground">
            History covers up to {HOT_AUDIT_RETENTION_MONTHS} calendar months. Only the latest{" "}
            {MAX_SHARD_AUDIT_LOGS.toLocaleString()} audit events per month across all apps are available.
          </p>
        )}
      </CardContent>
    </Card>
  );
}
