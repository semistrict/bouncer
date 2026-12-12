import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState } from "react";
import { QueryStatus, countOf, hasData } from "./QueryStatus";
import { Alert } from "./ui/alert";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card";
import { Input } from "./ui/input";
import { Label } from "./ui/label";
import {
  disableSignupRuleFn,
  listSignupRulesFn,
  listSignupTargetsFn,
  saveSignupRuleFn,
} from "@/lib/server-fns";

type App = { id: string; name: string; clientId: string };
type Rule = Awaited<ReturnType<typeof listSignupRulesFn>>[number]["rule"];
type Draft = Omit<Rule, "id"> & { id?: string };
const emptyRule: Draft = { domain: "", appId: "", orgId: "", role: "", enabled: true };
const selectClass = "h-10 w-full rounded-md border-2 border-input bg-background px-2 text-sm disabled:opacity-50";

function RuleEditor({ apps, initial, onClose, onSaved }: {
  apps: App[];
  initial: Draft;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const [draft, setDraft] = useState(initial);
  const targets = useQuery({
    queryKey: ["signup-targets", draft.appId],
    queryFn: () => listSignupTargetsFn({ data: { appId: draft.appId } }),
    enabled: !!draft.appId,
    retry: false,
  });
  const org = targets.data?.find((o) => o.id === draft.orgId);
  const role = org?.roles.find((r) => r.slug === draft.role);
  const save = useMutation({
    mutationFn: () => saveSignupRuleFn({ data: draft }),
    onSuccess: async () => {
      await onSaved();
      onClose();
    },
  });

  return (
    <form
      className="space-y-4 rounded-md border-2 border-border p-4"
      onSubmit={(event) => {
        event.preventDefault();
        if (role && !targets.isError) save.mutate();
      }}
    >
      <h3 className="font-semibold">{draft.id ? "Edit rule" : "Join an organization"}</h3>
      <fieldset disabled={save.isPending} className="grid gap-4 sm:grid-cols-2">
        <div className="min-w-0 space-y-1.5">
          <Label htmlFor="rule-domain">Verified email domain</Label>
          <Input id="rule-domain" required maxLength={254} placeholder="example.com"
            value={draft.domain} onChange={(e) => setDraft({ ...draft, domain: e.target.value })} />
        </div>
        <div className="min-w-0 space-y-1.5">
          <Label htmlFor="rule-app">App</Label>
          <select id="rule-app" required className={selectClass} value={draft.appId}
            onChange={(e) => setDraft({ ...draft, appId: e.target.value, orgId: "", role: "" })}>
            <option value="">Choose an app</option>
            {apps.map((app) => (
              <option key={app.id} value={app.id}>{app.name} · {app.clientId}</option>
            ))}
          </select>
        </div>
        <div className="min-w-0 space-y-1.5">
          <Label htmlFor="rule-org">Organization</Label>
          <select id="rule-org" required className={selectClass} disabled={!targets.data?.length}
            value={org?.id ?? ""}
            onChange={(e) => setDraft({ ...draft, orgId: e.target.value, role: "" })}>
            <option value="">Choose an organization</option>
            {targets.data?.map((o) => <option key={o.id} value={o.id}>{o.name} · {o.id}</option>)}
          </select>
        </div>
        <div className="min-w-0 space-y-1.5">
          <Label htmlFor="rule-role">Organization role</Label>
          <select id="rule-role" required className={selectClass} disabled={!org}
            value={role?.slug ?? ""} onChange={(e) => setDraft({ ...draft, role: e.target.value })}>
            <option value="">Choose a role</option>
            {org?.roles.map((r) => (
              <option key={r.slug} value={r.slug}>
                {r.name} · {r.slug}{r.type === "organization" ? " (custom)" : ""}
              </option>
            ))}
          </select>
        </div>
      </fieldset>
      {draft.appId && <QueryStatus query={targets} what="organizations and roles" testId="rule-targets" />}
      {targets.data?.length === 0 && <p className="text-sm">This app has no permanent organizations.</p>}
      {org && draft.role && !role && <Alert variant="destructive">That role is unavailable. Choose another role.</Alert>}
      {role && (
        <p className="text-sm break-words">
          <strong>Organization permissions</strong> · {role.permissions.join(", ") || "None declared"}
        </p>
      )}
      <p className="text-sm text-muted-foreground">
        App access stays at Member unless the user is already an app admin or superadmin.
        Changing a rule leaves existing memberships and roles in place.
      </p>
      {save.error && <Alert variant="destructive">{save.error.message}</Alert>}
      <div className="flex flex-wrap gap-2 items-center">
        <Button type="submit" disabled={!role || targets.isError || save.isPending}>
          {save.isPending ? "Saving…" : draft.id ? "Save changes" : "Create rule"}
        </Button>
        <Button type="button" variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
        {draft.id && (
          <label className="ml-auto flex gap-2 items-center text-sm">
            <input type="checkbox" checked={draft.enabled} disabled={save.isPending}
              onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} />
            Enabled
          </label>
        )}
      </div>
    </form>
  );
}

export function SignupRulesCard({ apps }: { apps: App[] }) {
  const client = useQueryClient();
  const [editing, setEditing] = useState<Draft | null>(null);
  const queryKey = ["signup-rules"];
  const list = useQuery({ queryKey, queryFn: () => listSignupRulesFn() });
  const refresh = () => client.invalidateQueries({ queryKey });
  const disable = useMutation({
    mutationFn: (id: string) => disableSignupRuleFn({ data: { id } }),
    onSuccess: refresh,
  });

  return (
    <Card data-testid="signup-rules">
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle>Rules ({countOf(list, list.data?.length ?? 0)})</CardTitle>
          {!editing && (
            <Button size="sm" onClick={() => setEditing(emptyRule)}><Plus />New rule</Button>
          )}
        </div>
        <CardDescription>
          Add users to an organization on their first eligible sign-in with an exact email domain.
          They skip only this app’s waitlist. Explicit denials still apply. Subdomains need separate rules.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {editing && <RuleEditor apps={apps} initial={editing} onClose={() => setEditing(null)} onSaved={refresh} />}
        <QueryStatus query={list} what="rules" testId="signup-rules-list" />
        {hasData(list) && !list.data?.length && !editing && (
          <p className="text-sm text-muted-foreground">No rules yet.</p>
        )}
        {disable.error && <Alert variant="destructive">{disable.error.message}</Alert>}
        <div className="divide-y">
          {list.data?.map(({ rule, orgName }) => {
            const app = apps.find((a) => a.id === rule.appId);
            return (
              <div key={rule.id} className="flex flex-wrap items-center gap-3 py-3 text-sm">
                <div className="min-w-0 flex-1 basis-64 space-y-1 break-all">
                  <div className="flex flex-wrap items-center gap-2">
                    <strong>@{rule.domain}</strong>
                    <Badge variant={rule.enabled ? "success" : "outline"}>{rule.enabled ? "Enabled" : "Disabled"}</Badge>
                  </div>
                  <div>{app?.name ?? rule.appId} → {orgName} · <strong>{rule.role}</strong></div>
                  <div className="text-xs text-muted-foreground">{app?.clientId} · {rule.orgId}</div>
                </div>
                <Button size="sm" variant="outline" disabled={!!editing || disable.isPending}
                  onClick={() => setEditing(rule)}>Edit</Button>
                {rule.enabled && (
                  <Button size="sm" variant="outline" disabled={!!editing || disable.isPending}
                    onClick={() => disable.mutate(rule.id)}>Disable</Button>
                )}
              </div>
            );
          })}
        </div>
      </CardContent>
    </Card>
  );
}
