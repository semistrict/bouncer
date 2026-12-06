/**
 * Auto-join backfill (docs/auto-join-backfill-design.md): an org that starts taking in an email
 * domain automatically gets the domain's earlier app members, without their signing in again. Jobs
 * live in the AppDO, which runs them a page at a time from its alarm through
 * {@link runOrgBackfillPage}; every step is idempotent, so an interrupted page is simply run again.
 * {@link checkOrgAutoJoinPage} runs the same decision read only, for the console.
 */
import type { AppRecord } from "@/do";
import type { BackfillCandidate } from "@/do/app";
import type { AppPolicy } from "./app-policy";
import { getAppPolicy } from "./apps";
import { getAppStub, getMembershipStub, getOrgMembershipStub, getOrgStub, getUserStub } from "./db";
import { normalizeEmail } from "./email-address";
import { autoJoinDomainsOf, joinOrgAutomatically } from "./orgs";

/** Members considered per page (each costs a few reads and at most one membership write). */
export const ORG_BACKFILL_PAGE_SIZE = 50;

/**
 * Runs one page of `orgId`'s backfill: the app members after `after` (in email order) at the
 * domains the org takes in now. Returns the cursor for the next page, or null when the job is done
 * (no page left, or the org no longer auto-joins anything).
 */
export async function runOrgBackfillPage(params: {
  app: AppRecord;
  orgId: string;
  after: string | null;
  /** The app's members at `domains`, in email order after `after` (the AppDO's index). */
  candidates(domains: string[], after: string | null, limit: number): BackfillCandidate[];
}): Promise<{ next: string | null }> {
  const { app, orgId } = params;
  const [policy, org] = await Promise.all([getAppPolicy(app), getOrgStub(orgId).getConfig()]);
  const domains = autoJoinDomainsOf(app, policy, org);
  if (domains.length === 0) return { next: null };

  const page = params.candidates(domains, params.after, ORG_BACKFILL_PAGE_SIZE);
  await Promise.all(
    page.map(async (candidate) => {
      const verdict = await admission(app, candidate);
      if (verdict.admitted) await joinOrgAutomatically(app, policy, verdict.user, orgId);
    }),
  );
  return { next: nextCursor(page) };
}

function nextCursor(page: BackfillCandidate[]): string | null {
  return page.length < ORG_BACKFILL_PAGE_SIZE ? null : page[page.length - 1].email;
}

/** Why an app member at one of an org's domains is not joined to it by the backfill. */
export type Exclusion = "not_approved" | "no_account" | "email_changed";

/**
 * Whether the backfill joins this app member to an org (as their next sign-in would): their app
 * membership is approved (never waitlisted or denied: the backfill admits nobody past an
 * invite-only app's waitlist) and they still have this verified email. Never their date of birth:
 * a membership must not tell an age-gated app the result of an age check (approval at sign-in
 * required the age, and every token issuance requires it again).
 */
async function admission(
  app: AppRecord,
  candidate: BackfillCandidate,
): Promise<
  { admitted: true; user: { id: string; email: string } } | { admitted: false; reason: Exclusion }
> {
  // An invitee with no Bouncer account yet joins at their first sign-in.
  if (!candidate.userId) return { admitted: false, reason: "no_account" };
  const [membership, user] = await Promise.all([
    getMembershipStub(app.id, candidate.email).get(),
    getUserStub(candidate.userId).getIdentity(),
  ]);
  if (!user) return { admitted: false, reason: "no_account" };
  if (membership?.status !== "approved" || membership.userId !== candidate.userId) {
    return { admitted: false, reason: "not_approved" };
  }
  if (normalizeEmail(user.email) !== candidate.email) return { admitted: false, reason: "email_changed" };
  return { admitted: true, user };
}

/** What one page of {@link checkOrgAutoJoinPage} found: counts only, never who. */
export interface OrgAutoJoinCheck {
  /** App members at the org's auto-join domains. */
  candidates: number;
  /** Admitted, and an active member. */
  active: number;
  /** Admitted, with a membership kept as it is (`inactive` or `pending`). */
  kept: number;
  /** Admitted, with no membership: the backfill (or their next sign-in) adds them. */
  missing: number;
  /** Not admitted, by reason. */
  excluded: Record<Exclusion, number>;
}

/**
 * One page of the backfill's decision over the app members at `orgId`'s auto-join domains, read
 * only, after `after` (null for the first page). The caller adds the pages up until `next` is
 * null: after a backfill has run, `missing` is 0. An org that auto-joins nothing has no candidates.
 * Paged like the backfill, so a large org never exceeds one invocation's subrequest budget.
 */
export async function checkOrgAutoJoinPage(
  app: AppRecord,
  policy: AppPolicy,
  orgId: string,
  after: string | null,
): Promise<{ counts: OrgAutoJoinCheck; next: string | null }> {
  const counts: OrgAutoJoinCheck = {
    candidates: 0,
    active: 0,
    kept: 0,
    missing: 0,
    excluded: { not_approved: 0, no_account: 0, email_changed: 0 },
  };
  const domains = autoJoinDomainsOf(app, policy, await getOrgStub(orgId).getConfig());
  if (domains.length === 0) return { counts, next: null };

  const page = await getAppStub(app.id).listMembersAtDomains(domains, after, ORG_BACKFILL_PAGE_SIZE);
  await Promise.all(
    page.map(async (candidate) => {
      const verdict = await admission(app, candidate);
      if (!verdict.admitted) {
        counts.excluded[verdict.reason]++;
        return;
      }
      const membership = await getOrgMembershipStub(app.id, orgId, candidate.email).getOrgMembership();
      if (!membership) counts.missing++;
      else if (membership.status === "active") counts.active++;
      else counts.kept++;
    }),
  );
  counts.candidates = page.length;
  return { counts, next: nextCursor(page) };
}
