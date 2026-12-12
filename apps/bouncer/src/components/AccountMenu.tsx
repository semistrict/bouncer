import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import { Check, ChevronDown, LogOut, QrCode, ShieldCheck, UserPlus, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { AccountAvatar, AccountLabel, type AccountOption } from "@/components/AccountChooser";
import { Badge } from "@/components/ui/badge";
import { logoutAccountFn, logoutAllFn, logoutFn, switchAccountFn } from "@/lib/server-fns";

/**
 * The header's account menu: which account Bouncer's own pages use, switching to another one signed
 * in to this browser, signing in another device via QR, adding an account, and signing out. Apps
 * keep the accounts chosen for them.
 */
export function AccountMenu({
  user,
  accounts,
}: {
  user: AccountOption & { isSuperadmin: boolean };
  accounts: readonly AccountOption[];
}) {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      if (!rootRef.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  /**
   * After switching or signing out: drop cached per-user queries so the previous account's data
   * never flashes, refetch `me`, and keep the user on pages that work across accounts (`/`,
   * `/scan`, `/invite`, `/docs/*`) while leaving account-scoped pages like `/apps/$appId`.
   */
  const afterChange = async (forceHome = false) => {
    setOpen(false);
    queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" });
    await queryClient.invalidateQueries({ queryKey: ["me"] });
    if (forceHome || pathname.startsWith("/apps/")) {
      await navigate({ to: "/" });
    }
  };
  const switchMutation = useMutation({
    mutationFn: (userId: string) => switchAccountFn({ data: { userId } }),
    onSuccess: () => afterChange(false),
  });
  const logoutOneMutation = useMutation({
    mutationFn: (userId: string) => logoutAccountFn({ data: { userId } }),
    onSuccess: () => afterChange(false),
  });
  const logoutMutation = useMutation({
    mutationFn: () => logoutFn(),
    onSuccess: () => afterChange(false),
  });
  const logoutAllMutation = useMutation({
    mutationFn: () => logoutAllFn(),
    onSuccess: () => afterChange(true),
  });
  const busy =
    switchMutation.isPending ||
    logoutOneMutation.isPending ||
    logoutMutation.isPending ||
    logoutAllMutation.isPending;
  const actionError =
    switchMutation.error ||
    logoutOneMutation.error ||
    logoutMutation.error ||
    logoutAllMutation.error;
  const others = accounts.filter((a) => a.id !== user.id);

  const itemClass =
    "w-full flex items-center gap-2.5 rounded px-2.5 py-2 text-left text-sm hover:bg-muted transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-60";

  return (
    <div className="relative" ref={rootRef}>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-haspopup="menu"
        aria-expanded={open}
        data-testid="account-menu-button"
        className="inline-flex items-center gap-2 rounded-md border-2 border-border bg-card px-1.5 sm:px-2 py-1 text-sm hover:bg-muted transition-colors cursor-pointer"
      >
        <AccountAvatar email={user.email} size="sm" />
        <span
          className="hidden md:inline text-muted-foreground font-mono text-xs max-w-[200px] truncate"
          data-testid="account-menu-email"
        >
          {user.email}
        </span>
        {others.length > 0 && (
          <span
            className="inline-flex items-center justify-center rounded border border-border bg-muted px-1 text-[10px] font-mono font-semibold text-foreground"
            data-testid="account-menu-count"
            title={`${accounts.length} accounts signed in`}
          >
            +{others.length}
          </span>
        )}
        <ChevronDown className="size-3.5 text-muted-foreground" />
      </button>

      {open && (
        <div
          role="menu"
          data-testid="account-menu"
          className="absolute right-0 top-full mt-2 w-80 max-w-[calc(100vw-1.5rem)] rounded-md border-2 border-border bg-card p-1.5 shadow-[3px_3px_0_0_var(--shadow-color)] z-40"
        >
          <div className="flex items-center justify-between gap-2 px-2.5 py-2">
            <div className="flex items-center gap-3 min-w-0">
              <AccountAvatar email={user.email} />
              <AccountLabel account={user} />
            </div>
            <Check className="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden />
          </div>
          {user.isSuperadmin && (
            <div className="px-2.5 pb-2">
              <Badge variant="success" className="gap-1">
                <ShieldCheck className="size-3" />
                Superadmin
              </Badge>
            </div>
          )}

          {others.length > 0 && (
            <div className="border-t-2 border-border pt-1.5 mt-1 space-y-0.5">
              <div className="px-2.5 pt-0.5 pb-1 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                Switch to
              </div>
              {others.map((account) => (
                <div key={account.id} className="flex items-center gap-1">
                  <button
                    type="button"
                    role="menuitem"
                    disabled={busy}
                    onClick={() => switchMutation.mutate(account.id)}
                    className={`${itemClass} flex-1 min-w-0`}
                    data-testid={`switch-account-${account.email}`}
                  >
                    <AccountAvatar email={account.email} size="sm" />
                    <AccountLabel account={account} />
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => logoutOneMutation.mutate(account.id)}
                    aria-label={`Sign out of ${account.email}`}
                    title={`Sign out of ${account.email}`}
                    data-testid={`sign-out-account-${account.email}`}
                    className="shrink-0 rounded p-1.5 text-muted-foreground hover:bg-muted hover:text-destructive transition-colors cursor-pointer disabled:opacity-50"
                  >
                    <X className="size-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}

          {actionError && (
            <div className="mx-2 my-1.5 rounded border border-destructive/50 bg-destructive/10 px-2.5 py-1.5 text-xs text-destructive">
              {actionError instanceof Error ? actionError.message : "Could not update account"}
            </div>
          )}

          <div className="border-t-2 border-border pt-1.5 mt-1 space-y-0.5">
            <Link
              to="/scan"
              role="menuitem"
              onClick={() => setOpen(false)}
              className={itemClass}
              data-testid="sign-in-device-link"
            >
              <QrCode className="size-4 text-muted-foreground" />
              Sign in on phone (QR)
            </Link>
            <Link
              to="/login"
              search={{ add: true }}
              role="menuitem"
              onClick={() => setOpen(false)}
              className={itemClass}
              data-testid="add-account-link"
            >
              <UserPlus className="size-4 text-muted-foreground" />
              Add another account
            </Link>
            <button
              type="button"
              role="menuitem"
              disabled={busy}
              onClick={() => logoutMutation.mutate()}
              className={itemClass}
              data-testid="logout-button"
            >
              <LogOut className="size-4 text-muted-foreground" />
              <span className="min-w-0 truncate">
                Sign out{others.length > 0 ? ` of ${user.email}` : ""}
              </span>
            </button>
            {others.length > 0 && (
              <button
                type="button"
                role="menuitem"
                disabled={busy}
                onClick={() => logoutAllMutation.mutate()}
                className={itemClass}
                data-testid="logout-all-button"
              >
                <LogOut className="size-4 text-muted-foreground" />
                Sign out of all accounts
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
