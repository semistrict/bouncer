import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import { CheckCircle2 } from "lucide-react";
import { useEffect } from "react";
import { z } from "zod";
import { AppIconBadge, AppThemeShell } from "@/components/AppThemeShell";
import { BouncerLogo } from "@/components/BouncerLogo";
import { MagicLoginCard } from "@/components/MagicLoginCard";
import { ThemeToggle } from "@/components/ThemeToggle";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { leavePage } from "@/lib/leave-page";
import { getLoginAppearanceFn, getMeFn } from "@/lib/server-fns";

const searchSchema = z.object({
  returnTo: z.string().optional(),
  logged_out: z.union([z.string(), z.number(), z.boolean()]).optional(),
  /** Signs in to one more account, keeping those already signed in (the account menu's "Add"). */
  add: z.boolean().optional(),
});

export const Route = createFileRoute("/login")({
  validateSearch: (search) => searchSchema.parse(search),
  component: LoginPage,
});

function safeLocalReturnTo(raw?: string): string {
  if (!raw || !raw.startsWith("/")) return "/";
  try {
    const url = new URL(raw, "https://bouncer.invalid");
    if (url.origin !== "https://bouncer.invalid" || url.pathname.startsWith("//")) return "/";
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return "/";
  }
}

function LoginPage() {
  const { returnTo, logged_out, add } = Route.useSearch();
  const safeReturnTo = safeLocalReturnTo(returnTo);
  const showLoggedOut = Boolean(logged_out && logged_out !== "0" && logged_out !== "false");
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });

  const loginAppearanceQuery = useQuery({
    queryKey: ["login-appearance", safeReturnTo],
    queryFn: () => getLoginAppearanceFn({ data: { returnTo: safeReturnTo } }),
    enabled: safeReturnTo.startsWith("/authorize?"),
  });

  const appBranding = loginAppearanceQuery.data ?? null;

  useEffect(() => {
    if (meQuery.data?.authenticated && !add) {
      if (safeReturnTo !== "/") {
        window.location.assign(safeReturnTo);
      } else {
        void navigate({ to: "/" });
      }
    }
  }, [meQuery.data, navigate, safeReturnTo, add]);

  return (
    <AppThemeShell
      display={appBranding?.display ?? null}
      className="flex flex-col items-center justify-center px-4 py-12"
    >
      <div className="absolute right-4 top-4 z-20">
        <ThemeToggle />
      </div>
      <div className="w-full max-w-md space-y-6">
        <div className="flex flex-col items-center text-center space-y-2">
          <div className="inline-flex items-center gap-2.5">
            <Link to="/" className="inline-flex items-center gap-2.5">
              <BouncerLogo size="lg" />
            </Link>
            {appBranding?.display.iconProxyUrl && (
              <AppIconBadge
                src={appBranding.display.iconProxyUrl}
                alt={`${appBranding.appName} icon`}
              />
            )}
          </div>
          <h1 className="font-display text-2xl tracking-tight">
            {add
              ? "Add another account"
              : appBranding
                ? `Sign in to ${appBranding.appName}`
                : "Sign in"}
          </h1>
          <p className="text-sm text-muted-foreground">
            {add
              ? "Accounts already signed in stay signed in. Switch between them from the account menu."
              : "Magic-link login via email."}
          </p>
        </div>

        {showLoggedOut && !meQuery.data?.authenticated && (
          <Alert data-testid="logged-out-banner" className="flex items-center gap-2">
            <CheckCircle2 className="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
            <span>You&apos;ve been signed out.</span>
          </Alert>
        )}

        <Card className="brutal-card-accent">
          <CardHeader className="pb-4">
            <CardTitle className="text-base">
              {add ? "Sign in to another account" : "Sign in to Bouncer"}
            </CardTitle>
            <CardDescription>
              Use an email link, show a QR code, or scan a QR code with this device&apos;s camera.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <MagicLoginCard
              returnTo={safeReturnTo}
              onAuthenticated={async ({ returnTo: dest }) => {
                // A new account may now be the one Bouncer's pages use: every query is refetched.
                await queryClient.invalidateQueries();
                const target = safeLocalReturnTo(dest);
                if (target !== "/") {
                  await leavePage(target);
                } else {
                  await navigate({ to: "/" });
                }
              }}
            />
          </CardContent>
        </Card>

        {add && meQuery.data?.authenticated && (
          <div className="text-center">
            <Link
              to="/"
              className="text-xs font-medium underline underline-offset-2 text-muted-foreground hover:text-foreground"
              data-testid="add-account-cancel"
            >
              Back to {meQuery.data.user.email}
            </Link>
          </div>
        )}
      </div>
    </AppThemeShell>
  );
}
