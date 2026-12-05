import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { BookOpen, LayoutGrid, LogOut, ScanLine, ShieldCheck } from "lucide-react";
import { BouncerLogo } from "@/components/BouncerLogo";
import { ThemeToggle } from "@/components/ThemeToggle";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { logoutFn } from "@/lib/server-fns";

export function AppHeader({
  user,
}: {
  user: { email: string; name: string | null; isSuperadmin: boolean } | null;
}) {
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const logoutMutation = useMutation({
    mutationFn: () => logoutFn(),
    onSuccess: async () => {
      await queryClient.invalidateQueries();
      await navigate({ to: "/" });
    },
  });

  return (
    <header className="sticky top-0 z-30 border-b-2 border-border bg-card">
      <div className="mx-auto flex h-15 max-w-5xl items-center justify-between gap-1.5 sm:gap-2 px-3 sm:px-6">
        <div className="flex items-center gap-2 sm:gap-5 min-w-0">
          <Link to="/" className="flex items-center gap-2 group shrink-0">
            <BouncerLogo size="sm" />
            <span
              className={`font-display tracking-tight text-sm sm:text-base uppercase text-foreground ${
                user ? "hidden sm:inline" : ""
              }`}
            >
              Bouncer
            </span>
          </Link>

          <nav className="flex items-center gap-1" aria-label="Primary">
            {user && (
              <>
                <Link
                  to="/"
                  className="inline-flex items-center gap-1 rounded-md border-2 border-transparent px-2 sm:px-2.5 py-1 text-xs sm:text-sm font-semibold text-muted-foreground hover:text-foreground hover:border-border hover:bg-muted transition-colors [&.active]:border-border [&.active]:bg-highlight [&.active]:text-highlight-foreground"
                  activeOptions={{ exact: true }}
                  data-testid="nav-console"
                >
                  <LayoutGrid className="size-3.5 hidden sm:inline" />
                  Console
                </Link>
                <Link
                  to="/scan"
                  className="inline-flex items-center gap-1 rounded-md border-2 border-transparent px-2 sm:px-2.5 py-1 text-xs sm:text-sm font-semibold text-muted-foreground hover:text-foreground hover:border-border hover:bg-muted transition-colors [&.active]:border-border [&.active]:bg-highlight [&.active]:text-highlight-foreground"
                  data-testid="nav-scan"
                >
                  <ScanLine className="size-3.5 hidden sm:inline" />
                  Scan
                </Link>
              </>
            )}
            <Link
              to="/docs"
              className="inline-flex items-center gap-1 rounded-md border-2 border-transparent px-2 sm:px-2.5 py-1 text-xs sm:text-sm font-semibold text-muted-foreground hover:text-foreground hover:border-border hover:bg-muted transition-colors [&.active]:border-border [&.active]:bg-highlight [&.active]:text-highlight-foreground"
              data-testid="nav-docs"
            >
              <BookOpen className="size-3.5 hidden sm:inline" />
              Docs
            </Link>
          </nav>
        </div>

        <div className="flex items-center gap-1.5 sm:gap-2.5 shrink-0">
          <ThemeToggle />
          {user ? (
            <>
              <div className="hidden sm:flex items-center gap-2 text-sm">
                {user.isSuperadmin && (
                  <Badge variant="success" className="gap-1">
                    <ShieldCheck className="size-3" />
                    Superadmin
                  </Badge>
                )}
                <span className="hidden md:inline text-muted-foreground font-mono text-xs max-w-[200px] truncate">
                  {user.email}
                </span>
              </div>
              <Button
                variant="outline"
                size="sm"
                onClick={() => logoutMutation.mutate()}
                disabled={logoutMutation.isPending}
                data-testid="logout-button"
              >
                <LogOut className="size-3.5" />
                <span className="hidden sm:inline">Sign out</span>
              </Button>
            </>
          ) : (
            <Link to="/login">
              <Button variant="outline" size="sm">
                Sign in
              </Button>
            </Link>
          )}
        </div>
      </div>
    </header>
  );
}
