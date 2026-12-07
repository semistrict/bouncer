import { Link } from "@tanstack/react-router";
import { BookOpen, LayoutGrid, ScanLine } from "lucide-react";
import { AccountMenu } from "@/components/AccountMenu";
import { BouncerLogo } from "@/components/BouncerLogo";
import { ThemeToggle } from "@/components/ThemeToggle";
import { Button } from "@/components/ui/button";
import type { getMeFn } from "@/lib/server-fns";

/** `getMeFn`'s answer, while it loads (undefined) or once known. */
export type Me = Awaited<ReturnType<typeof getMeFn>> | undefined;

export function AppHeader({ me }: { me: Me }) {
  const user = me?.authenticated ? me.user : null;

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
            <AccountMenu user={user} accounts={me?.accounts ?? []} />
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
