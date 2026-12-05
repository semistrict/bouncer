import { useQuery } from "@tanstack/react-query";
import { Link, Outlet, createFileRoute } from "@tanstack/react-router";
import { AppHeader } from "@/components/AppHeader";
import { getMeFn } from "@/lib/server-fns";

export const Route = createFileRoute("/docs")({
  component: DocsLayout,
});

const DOC_NAV = [
  { to: "/docs", label: "Quickstart", exact: true },
  { to: "/docs/typescript", label: "TypeScript SDK", exact: false },
  { to: "/docs/go", label: "Go SDK", exact: false },
  { to: "/docs/rust", label: "Rust SDK", exact: false },
  { to: "/docs/cli", label: "CLIs & Native Apps", exact: false },
  { to: "/docs/orgs", label: "Management API & Orgs", exact: false },
  { to: "/docs/oidc", label: "Raw Protocol (No SDK)", exact: false },
] as const;

function DocsLayout() {
  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });

  return (
    <div className="min-h-screen bg-background">
      <AppHeader user={meQuery.data?.user ?? null} />
      <div
        className="mx-auto max-w-5xl px-4 sm:px-6 py-6 sm:py-10 grid grid-cols-1 gap-6 sm:gap-8 md:grid-cols-[210px_minmax(0,1fr)] items-start"
        data-testid="docs-page"
      >
        <aside className="min-w-0 md:sticky md:top-20 space-y-2">
          <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-muted-foreground px-1 sm:px-2">
            Documentation
          </div>
          <nav
            className="flex flex-wrap md:flex-col gap-1.5"
            aria-label="Docs navigation"
          >
            {DOC_NAV.map((item) => (
              <Link
                key={item.to}
                to={item.to}
                activeOptions={{ exact: item.exact }}
                className="whitespace-nowrap rounded-md border-2 border-transparent px-3 py-1.5 text-xs sm:text-sm font-semibold text-muted-foreground hover:text-foreground hover:border-border hover:bg-muted transition-colors [&.active]:border-border [&.active]:bg-highlight [&.active]:text-highlight-foreground"
                data-testid={`docs-nav-${item.to.replace(/\//g, "-")}`}
              >
                {item.label}
              </Link>
            ))}
          </nav>
          <div className="hidden md:block pt-3 mt-3 border-t-2 border-border space-y-1 px-2">
            <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-muted-foreground">
              For Agents
            </div>
            <div className="flex flex-col gap-1 font-mono text-xs">
              <a href="/llms.txt" className="text-muted-foreground hover:text-foreground underline">
                /llms.txt
              </a>
              <a
                href="/llms-full.txt"
                className="text-muted-foreground hover:text-foreground underline"
              >
                /llms-full.txt
              </a>
            </div>
          </div>
        </aside>

        <main className="min-w-0 space-y-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
