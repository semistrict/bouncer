import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import { AlertCircle, CheckCircle2, Loader2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { z } from "zod";
import { BouncerLogo } from "@/components/BouncerLogo";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { completeMagicTokenFn } from "@/lib/server-fns";

const searchSchema = z.object({
  token: z.string().optional(),
});

export const Route = createFileRoute("/magic")({
  validateSearch: (search) => searchSchema.parse(search),
  component: MagicVerifyPage,
});

function MagicVerifyPage() {
  const { token: searchToken } = Route.useSearch();
  const [token] = useState(searchToken);
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const startedRef = useRef(false);

  const verifyMutation = useMutation({
    mutationFn: (rawToken: string) => completeMagicTokenFn({ data: { token: rawToken } }),
    onSuccess: async (res) => {
      await queryClient.invalidateQueries({ queryKey: ["me"] });
      // Resume the flow that asked for the sign-in: an authorization, or an admin's impersonation
      // confirmation (which needs this direct email proof).
      if (res.returnTo.startsWith("/authorize") || res.returnTo.startsWith("/impersonate")) {
        window.location.assign(res.returnTo);
      } else {
        await navigate({ to: "/" });
      }
    },
  });

  useEffect(() => {
    if (token && !startedRef.current) {
      startedRef.current = true;
      // Scrub the one-time token from the URL immediately so history/screenshots/referers cannot leak it.
      if (window.location.search) {
        window.history.replaceState(window.history.state, "", window.location.pathname);
      }
      verifyMutation.mutate(token);
    }
  }, [token]);

  return (
    <div className="min-h-screen flex flex-col items-center justify-center px-4 py-12">
      <div className="w-full max-w-md space-y-6">
        <div className="flex justify-center">
          <BouncerLogo size="lg" />
        </div>

        <Card>
          <CardHeader className="text-center">
            <CardTitle>
              {!token
                ? "Missing magic link"
                : verifyMutation.isPending
                  ? "Signing you in…"
                  : verifyMutation.isSuccess
                    ? "Signed in!"
                    : "Sign-in link couldn't be used"}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            {!token && (
              <Alert variant="destructive">
                <AlertCircle className="size-4 shrink-0 mt-0.5" />
                <span>This URL does not contain a magic link token.</span>
              </Alert>
            )}

            {token && verifyMutation.isPending && (
              <div className="flex flex-col items-center gap-3 py-4 text-sm text-muted-foreground">
                <Loader2 className="size-6 animate-spin text-foreground" />
                <span>Confirming your email link…</span>
              </div>
            )}

            {verifyMutation.isSuccess && (
              <div
                className="flex flex-col items-center gap-2 py-4 text-sm text-emerald-700 dark:text-emerald-400"
                data-testid="magic-verified"
              >
                <CheckCircle2 className="size-6" />
                <span>Verified as {verifyMutation.data.email}. Redirecting…</span>
              </div>
            )}

            {verifyMutation.isError && (
              <div className="space-y-4">
                <Alert variant="destructive" data-testid="magic-error">
                  <AlertCircle className="size-4 shrink-0 mt-0.5" />
                  <span>
                    {verifyMutation.error instanceof Error
                      ? verifyMutation.error.message
                      : "Invalid or expired magic link."}
                  </span>
                </Alert>
                <Link to="/login" className="block">
                  <Button className="w-full">Request a new magic link</Button>
                </Link>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
