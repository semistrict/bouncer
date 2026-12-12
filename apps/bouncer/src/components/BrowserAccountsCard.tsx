import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { ArrowRightLeft, LogOut, QrCode, Smartphone, UserPlus, Users } from "lucide-react";
import { useState } from "react";
import { AccountAvatar, AccountLabel, type AccountOption } from "@/components/AccountChooser";
import { PushLoginPanel } from "@/components/PushLoginPanel";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { logoutAccountFn, logoutAllFn, switchAccountFn } from "@/lib/server-fns";

/**
 * Lists every account signed in to this browser, letting the user switch the console's active
 * account, add another account, or sign out any individual account (or all of them).
 */
export function BrowserAccountsCard({
  currentAccount,
  accounts,
}: {
  currentAccount: AccountOption;
  accounts: readonly AccountOption[];
}) {
  const queryClient = useQueryClient();

  const refreshAll = async () => {
    queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" });
    await queryClient.invalidateQueries({ queryKey: ["me"] });
  };

  const switchMutation = useMutation({
    mutationFn: (userId: string) => switchAccountFn({ data: { userId } }),
    onSuccess: refreshAll,
  });
  const signOutOneMutation = useMutation({
    mutationFn: (userId: string) => logoutAccountFn({ data: { userId } }),
    onSuccess: refreshAll,
  });
  const signOutAllMutation = useMutation({
    mutationFn: () => logoutAllFn(),
    onSuccess: refreshAll,
  });

  const busy =
    switchMutation.isPending || signOutOneMutation.isPending || signOutAllMutation.isPending;
  const error = switchMutation.error || signOutOneMutation.error || signOutAllMutation.error;

  return (
    <Card data-testid="browser-accounts-card">
      <CardHeader className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
        <div className="space-y-1">
          <CardTitle className="text-base flex items-center gap-2">
            <Users className="size-4" />
            Accounts in this browser ({accounts.length})
          </CardTitle>
          <CardDescription>
            Stay signed in to multiple accounts at once. Each app remembers the account you choose
            for it independently.
          </CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <Link to="/login" search={{ add: true }}>
            <Button variant="outline" size="sm" data-testid="accounts-card-add-button">
              <UserPlus className="size-3.5" />
              Add account
            </Button>
          </Link>
          {accounts.length > 1 && (
            <Button
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => signOutAllMutation.mutate()}
              data-testid="accounts-card-signout-all"
            >
              <LogOut className="size-3.5" />
              Sign out all
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {error && (
          <Alert variant="destructive">
            {error instanceof Error ? error.message : "Could not update accounts"}
          </Alert>
        )}
        <div className="divide-y">
          {accounts.map((account) => {
            const isCurrent = account.id === currentAccount.id;
            return (
              <div
                key={account.id}
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3 first:pt-0 last:pb-0"
                data-testid={`browser-account-row-${account.email}`}
              >
                <div className="flex items-center gap-3 min-w-0">
                  <AccountAvatar email={account.email} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 min-w-0">
                      <AccountLabel account={account} />
                      {isCurrent && (
                        <Badge variant="success" className="shrink-0">
                          Active
                        </Badge>
                      )}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {!isCurrent && (
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={busy}
                      onClick={() => switchMutation.mutate(account.id)}
                      data-testid={`accounts-card-switch-${account.email}`}
                    >
                      <ArrowRightLeft className="size-3.5" />
                      Switch
                    </Button>
                  )}
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={busy}
                    onClick={() => signOutOneMutation.mutate(account.id)}
                    data-testid={
                      isCurrent
                        ? "accounts-card-signout-current"
                        : `accounts-card-signout-${account.email}`
                    }
                  >
                    <LogOut className="size-3.5" />
                    Sign out
                  </Button>
                </div>
              </div>
            );
          })}
        </div>
      </CardContent>
    </Card>
  );
}

/**
 * Lets a signed-in user reveal a rotating push-transfer QR code right from their account view so
 * they can scan it with their phone and sign in there as the same account.
 */
export function SignInPhoneCard({
  currentAccount,
  accounts,
}: {
  currentAccount: AccountOption;
  accounts: readonly AccountOption[];
}) {
  const [showQr, setShowQr] = useState(false);

  return (
    <Card data-testid="sign-in-phone-card">
      <CardHeader className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
        <div className="space-y-1">
          <CardTitle className="text-base flex items-center gap-2">
            <Smartphone className="size-4" />
            Sign in on your phone
          </CardTitle>
          <CardDescription>
            Already signed in here? Show a QR code to scan with your phone and sign in as the same
            account without waiting for an email.
          </CardDescription>
        </div>
        <Button
          type="button"
          variant={showQr ? "outline" : "default"}
          size="sm"
          className="shrink-0"
          onClick={() => setShowQr((v) => !v)}
          data-testid="home-show-push-qr-button"
        >
          <QrCode className="size-3.5" />
          {showQr ? "Hide QR code" : "Show QR code"}
        </Button>
      </CardHeader>
      {showQr && (
        <CardContent className="max-w-sm">
          <PushLoginPanel currentAccount={currentAccount} accounts={accounts} />
        </CardContent>
      )}
    </Card>
  );
}
