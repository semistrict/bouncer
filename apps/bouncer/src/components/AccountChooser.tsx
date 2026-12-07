import { ChevronRight, UserPlus } from "lucide-react";
import type { ReactNode } from "react";
import { Button } from "@/components/ui/button";

/** An account signed in to this browser, as pages offer it (accounts.ts `AccountSummary`). */
export interface AccountOption {
  id: string;
  email: string;
  name: string | null;
}

export function AccountAvatar({ email, size = "md" }: { email: string; size?: "sm" | "md" }) {
  return (
    <div
      aria-hidden="true"
      className={`flex shrink-0 items-center justify-center rounded-md border-2 border-border bg-highlight text-highlight-foreground font-display uppercase ${
        size === "sm" ? "size-6 text-[11px]" : "size-9 text-sm"
      }`}
    >
      {email[0]}
    </div>
  );
}

/** An account's name (when it has one) over its email. */
export function AccountLabel({ account }: { account: AccountOption }) {
  return (
    <div className="min-w-0 text-left">
      <div className="text-sm font-semibold truncate">{account.name || account.email}</div>
      {account.name && (
        <div className="text-xs text-muted-foreground font-mono truncate">{account.email}</div>
      )}
    </div>
  );
}

/** One account in a box, with whatever the page puts beside it. */
export function AccountCard({ account, children }: { account: AccountOption; children?: ReactNode }) {
  return (
    <div className="rounded-md border-2 border-border bg-muted p-3.5 flex items-center justify-between gap-3">
      <div className="flex items-center gap-3 min-w-0">
        <AccountAvatar email={account.email} />
        <AccountLabel account={account} />
      </div>
      {children}
    </div>
  );
}

/**
 * Choosing which account a page continues with, among those signed in to this browser, or signing
 * in to another. Choosing one for an app changes no other app's (accounts-core.ts).
 */
export function AccountChooser({
  accounts,
  description,
  currentId = null,
  disabled = false,
  onChoose,
  onAddAccount,
}: {
  accounts: readonly AccountOption[];
  description: ReactNode;
  /** The account the page used until now, marked as such. */
  currentId?: string | null;
  disabled?: boolean;
  onChoose: (accountId: string) => void;
  onAddAccount: () => void;
}) {
  return (
    <div className="space-y-3" data-testid="account-chooser">
      <div className="space-y-0.5">
        <div className="text-sm font-semibold">Choose an account</div>
        <p className="text-xs text-muted-foreground">{description}</p>
      </div>
      <ul className="space-y-2">
        {accounts.map((account) => (
          <li key={account.id}>
            <button
              type="button"
              disabled={disabled}
              onClick={() => onChoose(account.id)}
              data-testid={`account-option-${account.email}`}
              className="w-full rounded-md border-2 border-border bg-card p-3 flex items-center justify-between gap-3 transition-colors hover:bg-muted cursor-pointer disabled:cursor-not-allowed disabled:opacity-60"
            >
              <span className="flex items-center gap-3 min-w-0">
                <AccountAvatar email={account.email} />
                <AccountLabel account={account} />
              </span>
              <span className="flex items-center gap-1.5 shrink-0 text-xs text-muted-foreground">
                {account.id === currentId && "Current"}
                <ChevronRight className="size-4" />
              </span>
            </button>
          </li>
        ))}
      </ul>
      <Button
        variant="outline"
        className="w-full"
        disabled={disabled}
        onClick={onAddAccount}
        data-testid="add-account-button"
      >
        <UserPlus className="size-4" />
        Use another account
      </Button>
    </div>
  );
}
