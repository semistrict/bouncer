import { type VariantProps, cva } from "class-variance-authority";
import type * as React from "react";
import { cn } from "@/lib/utils";

const alertVariants = cva(
  "relative w-full rounded-lg border-2 border-border px-4 py-3 text-sm font-medium flex items-start gap-2.5",
  {
    variants: {
      variant: {
        default: "bg-card text-foreground",
        info: "bg-muted text-foreground",
        success: "bg-emerald-100 text-neutral-950 dark:bg-emerald-950/70 dark:text-emerald-200",
        warning: "bg-amber-100 text-neutral-950 dark:bg-amber-950/70 dark:text-amber-200",
        destructive: "bg-red-100 text-neutral-950 dark:bg-red-950/70 dark:text-red-200",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  },
);

export function Alert({
  className,
  variant,
  ...props
}: React.HTMLAttributes<HTMLDivElement> & VariantProps<typeof alertVariants>) {
  return <div role="alert" className={cn(alertVariants({ variant }), className)} {...props} />;
}
