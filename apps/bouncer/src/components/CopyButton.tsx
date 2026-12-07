import { Check, Copy } from "lucide-react";
import { useEffect, useState } from "react";
import { Button, type ButtonProps } from "@/components/ui/button";

const COPIED_FEEDBACK_MS = 1800;

/**
 * Copies `value` to the clipboard and says "Copied" for a moment. The feedback
 * belongs to the value that was copied, so it clears as soon as `value` changes.
 */
export function CopyButton({
  value,
  label = "Copy",
  ...buttonProps
}: { value: string; label?: string } & Omit<ButtonProps, "value" | "onClick" | "children">) {
  const [copiedValue, setCopiedValue] = useState<string | null>(null);
  const copied = copiedValue === value;

  useEffect(() => {
    if (copiedValue === null) return;
    const timer = setTimeout(() => setCopiedValue(null), COPIED_FEEDBACK_MS);
    return () => clearTimeout(timer);
  }, [copiedValue]);

  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      {...buttonProps}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setCopiedValue(value);
        } catch {
          // No clipboard (insecure context) or permission refused: claim nothing.
        }
      }}
    >
      {copied ? <Check className="size-3.5 text-primary" /> : <Copy className="size-3.5" />}
      {copied ? "Copied" : label}
    </Button>
  );
}
