import { cn } from "@/lib/utils";

export function BouncerLogo({
  className,
  size = "md",
}: {
  className?: string;
  size?: "sm" | "md" | "lg";
}) {
  const dims = size === "sm" ? "size-7" : size === "lg" ? "size-11" : "size-9";
  return (
    <span
      className={cn(
        "inline-flex items-center justify-center rounded-md bg-highlight text-highlight-foreground brutal-pill",
        dims,
        className,
      )}
      aria-hidden="true"
    >
      <svg
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.4"
        strokeLinecap="round"
        strokeLinejoin="round"
        className={size === "sm" ? "size-4" : size === "lg" ? "size-6" : "size-5"}
      >
        <path d="M12 2.5L4.5 5.5V11.5C4.5 16.5 7.7 20.5 12 21.8C16.3 20.5 19.5 16.5 19.5 11.5V5.5L12 2.5Z" />
        <circle cx="12" cy="11" r="2.1" />
        <path d="M12 13.1V16" />
      </svg>
    </span>
  );
}
