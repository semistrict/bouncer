import { type AvatarSpec, renderAvatarSvg } from "@bouncer/client/avatar";
import { Loader2, Shuffle } from "lucide-react";
import { useMemo, useState } from "react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/** One avatar the user can pick (lib/avatar-picker.ts `AvatarOption`). */
export interface AvatarPickerOption {
  style: string;
  variant: number;
  spec: AvatarSpec;
}

export interface AvatarPickerChoices {
  current: AvatarPickerOption;
  options: AvatarPickerOption[];
}

const sameOption = (a: AvatarPickerOption, b: AvatarPickerOption) =>
  a.style === b.style && a.variant === b.variant;

/** The avatar, drawn by the same renderer apps use: it writes only validated values and escapes the rest. */
export function AvatarImage({ spec, size, className }: { spec: AvatarSpec; size: number; className?: string }) {
  const svg = useMemo(() => renderAvatarSvg(spec, { size }), [spec, size]);
  return (
    <span
      className={cn("inline-block shrink-0 leading-none", className)}
      style={{ width: size, height: size }}
      aria-hidden="true"
      dangerouslySetInnerHTML={{ __html: svg }}
    />
  );
}

/**
 * "Your avatar on <app>" on the consent screen: the avatar the app gets, and, behind "Change",
 * alternatives to pick from with "Shuffle" for more. The pick is saved when the user approves.
 */
export function AvatarPickerCard(props: {
  appLabel: string;
  choices: AvatarPickerChoices;
  picked: AvatarPickerOption;
  onPick: (option: AvatarPickerOption) => void;
  onShuffle: () => void;
  shuffling: boolean;
}) {
  const [open, setOpen] = useState(false);
  const { choices, picked } = props;
  const grid = [choices.current, ...choices.options];
  if (!grid.some((o) => sameOption(o, picked))) grid.unshift(picked);

  return (
    <div className="rounded-md border-2 border-border bg-card p-3.5 space-y-3" data-testid="authorize-avatar">
      <div className="flex items-center gap-3">
        <AvatarImage spec={picked.spec} size={44} />
        <div className="min-w-0 flex-1">
          <div className="text-xs font-semibold">Your avatar on {props.appLabel}</div>
          <div className="text-[11px] text-muted-foreground leading-snug">
            Generated for this app only, so other apps can&apos;t link it to you.
          </div>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          data-testid="authorize-avatar-change"
        >
          {open ? "Done" : "Change"}
        </Button>
      </div>
      {open && (
        <div className="space-y-2">
          <div className="flex flex-wrap gap-2" role="radiogroup" aria-label="Pick your avatar">
            {grid.map((option) => {
              const selected = sameOption(option, picked);
              return (
                <button
                  key={`${option.style}:${option.variant}`}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  aria-label={`Avatar ${option.style} ${option.variant}`}
                  data-testid="authorize-avatar-option"
                  onClick={() => props.onPick(option)}
                  className={cn(
                    "rounded-full p-0.5 border-2 transition-transform hover:-translate-y-0.5",
                    selected ? "border-primary" : "border-transparent",
                  )}
                >
                  <AvatarImage spec={option.spec} size={40} />
                </button>
              );
            })}
          </div>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={props.onShuffle}
            disabled={props.shuffling}
            data-testid="authorize-avatar-shuffle"
          >
            {props.shuffling ? <Loader2 className="size-3.5 animate-spin" /> : <Shuffle className="size-3.5" />}
            Shuffle
          </Button>
        </div>
      )}
    </div>
  );
}
