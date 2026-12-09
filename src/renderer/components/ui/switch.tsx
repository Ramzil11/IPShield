import * as React from 'react';
import { cn } from '@/lib/utils';

export interface SwitchProps {
  checked: boolean;
  className?: string;
}

/**
 * Pure visual iOS/macOS-style switch indicator meant to live inside an interactive
 * button with `role="switch"` and `aria-checked`, or used standalone.
 */
export function SwitchTrack({ checked, className }: SwitchProps) {
  return (
    <span
      aria-hidden="true"
      className={cn(
        'relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors',
        checked ? 'bg-emerald-500' : 'bg-white/20',
        className
      )}
    >
      <span
        className={cn(
          'size-4 rounded-full bg-white shadow transition-transform',
          checked ? 'translate-x-4.5' : 'translate-x-0.5'
        )}
      />
    </span>
  );
}

export interface SwitchCardProps
  extends Omit<React.ButtonHTMLAttributes<HTMLButtonElement>, 'onChange'> {
  checked: boolean;
  title: string;
  description?: string;
}

export function SwitchCard({
  checked,
  title,
  description,
  className,
  ...props
}: SwitchCardProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      className={cn(
        'flex w-full shrink-0 cursor-pointer items-center justify-between gap-2.5 rounded-[11px] border px-2.5 py-2 text-left transition-colors disabled:opacity-50',
        checked
          ? 'border-emerald-400/32 bg-emerald-500/10'
          : 'border-white/[0.09] bg-white/[0.045] hover:bg-white/[0.08]',
        className
      )}
      {...props}
    >
      <div className="min-w-0 flex-1">
        <div className="text-[12px] font-semibold text-white">{title}</div>
        {description && (
          <div className="mt-0.5 text-[11px] leading-snug text-white/55">{description}</div>
        )}
      </div>
      <SwitchTrack checked={checked} />
    </button>
  );
}
