import * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

const badgeVariants = cva(
  'inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap select-none',
  {
    variants: {
      variant: {
        active: 'bg-emerald-500/16 text-emerald-400',
        paused: 'bg-amber-500/16 text-amber-400',
        neutral: 'bg-white/10 text-white/60',
        sky: 'bg-sky-500/18 text-sky-300',
        purple: 'bg-purple-500/20 text-purple-300'
      }
    },
    defaultVariants: {
      variant: 'neutral'
    }
  }
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
