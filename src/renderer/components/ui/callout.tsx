import * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

const calloutVariants = cva(
  'flex shrink-0 rounded-[11px] border text-[11.5px] leading-snug',
  {
    variants: {
      variant: {
        info: 'border-sky-400/28 bg-accent/12 text-sky-200',
        warning: 'border-amber-400/32 bg-amber-500/10 text-amber-200',
        danger: 'border-rose-400/35 bg-rose-500/12 text-rose-200'
      },
      layout: {
        inline: 'items-start gap-2 px-2.5 py-2',
        row: 'items-center justify-between gap-2.5 px-3 py-2',
        stack: 'flex-col gap-2 px-2.5 py-2.5'
      }
    },
    defaultVariants: {
      variant: 'info',
      layout: 'inline'
    }
  }
);

export interface CalloutProps
  extends React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof calloutVariants> {}

export function Callout({ className, variant, layout, ...props }: CalloutProps) {
  return <div className={cn(calloutVariants({ variant, layout }), className)} {...props} />;
}
