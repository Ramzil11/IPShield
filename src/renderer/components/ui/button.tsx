import * as React from 'react';
import { Slot } from '@radix-ui/react-slot';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

const buttonVariants = cva(
  'inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-[10px] text-xs font-semibold transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500/60 disabled:pointer-events-none disabled:opacity-45 cursor-pointer select-none',
  {
    variants: {
      variant: {
        default: 'bg-accent text-white hover:brightness-110 active:scale-[0.99]',
        emerald: 'bg-emerald-solid text-white hover:brightness-110 active:scale-[0.99]',
        subtle:
          'border border-white/15 bg-white/12 text-white hover:bg-white/20 active:scale-[0.99]',
        allowed:
          'border border-emerald-400/40 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25',
        partial:
          'border border-amber-400/45 bg-amber-500/18 text-amber-200 hover:bg-amber-500/28',
        amber:
          'border border-amber-400/45 bg-amber-500/25 text-amber-100 hover:bg-amber-500/35',
        pill:
          'rounded-full border border-white/12 bg-white/[0.065] text-white/90 hover:bg-white/[0.13] hover:text-white',
        ghost: 'text-white/65 hover:bg-white/10 hover:text-white',
        icon:
          'border border-white/10 bg-white/[0.07] text-white/70 hover:bg-white/15 hover:text-white',
        danger: 'text-rose-400 hover:text-rose-300 hover:underline px-0 py-0 h-auto',
        linkSky:
          'rounded px-1 py-0.5 h-auto text-[11.5px] text-sky-400 hover:bg-sky-500/15 disabled:text-white/30 disabled:opacity-100',
        linkMuted:
          'rounded px-1 py-0.5 h-auto text-[11.5px] text-white/60 hover:bg-white/10 hover:text-white disabled:text-white/30 disabled:opacity-100',
        solidSky: 'rounded-[8px] bg-sky-400 text-slate-950 hover:opacity-90',
        solidEmerald: 'rounded-[8px] bg-emerald-400 text-slate-950 hover:opacity-90',
        solidRose: 'rounded-[8px] bg-rose-400 text-slate-950 hover:opacity-90',
        tagSky:
          'rounded-[6px] border border-sky-400/30 bg-sky-400/14 font-mono text-sky-300 hover:bg-sky-400/24'
      },
      size: {
        default: 'h-8 px-3',
        sm: 'h-7 px-2.5 text-[11.5px]',
        xs: 'h-6.5 px-2.5 text-[11px]',
        lg: 'h-9 px-4 text-[13px]',
        icon: 'size-6 rounded-[7px] p-0',
        pill: 'h-7 px-2.5 text-[11.5px]',
        tag: 'h-auto gap-0.5 px-1.5 py-0.5 text-[11px]',
        none: ''
      }
    },
    defaultVariants: {
      variant: 'default',
      size: 'default'
    }
  }
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, type = 'button', ...props }, ref) => {
    const Comp = asChild ? Slot : 'button';
    return (
      <Comp
        ref={ref}
        type={asChild ? undefined : type}
        className={cn(buttonVariants({ variant, size, className }))}
        {...props}
      />
    );
  }
);
Button.displayName = 'Button';
