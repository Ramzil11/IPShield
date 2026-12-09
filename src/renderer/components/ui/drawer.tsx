import * as React from 'react';
import * as DialogPrimitive from '@radix-ui/react-dialog';
import { ChevronLeft, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

export const Drawer = DialogPrimitive.Root;
export const DrawerTrigger = DialogPrimitive.Trigger;
export const DrawerPortal = DialogPrimitive.Portal;
export const DrawerClose = DialogPrimitive.Close;

export const DrawerOverlay = React.forwardRef<
  React.ComponentRef<typeof DialogPrimitive.Overlay>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Overlay>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Overlay
    ref={ref}
    className={cn(
      // Solid alpha scrim without CSS backdrop-blur so macOS vibrancy under-window never double-blurs
      'sheet-overlay fixed inset-0 z-40 bg-black/54',
      className
    )}
    {...props}
  />
));
DrawerOverlay.displayName = 'DrawerOverlay';

export const DrawerContent = React.forwardRef<
  React.ComponentRef<typeof DialogPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Content>
>(({ className, children, ...props }, ref) => (
  <DrawerPortal>
    <DrawerOverlay />
    <DialogPrimitive.Content
      ref={ref}
      aria-describedby={undefined}
      className={cn(
        'sheet-content fixed inset-x-0 bottom-0 z-50 flex max-h-[86vh] flex-col overflow-hidden rounded-t-[18px] border-t border-white/16 bg-surface-sheet px-4 pt-2.5 pb-4 text-slate-50 shadow-[0_-10px_28px_rgba(0,0,0,0.48)] outline-none',
        className
      )}
      {...props}
    >
      <div className="mx-auto mb-2.5 h-1 w-9 shrink-0 rounded-full bg-white/20" />
      {children}
    </DialogPrimitive.Content>
  </DrawerPortal>
));
DrawerContent.displayName = 'DrawerContent';

export function DrawerHeader({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn('mb-2.5 flex min-h-7 shrink-0 items-center justify-between gap-2', className)}
      {...props}
    />
  );
}

export const DrawerTitle = React.forwardRef<
  React.ComponentRef<typeof DialogPrimitive.Title>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Title>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Title
    ref={ref}
    className={cn('truncate text-[14.5px] font-bold tracking-tight text-white', className)}
    {...props}
  />
));
DrawerTitle.displayName = 'DrawerTitle';

export function DrawerCloseButton({
  onClick,
  className
}: {
  onClick: () => void;
  className?: string;
}) {
  return (
    <Button
      variant="icon"
      size="icon"
      onClick={onClick}
      aria-label="Закрыть"
      className={cn('shrink-0', className)}
    >
      <X className="size-3.5" />
    </Button>
  );
}

export function DrawerBackButton({
  onClick,
  label = 'Назад',
  className
}: {
  onClick: () => void;
  label?: string;
  className?: string;
}) {
  return (
    <Button
      variant="ghost"
      size="icon"
      onClick={onClick}
      aria-label={label}
      title={label}
      className={cn('-ml-1 shrink-0 rounded-md text-white/60 hover:bg-transparent hover:text-white', className)}
    >
      <ChevronLeft className="size-5" />
    </Button>
  );
}
