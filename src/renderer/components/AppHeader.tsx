import { ChevronRight } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

interface AppHeaderProps {
  ipsCount: number;
  ipSheetOpen: boolean;
  onOpenIps: () => void;
}

export function AppHeader({ ipsCount, ipSheetOpen, onOpenIps }: AppHeaderProps) {
  const isMac = window.ipshield?.platform === 'darwin';

  return (
    <header
      className={cn(
        'app-drag flex h-11 shrink-0 items-center justify-between border-b border-white/[0.07] pr-3.5',
        isMac ? 'pl-[76px]' : 'pl-4'
      )}
    >
      <span className="text-[14px] font-bold tracking-tight text-white/95">
        IPShield
      </span>

      <Button
        variant="pill"
        size="pill"
        onClick={onOpenIps}
        className={cn(
          'no-drag gap-1',
          ipSheetOpen && 'border-accent/50 bg-accent/20 text-sky-300'
        )}
      >
        <span>Список IP ({ipsCount})</span>
        <ChevronRight className="size-3.5 opacity-70" />
      </Button>
    </header>
  );
}
