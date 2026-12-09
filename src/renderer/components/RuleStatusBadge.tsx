import { Pause } from 'lucide-react';
import { Badge } from '@/components/ui/badge';

interface RuleStatusBadgeProps {
  allowed: boolean;
  className?: string;
}

export function RuleStatusBadge({ allowed, className }: RuleStatusBadgeProps) {
  if (allowed) {
    return (
      <Badge variant="active" className={className}>
        <span className="size-1.5 rounded-full bg-emerald-400" />
        Активен
      </Badge>
    );
  }
  return (
    <Badge variant="paused" className={className}>
      <Pause className="size-2.5 fill-current" />
      На паузе
    </Badge>
  );
}
