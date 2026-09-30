import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import type { RiskLevel } from "@/lib/scanner/engine";
import {
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  MinusCircle,
} from "lucide-react";

const LEVEL_META: Record<
  RiskLevel,
  { label: string; badge: string; icon: typeof ShieldCheck }
> = {
  HIGH: {
    label: "High Risk",
    badge: "bg-crit/10 text-crit border-crit/25",
    icon: ShieldX,
  },
  MEDIUM: {
    label: "Medium Risk",
    badge: "bg-warn/10 text-warn border-warn/25",
    icon: ShieldAlert,
  },
  LOW: {
    label: "Low Risk",
    badge: "bg-secondary text-secondary-foreground border-border",
    icon: MinusCircle,
  },
  SAFE: {
    label: "Safe",
    badge: "bg-ok/10 text-ok border-ok/25",
    icon: ShieldCheck,
  },
};

const SIZES = {
  sm: "px-2 py-0.5 text-[10px]",
  md: "px-2.5 py-1 text-xs",
} as const;

export function RiskBadge({
  level,
  size = "md",
  className,
}: {
  level: RiskLevel;
  size?: keyof typeof SIZES;
  className?: string;
}) {
  const meta = LEVEL_META[level];
  const Icon = meta.icon;
  return (
    <Badge
      variant="outline"
      className={cn(
        "rounded-full border font-semibold tracking-wide",
        SIZES[size],
        meta.badge,
        className,
      )}
    >
      <Icon className={size === "sm" ? "size-3" : "size-3.5"} />
      {meta.label}
    </Badge>
  );
}
