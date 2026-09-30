import { cn } from "@/lib/utils";

/* ------------------------------- AreaSpark --------------------------------- */

export function AreaSpark({
  values,
  color = "#22d3ee",
  height = 120,
  className,
}: {
  values: number[];
  color?: string;
  height?: number;
  className?: string;
}) {
  const w = 600;
  const max = Math.max(1, ...values);
  const step = values.length > 1 ? w / (values.length - 1) : w;
  const pts = values.map(
    (v, i) => [i * step, height - (v / max) * (height - 12) - 6] as const,
  );
  const line = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0]},${p[1]}`).join(" ");
  const area = `${line} L${w},${height} L0,${height} Z`;
  const gid = `spark-${color.replace("#", "")}`;
  return (
    <svg
      viewBox={`0 0 ${w} ${height}`}
      className={cn("h-full w-full", className)}
      preserveAspectRatio="none"
    >
      <defs>
        <linearGradient id={gid} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.3" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={area} fill={`url(#${gid})`} />
      <path
        d={line}
        fill="none"
        stroke={color}
        strokeWidth="2.5"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
      {pts.length > 0 && (
        <circle cx={pts[pts.length - 1][0]} cy={pts[pts.length - 1][1]} r="4" fill={color} />
      )}
    </svg>
  );
}

/* --------------------------------- Donut ----------------------------------- */

export function Donut({
  segments,
  size = 128,
  centerLabel,
  centerSub,
}: {
  segments: { value: number; color: string }[];
  size?: number;
  centerLabel?: string;
  centerSub?: string;
}) {
  const total = Math.max(
    1,
    segments.reduce((a, s) => a + s.value, 0),
  );
  const R = 15.9155; // circumference = 100
  let offset = 25;
  return (
    <svg viewBox="0 0 42 42" style={{ width: size, height: size }}>
      <circle
        cx="21"
        cy="21"
        r={R}
        fill="none"
        stroke="var(--grid-line)"
        strokeWidth="6"
      />
      {segments.map((s, i) => {
        const frac = (s.value / total) * 100;
        const el = (
          <circle
            key={i}
            cx="21"
            cy="21"
            r={R}
            fill="none"
            stroke={s.color}
            strokeWidth="6"
            strokeDasharray={`${frac} ${100 - frac}`}
            strokeDashoffset={offset}
            strokeLinecap="butt"
          />
        );
        offset -= frac;
        return el;
      })}
      <text
        x="21"
        y={centerSub ? "20" : "22"}
        textAnchor="middle"
        className="fill-foreground text-[7px] font-semibold"
      >
        {centerLabel ?? String(total)}
      </text>
      {centerSub && (
        <text
          x="21"
          y="25.5"
          textAnchor="middle"
          className="fill-muted-foreground text-[3.2px]"
        >
          {centerSub}
        </text>
      )}
    </svg>
  );
}
