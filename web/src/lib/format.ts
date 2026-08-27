import type { Band } from "./types";

/** Band presentation. The marker exists so that band is legible without
 *  relying on colour. */
export const BAND_META: Record<
  Band,
  { mark: string; color: string; text: string; ring: string }
> = {
  CRITICAL: {
    mark: "◆",
    color: "var(--color-crit)",
    text: "text-[var(--color-crit)]",
    ring: "border-[var(--color-crit)]",
  },
  HIGH: {
    mark: "▲",
    color: "var(--color-high)",
    text: "text-[var(--color-high)]",
    ring: "border-[var(--color-high)]",
  },
  ELEVATED: {
    mark: "●",
    color: "var(--color-elev)",
    text: "text-[var(--color-elev)]",
    ring: "border-[var(--color-elev)]",
  },
  MODERATE: {
    mark: "○",
    color: "var(--color-mod)",
    text: "text-[var(--color-mod)]",
    ring: "border-[var(--color-mod)]",
  },
  LOW: {
    mark: "·",
    color: "var(--color-low)",
    text: "text-[var(--color-low)]",
    ring: "border-[var(--color-low)]",
  },
};

export const BAND_ORDER: Band[] = [
  "CRITICAL",
  "HIGH",
  "ELEVATED",
  "MODERATE",
  "LOW",
];

/** Money is stored as integer paise throughout, so formatting is the only
 *  place it becomes a decimal. */
export function rupees(paise: number | null | undefined): string {
  if (paise === null || paise === undefined) return "no data";
  const r = paise / 100;
  if (Math.abs(r) >= 1e7) return `Rs. ${(r / 1e7).toFixed(2)} cr`;
  if (Math.abs(r) >= 1e5) return `Rs. ${(r / 1e5).toFixed(2)} L`;
  return `Rs. ${r.toLocaleString("en-IN", { maximumFractionDigits: 0 })}`;
}

export function duration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "no data";
  if (seconds < 90) return `${Math.round(seconds)} s`;
  if (seconds < 5400) return `${(seconds / 60).toFixed(0)} min`;
  if (seconds < 172800) return `${(seconds / 3600).toFixed(1)} h`;
  return `${(seconds / 86400).toFixed(1)} d`;
}

export function percent(x: number | null | undefined, digits = 0): string {
  if (x === null || x === undefined) return "no data";
  return `${(x * 100).toFixed(digits)}%`;
}

export function compact(n: number | null | undefined): string {
  if (n === null || n === undefined) return "-";
  return n.toLocaleString("en-IN");
}

export function shortTime(iso: string | null | undefined): string {
  if (!iso) return "-";
  return iso.replace("T", " ").replace("Z", "");
}
