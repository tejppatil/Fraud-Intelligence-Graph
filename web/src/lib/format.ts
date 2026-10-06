import type { Action, Band } from "./types";

/** Band presentation. The marker exists so that band is legible without
 *  relying on colour. */
export const BAND_META: Record<
  Band,
  { mark: string; pill: string; color: string; text: string; ring: string }
> = {
  CRITICAL: {
    mark: "◆",
    pill: "pill-crit",
    color: "var(--color-crit)",
    text: "text-[var(--color-crit)]",
    ring: "border-[var(--color-crit)]",
  },
  HIGH: {
    mark: "▲",
    pill: "pill-high",
    color: "var(--color-high)",
    text: "text-[var(--color-high)]",
    ring: "border-[var(--color-high)]",
  },
  ELEVATED: {
    mark: "●",
    pill: "pill-med",
    color: "var(--color-elev)",
    text: "text-[var(--color-elev)]",
    ring: "border-[var(--color-elev)]",
  },
  MODERATE: {
    mark: "○",
    pill: "pill-info",
    color: "var(--color-mod)",
    text: "text-[var(--color-mod)]",
    ring: "border-[var(--color-mod)]",
  },
  LOW: {
    mark: "·",
    pill: "pill-mute",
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

/** Recommended action presentation.
 *
 *  An action is what the platform suggests happens next, not a finding about
 *  anyone. Like bands, each carries a marker so it is legible without colour,
 *  and the ordering below is the ordering used everywhere it is displayed. */
export const ACTION_META: Record<
  Action,
  {
    mark: string;
    pill: string;
    color: string;
    text: string;
    ring: string;
    blurb: string;
  }
> = {
  HOLD: {
    mark: "◆",
    pill: "pill-crit",
    color: "var(--color-crit)",
    text: "text-[var(--color-crit)]",
    ring: "border-[var(--color-crit)]",
    blurb: "Recommend a person look before the money moves",
  },
  REVIEW: {
    mark: "▲",
    pill: "pill-high",
    color: "var(--color-high)",
    text: "text-[var(--color-high)]",
    ring: "border-[var(--color-high)]",
    blurb: "Route to an analyst",
  },
  MONITOR: {
    mark: "●",
    pill: "pill-info",
    color: "var(--color-elev)",
    text: "text-[var(--color-elev)]",
    ring: "border-[var(--color-elev)]",
    blurb: "Worth watching, not worth stopping",
  },
  CLEAR: {
    mark: "·",
    pill: "pill-ok",
    color: "var(--color-low)",
    text: "text-[var(--color-low)]",
    ring: "border-[var(--color-low)]",
    blurb: "Nothing evaluated came back unusual",
  },
};

export const ACTION_ORDER: Action[] = ["HOLD", "REVIEW", "MONITOR", "CLEAR"];

/** Confidence is in the assessment, not in any claim about a person: it says
 *  how much of the available evidence was actually observable. */
export function confidenceLabel(c: number | null | undefined): string {
  if (c === null || c === undefined) return "no data";
  if (c >= 0.75) return "well-evidenced";
  if (c >= 0.55) return "partly evidenced";
  return "thinly evidenced";
}
