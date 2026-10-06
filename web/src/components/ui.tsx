"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { ACTION_META, BAND_META } from "@/lib/format";
import type { Action, Band, Completeness, Truth } from "@/lib/types";

/* ------------------------------------------------------------------- shell */
export function Card({
  title,
  children,
  className = "",
  action,
}: {
  title?: string;
  children: ReactNode;
  className?: string;
  action?: ReactNode;
}) {
  return (
    <section
      className={`rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 shadow-[var(--shadow)] ${className}`}
    >
      {(title || action) && (
        <header className="mb-3.5 flex items-center justify-between gap-3">
          {title && <h2 className="eyebrow">{title}</h2>}
          {action}
        </header>
      )}
      {children}
    </section>
  );
}

export function Stat({
  value,
  label,
  tone,
}: {
  value: ReactNode;
  label: string;
  tone?: string;
}) {
  return (
    <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 shadow-[var(--shadow)]">
      <div className="kpi-value" style={tone ? { color: tone } : undefined}>
        {value}
      </div>
      <div className="kpi-label mt-1.5">{label}</div>
    </div>
  );
}

/* ------------------------------------------------------------------- bands */
export function BandTag({ band }: { band: Band | null }) {
  if (!band) return null;
  const m = BAND_META[band];
  return (
    <span className={`pill ${m.pill}`}>
      {/* The marker is not decoration. Red/green encoding fails for a
          significant fraction of readers, so band is carried by shape and
          word as well as by hue. */}
      <span aria-hidden>{m.mark}</span>
      {band}
    </span>
  );
}

/** The recommended next step for a payment.
 *
 *  Carries a shape marker as well as a colour, for the same reason BandTag
 *  does: red/green encoding fails for a significant fraction of readers, and
 *  this is the single most consequential word on the screen. */
export function ActionTag({
  action,
  size = "sm",
}: {
  action: Action | null;
  size?: "sm" | "lg";
}) {
  if (!action) return null;
  const m = ACTION_META[action];
  return (
    <span
      className={`pill ${m.pill} ${
        size === "lg" ? "px-3.5 py-1.5 text-[13px]" : ""
      }`}
      title={m.blurb}
    >
      <span aria-hidden>{m.mark}</span>
      {action}
    </span>
  );
}

export function PriorityNumber({
  value,
  band,
}: {
  value: number | null;
  band: Band | null;
}) {
  return (
    <span
      className="font-mono text-[15px] font-semibold"
      style={{ color: band ? BAND_META[band].color : "var(--faint)" }}
    >
      {value ?? "-"}
    </span>
  );
}

/** Ground truth is an evaluation overlay only. It is always labelled as such
 *  and reaches no detector, rule or score. */
export function TruthTag({ truth }: { truth: Truth | null }) {
  if (!truth)
    return (
      <span className="rounded border border-[var(--border)] px-1.5 font-mono text-[11px] text-[var(--faint)]">
        benign
      </span>
    );
  return (
    <span className="rounded border border-[var(--ok)]/40 px-1.5 font-mono text-[11px] text-[var(--ok)]">
      {truth.role}
      {truth.network ? ` · ${truth.network}` : ""}
    </span>
  );
}

/* -------------------------------------------------------------- absence UX */
/** A missing value is rendered as an explicit absence. "No shared devices" and
 *  "no device data" must never look the same. */
export function NoData({ label = "no data" }: { label?: string }) {
  return (
    <span className="text-[var(--faint)]">
      {label} — absence, not zero
    </span>
  );
}

export function Bar({
  value,
  max = 100,
  color = "var(--accent)",
}: {
  value: number;
  max?: number;
  color?: string;
}) {
  const pct = max > 0 ? Math.max(0, Math.min(100, (value / max) * 100)) : 0;
  return (
    <span className="block h-1.5 overflow-hidden rounded-full bg-[var(--raised)]">
      <span
        className="block h-full rounded transition-[width] duration-500"
        style={{ width: `${pct}%`, background: color }}
      />
    </span>
  );
}

/* ------------------------------------------------------------------ states */
export function Loading({ what = "Loading" }: { what?: string }) {
  return (
    <div className="fig-pulse p-8 text-center text-sm text-[var(--muted)]">
      {what}…
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="p-10 text-center text-sm italic text-[var(--faint)]">
      {children}
    </div>
  );
}

export function ErrorState({
  error,
  hint,
}: {
  error: { message: string; status?: number };
  hint?: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-[var(--color-crit)]/40 bg-[var(--color-crit)]/5 p-4 text-sm">
      <p className="font-semibold text-[var(--color-crit)]">
        {error.status ? `${error.status} — ` : ""}
        {error.message}
      </p>
      {hint && <p className="mt-2 text-[var(--muted)]">{hint}</p>}
    </div>
  );
}

export function Notice({
  children,
  tone = "warn",
}: {
  children: ReactNode;
  tone?: "warn" | "info";
}) {
  const cls =
    tone === "warn"
      ? "border-[var(--med-line)] bg-[var(--med-soft)] text-[var(--med)]"
      : "border-[var(--accent-line)] bg-[var(--accent-soft)] text-[var(--accent)]";
  return (
    <div className={`mt-3 rounded-lg border px-3.5 py-2.5 text-xs ${cls}`}>
      {children}
    </div>
  );
}

/** Every result states whether it was truncated. A tool that silently drops
 *  part of its answer produces false confidence. */
export function CompletenessNote({ c }: { c: Completeness }) {
  if (c.complete)
    return (
      <p className="mt-2 text-xs text-[var(--faint)]">
        Complete within the stated bounds.
      </p>
    );
  const parts = [
    c.branches_truncated ? `${c.branches_truncated} branches cut` : null,
    c.hubs_suppressed ? `${c.hubs_suppressed} hubs suppressed` : null,
    c.nodes_truncated ? `${c.nodes_truncated} nodes not shown` : null,
    c.accounts_truncated ? `${c.accounts_truncated} accounts not shown` : null,
  ].filter(Boolean);
  return (
    <Notice>
      <strong>Truncated.</strong> {parts.join(", ") || "result was bounded"}.
    </Notice>
  );
}

/* ------------------------------------------------------------------ inputs */
export function Field({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) {
  return (
    <label className="flex items-center gap-2 text-xs text-[var(--muted)]">
      {label}
      {children}
    </label>
  );
}

export const inputCls =
  "rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-2 text-sm text-[var(--text)] outline-none transition-colors focus:border-[var(--accent)]";

export function Button({
  children,
  onClick,
  variant = "solid",
  type = "button",
}: {
  children: ReactNode;
  onClick?: () => void;
  variant?: "solid" | "ghost";
  type?: "button" | "submit";
}) {
  // Solid buttons are white-on-accent in both themes: the accent is chosen to
  // carry white text at AA in light and dark, so the label does not need to
  // flip colour with the theme.
  const cls =
    variant === "solid"
      ? "bg-[var(--accent)] text-white font-semibold hover:brightness-110"
      : "border border-[var(--border)] text-[var(--text)] hover:bg-[var(--sunken)]";
  return (
    <button
      type={type}
      onClick={onClick}
      className={`cursor-pointer rounded-lg px-4 py-2 text-sm transition ${cls}`}
    >
      {children}
    </button>
  );
}

export function AccountLink({ id }: { id: string }) {
  return (
    <Link
      href={`/case/${encodeURIComponent(id)}`}
      className="font-[family-name:var(--font-mono)] text-[var(--accent)] hover:underline"
    >
      {id}
    </Link>
  );
}

/** The non-accusatory output contract, restated wherever an assessment is
 *  shown. */
export function Disclaimer({ text }: { text?: string }) {
  return (
    <p className="mt-4 border-t border-[var(--hair)] pt-3 text-xs text-[var(--faint)]">
      {text ??
        "Investigation priority assessment. Not a determination of fraud or of any person's conduct."}
    </p>
  );
}
