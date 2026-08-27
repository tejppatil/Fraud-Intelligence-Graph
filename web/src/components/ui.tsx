"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { BAND_META } from "@/lib/format";
import type { Band, Completeness, Truth } from "@/lib/types";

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
      className={`rounded-lg border border-[var(--color-line)] bg-[var(--color-panel)] p-4 ${className}`}
    >
      {(title || action) && (
        <header className="mb-3 flex items-center justify-between gap-3">
          {title && (
            <h2 className="text-[11px] font-semibold uppercase tracking-wider text-[var(--color-muted)]">
              {title}
            </h2>
          )}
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
    <div className="rounded-lg border border-[var(--color-line)] bg-[var(--color-panel)] p-4">
      <div
        className="font-mono text-2xl font-semibold"
        style={tone ? { color: tone } : undefined}
      >
        {value}
      </div>
      <div className="mt-1 text-xs text-[var(--color-muted)]">{label}</div>
    </div>
  );
}

/* ------------------------------------------------------------------- bands */
export function BandTag({ band }: { band: Band | null }) {
  if (!band) return null;
  const m = BAND_META[band];
  return (
    <span
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded border px-2 py-0.5 text-[11px] font-semibold tracking-wide ${m.text} ${m.ring}`}
    >
      <span aria-hidden>{m.mark}</span>
      {band}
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
      style={{ color: band ? BAND_META[band].color : "var(--color-dim)" }}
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
      <span className="rounded border border-[var(--color-line)] px-1.5 font-mono text-[11px] text-[var(--color-dim)]">
        benign
      </span>
    );
  return (
    <span className="rounded border border-[var(--color-ok)]/40 px-1.5 font-mono text-[11px] text-[var(--color-ok)]">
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
    <span className="italic text-[var(--color-dim)]">
      {label} — absence, not zero
    </span>
  );
}

export function Bar({
  value,
  max = 100,
  color = "var(--color-accent)",
}: {
  value: number;
  max?: number;
  color?: string;
}) {
  const pct = max > 0 ? Math.max(0, Math.min(100, (value / max) * 100)) : 0;
  return (
    <span className="block h-1.5 overflow-hidden rounded bg-[var(--color-panel2)]">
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
    <div className="fig-pulse p-8 text-center text-sm text-[var(--color-muted)]">
      {what}…
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="p-10 text-center text-sm italic text-[var(--color-dim)]">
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
      {hint && <p className="mt-2 text-[var(--color-muted)]">{hint}</p>}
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
      ? "border-[var(--color-elev)]/30 bg-[var(--color-elev)]/8 text-[var(--color-elev)]"
      : "border-[var(--color-accent)]/30 bg-[var(--color-accent)]/8 text-[var(--color-accent)]";
  return (
    <div className={`mt-3 rounded-md border px-3 py-2 text-xs ${cls}`}>
      {children}
    </div>
  );
}

/** Every result states whether it was truncated. A tool that silently drops
 *  part of its answer produces false confidence. */
export function CompletenessNote({ c }: { c: Completeness }) {
  if (c.complete)
    return (
      <p className="mt-2 text-xs text-[var(--color-dim)]">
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
    <label className="flex items-center gap-2 text-xs text-[var(--color-muted)]">
      {label}
      {children}
    </label>
  );
}

export const inputCls =
  "rounded-md border border-[var(--color-line)] bg-[var(--color-panel2)] px-2.5 py-1.5 text-sm text-[var(--color-ink)] outline-none focus:border-[var(--color-accent)]";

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
  const cls =
    variant === "solid"
      ? "bg-[var(--color-accent)] text-[#04121f] font-semibold hover:brightness-110"
      : "border border-[var(--color-line)] text-[var(--color-ink)] hover:bg-[var(--color-panel2)]";
  return (
    <button
      type={type}
      onClick={onClick}
      className={`cursor-pointer rounded-md px-3.5 py-1.5 text-sm transition ${cls}`}
    >
      {children}
    </button>
  );
}

export function AccountLink({ id }: { id: string }) {
  return (
    <Link
      href={`/case/${encodeURIComponent(id)}`}
      className="font-mono text-[var(--color-accent)] hover:underline"
    >
      {id}
    </Link>
  );
}

/** The non-accusatory output contract, restated wherever an assessment is
 *  shown. */
export function Disclaimer({ text }: { text?: string }) {
  return (
    <p className="mt-4 text-xs text-[var(--color-dim)]">
      {text ??
        "Investigation priority assessment. Not a determination of fraud or of any person's conduct."}
    </p>
  );
}
