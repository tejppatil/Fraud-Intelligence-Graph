"use client";

import Link from "next/link";
import { useState } from "react";
import { reviewHeld, useHeldQueue } from "@/lib/api";
import { BAND_META, rupees } from "@/lib/format";
import {
  AccountLink,
  BandTag,
  Button,
  Card,
  Empty,
  ErrorState,
  Loading,
  Notice,
  Stat,
  inputCls,
} from "@/components/ui";
import type { HeldPayment } from "@/lib/types";

/** Payments the platform stopped and reserved, waiting on a person.
 *
 *  This is a work queue, not a reading list. Every row is somebody's money
 *  sitting still because an automated control decided it should, and the cost
 *  of a wrong hold is measured in how long it lasted -- which is why the age
 *  is the second thing on each row and why it goes red as it grows.
 *
 *  Releasing or rejecting requires a reason. Who did it is not asked for: it
 *  is resolved from the signed-in session by the server and written into
 *  `txn_reviews` there. This page used to collect the reviewer's name in a
 *  text box, which looked like accountability while being a string anybody
 *  could type -- including somebody else's name, on an endpoint that needed no
 *  credential at all.
 */
export default function HeldPage() {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const { data, error: loadError, isLoading, mutate } = useHeldQueue();

  if (loadError) return <ErrorState error={loadError} />;
  if (isLoading && !data) return <Loading what="Loading held payments" />;
  if (!data) return null;

  async function act(
    row: HeldPayment,
    action: "release" | "reject",
    reason: string,
  ) {
    if (reason.trim().length < 3) {
      setError("A reason is required. It is the record of why this was overturned.");
      return;
    }
    setError(null);
    setBusy(row.transaction_id);
    try {
      await reviewHeld(row.transaction_id, action, reason.trim());
      await mutate();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Review failed");
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3">
        <Stat label="Payments held" value={String(data.total)} />
        <Stat
          label="Value reserved"
          value={rupees(data.reserved_paise)}
          tone="var(--med)"
        />
        <Stat
          label="Oldest hold"
          value={
            data.rows.length
              ? formatAge(Math.max(...data.rows.map((r) => r.held_for_seconds)))
              : "—"
          }
          tone={
            data.rows.some((r) => r.held_for_seconds > 900)
              ? "var(--crit)"
              : undefined
          }
        />
      </div>

      {error ? <Notice>{error}</Notice> : null}

      <Card
        title={`Awaiting review (${data.rows.length})`}
        action={
          <span className="eyebrow">funds reserved, not delivered</span>
        }
      >
        {data.rows.length === 0 ? (
          <Empty>
            Nothing is held. Payments the platform stops appear here with the
            reasons that stopped them.
          </Empty>
        ) : (
          <ul className="space-y-3">
            {data.rows.map((row) => (
              <HeldRow
                key={row.transaction_id}
                row={row}
                busy={busy === row.transaction_id}
                onAct={act}
              />
            ))}
          </ul>
        )}
      </Card>

      <p className="text-[11px] text-[var(--faint)]">
        A held payment is a decision about one transaction, not a finding about
        the person who attempted it. Releasing one is an ordinary outcome, not
        an admission of error.
      </p>
    </div>
  );
}

function HeldRow({
  row,
  busy,
  onAct,
}: {
  row: HeldPayment;
  busy: boolean;
  onAct: (
    row: HeldPayment,
    action: "release" | "reject",
    reason: string,
  ) => void;
}) {
  const [reason, setReason] = useState("");
  const stale = row.held_for_seconds > 900;

  return (
    <li className="rounded-xl border border-[var(--border)] bg-[var(--sunken)] p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-3">
        <div>
          <span className="font-[family-name:var(--font-display)] text-[19px] font-bold tnum">
            {rupees(row.amount_paise)}
          </span>
          <span className="ml-2.5 text-xs text-[var(--muted)]">
            <AccountLink id={row.src_account_id} />
            <span aria-hidden> → </span>
            <AccountLink id={row.dst_account_id} />
            <span className="ml-1.5">· {row.channel}</span>
          </span>
        </div>
        <div className="flex items-center gap-2">
          <span
            className={`pill ${stale ? "pill-crit" : "pill-mute"}`}
            title="How long this payment has been stopped"
          >
            held {formatAge(row.held_for_seconds)}
          </span>
          <span
            className="font-mono text-[13px] font-semibold"
            style={{ color: BAND_META[row.band].color }}
          >
            {row.priority}
          </span>
          <BandTag band={row.band} />
        </div>
      </div>

      {row.degraded ? (
        <Notice>
          Decided while the risk engine was unavailable, under the standing
          fallback policy rather than on the evidence.
        </Notice>
      ) : null}

      <ol className="mt-3 space-y-1.5">
        {row.reasons.map((r, i) => (
          <li key={i} className="flex gap-2 text-xs">
            <span className="font-mono text-[var(--faint)]">{i + 1}.</span>
            <span className="flex-1">{r.text}</span>
            <span className="font-mono text-[var(--faint)]">
              +{r.contribution.toFixed(1)}
            </span>
          </li>
        ))}
      </ol>

      <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-[var(--hair)] pt-3">
        <input
          className={`${inputCls} min-w-0 flex-1`}
          placeholder="Reason for your decision (recorded)"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          aria-label={`Reason for ${row.transaction_id}`}
        />
        <Button onClick={() => onAct(row, "release", reason)}>
          {busy ? "…" : "Release"}
        </Button>
        <button
          onClick={() => onAct(row, "reject", reason)}
          disabled={busy}
          className="cursor-pointer rounded-lg border border-[var(--crit-line)] bg-[var(--crit-soft)] px-4 py-2 text-sm font-semibold text-[var(--crit)] transition hover:brightness-105 disabled:opacity-50"
        >
          Reject
        </button>
        <Link
          href={`/transaction/${row.transaction_id}`}
          className="text-xs text-[var(--accent)] hover:underline"
        >
          full case file
        </Link>
      </div>
    </li>
  );
}

function formatAge(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
  return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
}
