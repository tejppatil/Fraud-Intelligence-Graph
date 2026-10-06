"use client";

import { useEffect, useState } from "react";
import { currentInvestigator, issueAppLogin } from "@/lib/api";
import type { IssuedLogin } from "@/lib/types";

/** Issue a FigPay login for an account that already exists.
 *
 *  Supervisor-only, and rendered only for supervisors: the server refuses an
 *  analyst regardless, but a button that always answers 403 teaches nothing.
 *
 *  The PIN is shown once, here, and never again -- the server keeps only its
 *  hash. The panel says so, because a supervisor who closes it without
 *  writing the PIN down has to re-issue, and should know that before closing.
 */
export default function IssueLogin({ account }: { account: string }) {
  const [role, setRole] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [issued, setIssued] = useState<IssuedLogin | null>(null);

  useEffect(() => {
    currentInvestigator().then((who) => setRole(who?.role ?? null));
  }, []);

  if (role !== "SUPERVISOR") return null;

  async function issue(reissue: boolean) {
    setBusy(true);
    setError(null);
    try {
      setIssued(await issueAppLogin(account, reissue));
    } catch (e) {
      const message = e instanceof Error ? e.message : "Could not issue a login";
      setError(message);
    } finally {
      setBusy(false);
    }
  }

  const alreadyIssued = error?.includes("already has an issued login");

  return (
    <div className="mt-4 rounded-lg border border-[var(--border)] p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="text-sm font-semibold">FigPay login</div>
          <p className="text-xs text-[var(--muted)]">
            Lets a phone sign in to this account. The phone will hold it as an
            account <em>added</em> to it, which the device checks report.
          </p>
        </div>
        {!issued && (
          <button
            type="button"
            disabled={busy}
            onClick={() => issue(Boolean(alreadyIssued))}
            className="rounded-md bg-[var(--accent)] px-3 py-1.5 text-xs font-semibold text-white hover:brightness-110 disabled:opacity-60"
          >
            {busy ? "Issuing…" : alreadyIssued ? "Re-issue (new PIN)" : "Issue app login"}
          </button>
        )}
      </div>

      {error && (
        <p role="alert" className="mt-2 text-xs text-[var(--high)]">
          {error}
          {alreadyIssued && " Re-issuing replaces the PIN; the old one stops working."}
        </p>
      )}

      {issued && (
        <div role="status" className="mt-3 rounded-md border border-[var(--accent-line)] bg-[var(--accent-soft)] p-3">
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-[var(--muted)]">Phone number</dt>
            <dd className="font-mono font-semibold">{issued.phone}</dd>
            <dt className="text-[var(--muted)]">PIN</dt>
            <dd className="font-mono text-lg font-semibold tracking-[0.2em]">{issued.pin}</dd>
            <dt className="text-[var(--muted)]">UPI ID</dt>
            <dd className="font-mono">{issued.vpa ?? "—"}</dd>
          </dl>
          <p className="mt-2 text-xs text-[var(--muted)]">
            Write the PIN down now. It is shown once and stored only as a hash;
            to get a new one, re-issue. On the phone: open FigPay, choose{" "}
            <strong>Sign in</strong>, and enter this number and PIN.
          </p>
          <button
            type="button"
            onClick={() => setIssued(null)}
            className="mt-2 text-xs text-[var(--accent)] hover:underline"
          >
            I have noted it — hide
          </button>
        </div>
      )}
    </div>
  );
}
