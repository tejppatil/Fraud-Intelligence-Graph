"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { useQueue, useSummary } from "@/lib/api";
import { BAND_ORDER } from "@/lib/format";
import QueueTable from "@/components/QueueTable";
import { Card, ErrorState, Loading, inputCls } from "@/components/ui";

/** `useSearchParams` needs a Suspense boundary, as on the trace page. */
export default function QueuePage() {
  return (
    <Suspense fallback={<Loading />}>
      <QueueInner />
    </Suspense>
  );
}

function QueueInner() {
  // A rule's firing count on the Rules page links here as ?rule=RULE-005, so
  // the queue shows exactly the accounts that rule is firing on.
  const rule = useSearchParams().get("rule") ?? undefined;
  const [limit, setLimit] = useState(50);
  const [band, setBand] = useState("");
  const [search, setSearch] = useState("");
  const [applied, setApplied] = useState("");

  const summary = useSummary();
  const { data, error, isLoading } = useQueue({
    limit,
    band: band || undefined,
    q: applied || undefined,
    rule,
  });

  return (
    <div className="space-y-4">
      {rule && (
        <p className="text-sm">
          Showing accounts{" "}
          <Link href={`/rules#${rule}`} className="font-mono text-[var(--accent)] hover:underline">
            {rule}
          </Link>{" "}
          fired on in the latest analysis.{" "}
          <Link href="/queue" className="text-[var(--accent)] hover:underline">
            Show the whole queue
          </Link>
        </p>
      )}
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setApplied(search.trim());
        }}
      >
        <input
          className={`${inputCls} w-56`}
          placeholder="filter by account id"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          className={inputCls}
          value={band}
          onChange={(e) => setBand(e.target.value)}
        >
          <option value="">all bands</option>
          {BAND_ORDER.map((b) => (
            <option key={b}>{b}</option>
          ))}
        </select>
        <select
          className={inputCls}
          value={limit}
          onChange={(e) => setLimit(Number(e.target.value))}
        >
          {[25, 50, 100, 250].map((n) => (
            <option key={n} value={n}>
              {n} rows
            </option>
          ))}
        </select>
        <button
          type="submit"
          className="cursor-pointer rounded-md bg-[var(--accent)] px-3.5 py-1.5 text-sm font-semibold text-[#04121f] hover:brightness-110"
        >
          Apply
        </button>
        {data && (
          <span className="text-xs text-[var(--muted)]">
            {data.data.length} accounts
          </span>
        )}
      </form>

      <Card>
        {error ? (
          <ErrorState error={error} />
        ) : isLoading || !data ? (
          <Loading what="Loading queue" />
        ) : (
          <QueueTable
            rows={data.data}
            showTruth={summary.data?.data.has_ground_truth ?? false}
          />
        )}
      </Card>

      <p className="text-xs text-[var(--faint)]">
        The queue is ordered by investigation priority. Working down it is the
        intended interaction, which is why precision at small k matters more
        than global accuracy.
      </p>
    </div>
  );
}
