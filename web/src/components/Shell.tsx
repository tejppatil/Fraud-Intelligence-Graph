"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useSummary } from "@/lib/api";

const NAV = [
  { href: "/", label: "Dashboard" },
  { href: "/queue", label: "Queue" },
  { href: "/case", label: "Case" },
  { href: "/trace", label: "Trace" },
  { href: "/network", label: "Network" },
  { href: "/intel", label: "Intel" },
  { href: "/evaluation", label: "Evaluation" },
];

export default function Shell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { data } = useSummary();

  const active = (href: string) =>
    href === "/" ? pathname === "/" : pathname.startsWith(href);

  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-[var(--color-line)] bg-[var(--color-panel)] px-5 py-2.5">
        <Link href="/" className="flex items-baseline gap-2">
          <span className="text-[15px] font-semibold tracking-tight">
            Fraud Intelligence Graph
          </span>
          <span className="text-xs text-[var(--color-dim)]">
            investigator workbench
          </span>
        </Link>

        <nav className="flex gap-1">
          {NAV.map((n) => (
            <Link
              key={n.href}
              href={n.href}
              className={`rounded-md border px-3 py-1.5 text-[13px] transition ${
                active(n.href)
                  ? "border-[var(--color-line)] bg-[var(--color-panel2)] text-[var(--color-ink)]"
                  : "border-transparent text-[var(--color-muted)] hover:bg-[var(--color-panel2)] hover:text-[var(--color-ink)]"
              }`}
            >
              {n.label}
            </Link>
          ))}
        </nav>

        <span className="ml-auto font-mono text-xs text-[var(--color-muted)]">
          {/* The data cut-off is always visible: an interface that hides it
              invites conclusions about a moment it is not describing. */}
          {data?.as_of ? `data as of ${data.as_of}` : ""}
        </span>
      </header>

      <main className="flex-1 p-5">{children}</main>

      <footer className="border-t border-[var(--color-line)] px-5 py-2 text-[11px] text-[var(--color-dim)]">
        Investigation priority assessments only. No automated adverse action is
        taken at any layer; every workflow terminates at a human decision.
      </footer>
    </div>
  );
}
