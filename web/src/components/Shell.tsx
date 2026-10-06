"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import {
  currentInvestigator,
  signOut,
  useLiveFeed,
  useSummary,
  type Investigator,
} from "@/lib/api";

/** Nav is grouped rather than a flat list of nine.
 *
 *  "Monitor" is what is happening now, "Investigate" is what you do about it,
 *  "Measure" is how well the platform is doing. A reader who has never seen
 *  this tool can tell from the grouping which view answers which question,
 *  which a single undifferentiated row of tabs cannot. */
const NAV_GROUPS: { title: string; items: { href: string; label: string; glyph: string }[] }[] = [
  {
    title: "Monitor",
    items: [
      { href: "/", label: "Dashboard", glyph: "◧" },
      { href: "/live", label: "Live payments", glyph: "◈" },
      { href: "/held", label: "Held for review", glyph: "⏸" },
      { href: "/chains", label: "Mule chains", glyph: "⛓" },
      { href: "/queue", label: "Queue", glyph: "≡" },
    ],
  },
  {
    title: "Investigate",
    items: [
      { href: "/case", label: "Case file", glyph: "▤" },
      { href: "/trace", label: "Money trail", glyph: "⇉" },
      { href: "/network", label: "Network", glyph: "⬡" },
      { href: "/intel", label: "Digital origin", glyph: "◎" },
    ],
  },
  {
    title: "Measure",
    items: [
      { href: "/rules", label: "Rules & policy", glyph: "§" },
      { href: "/evaluation", label: "Evaluation", glyph: "◑" },
    ],
  },
];

export default function Shell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { data } = useSummary();
  const [navOpen, setNavOpen] = useState(false);

  // Who is signed in. Shown in the header because every release and rejection
  // is recorded against this account, and an investigator about to overturn a
  // machine decision should be able to see whose name will be on it.
  const [who, setWho] = useState<Investigator | null>(null);
  useEffect(() => {
    currentInvestigator().then(setWho);
  }, []);

  // The header carries a live count so the operator can see the platform is
  // receiving traffic without leaving whatever view they are on.
  const feed = useLiveFeed({ limit: 1 });
  const pending = feed.data?.rescore;

  const active = (href: string) =>
    href === "/" ? pathname === "/" : pathname.startsWith(href);

  return (
    <div className="flex min-h-screen bg-[var(--page)]">
      {/* ------------------------------------------------------- sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-30 w-[244px] shrink-0 border-r border-[var(--border)] bg-[var(--surface)] transition-transform lg:static lg:translate-x-0 ${
          navOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-16 items-center gap-2.5 border-b border-[var(--hair)] px-5">
          <span
            className="grid h-8 w-8 shrink-0 place-items-center rounded-lg text-[15px] font-bold text-white"
            style={{ background: "var(--accent)" }}
            aria-hidden
          >
            ◈
          </span>
          <Link href="/" className="leading-tight">
            <span className="block font-[family-name:var(--font-display)] text-[15px] font-bold">
              VIGILO
            </span>
            <span className="eyebrow block text-[10px]">Fraud Intelligence</span>
          </Link>
        </div>

        <nav className="flex flex-col gap-5 overflow-y-auto px-3 py-5">
          {NAV_GROUPS.map((group) => (
            <div key={group.title}>
              <p className="eyebrow px-2 pb-1.5">{group.title}</p>
              <ul className="flex flex-col gap-0.5">
                {group.items.map((n) => (
                  <li key={n.href}>
                    <Link
                      href={n.href}
                      onClick={() => setNavOpen(false)}
                      aria-current={active(n.href) ? "page" : undefined}
                      className={`flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] transition-colors ${
                        active(n.href)
                          ? "bg-[var(--accent-soft)] font-semibold text-[var(--accent)]"
                          : "text-[var(--muted)] hover:bg-[var(--sunken)] hover:text-[var(--text)]"
                      }`}
                    >
                      <span
                        className="w-4 text-center text-[13px] opacity-80"
                        aria-hidden
                      >
                        {n.glyph}
                      </span>
                      {n.label}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
      </aside>

      {navOpen ? (
        <button
          className="fixed inset-0 z-20 bg-black/40 lg:hidden"
          aria-label="Close navigation"
          onClick={() => setNavOpen(false)}
        />
      ) : null}

      {/* ------------------------------------------------------- content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-10 flex h-16 items-center gap-3 border-b border-[var(--hair)] bg-[var(--surface)] px-4 sm:px-6">
          <button
            className="rounded-lg border border-[var(--border)] px-2.5 py-1.5 text-[var(--muted)] lg:hidden"
            aria-label="Open navigation"
            onClick={() => setNavOpen(true)}
          >
            ☰
          </button>

          <div className="min-w-0">
            <h1 className="truncate text-[15px] font-semibold">
              {currentTitle(pathname)}
            </h1>
            {/* The data cut-off is always visible: an interface that hides it
                invites conclusions about a moment it is not describing. */}
            <p className="truncate font-[family-name:var(--font-mono)] text-[11px] text-[var(--faint)]">
              {data?.as_of ? `data as of ${data.as_of}` : "no data loaded"}
            </p>
          </div>

          <div className="ml-auto flex items-center gap-2">
            {pending?.running ? (
              <span className="pill pill-info hidden sm:inline-flex">
                <span className="fig-pulse" aria-hidden>
                  ●
                </span>
                rescoring
              </span>
            ) : (
              <span className="pill pill-ok hidden sm:inline-flex">
                <span aria-hidden>●</span>
                live
              </span>
            )}
            {who ? (
              <span className="hidden text-right leading-tight sm:block">
                <span className="block text-[12px] font-medium">
                  {who.display_name}
                </span>
                <span className="eyebrow block text-[10px]">
                  {who.role.toLowerCase()}
                </span>
              </span>
            ) : null}
            <button
              onClick={() => void signOut()}
              className="rounded-lg border border-[var(--border)] px-2.5 py-1.5 text-[13px] text-[var(--muted)] transition-colors hover:bg-[var(--sunken)] hover:text-[var(--text)]"
              title="Sign out"
            >
              Sign out
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6">{children}</main>

        <footer className="border-t border-[var(--hair)] px-4 py-3 text-[11px] text-[var(--faint)] sm:px-6">
          Investigation priority assessments only. No automated adverse action is
          taken at any layer; every workflow terminates at a human decision.
        </footer>
      </div>
    </div>
  );
}

function currentTitle(pathname: string): string {
  for (const g of NAV_GROUPS) {
    for (const item of g.items) {
      if (item.href === "/" ? pathname === "/" : pathname.startsWith(item.href)) {
        return item.label;
      }
    }
  }
  if (pathname.startsWith("/transaction")) return "Payment assessment";
  return "Fraud Intelligence Graph";
}
