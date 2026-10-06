"use client";

import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import {
  currentInvestigator,
  onSessionChange,
  readToken,
  signIn,
  signInStatus,
  type DemoAccount,
  type Investigator,
  type SignInStatus,
} from "@/lib/api";

/** The workbench opens closed.
 *
 *  Everything behind this gate is case material about identifiable people:
 *  who paid whom, from which handset, and why the platform thought a payment
 *  was worth stopping. Until an investigator has signed in, none of it is
 *  fetched -- the gate wraps the Shell rather than sitting inside it, so the
 *  polling hooks that drive the live feed and the header never mount and no
 *  request goes out to be refused.
 *
 *  The reason this exists at all is narrower than "the workbench should have a
 *  login". `txn_reviews.reviewer_id` is the record that makes an automated
 *  control accountable, and it used to be whatever string the client put in
 *  the request body. A name nobody had to prove is a form field, not an
 *  identity. The reviewer is now resolved from the session established here.
 */
export default function SignInGate({
  children,
}: {
  children: React.ReactNode;
}) {
  /* The token store lives outside React because a 401 on any request clears
     it, and that can happen inside a fetch the component did not start. */
  const token = useSyncExternalStore(
    onSessionChange,
    readToken,
    () => null,
  );

  /* The result of verifying one specific token, kept together with the token
     it belongs to. Holding them as one value rather than two pieces of state
     is what makes "verified, but for a token we no longer have" impossible to
     represent -- the alternative needs a second effect to keep a `checked`
     flag in step with the token, which is a state machine with a race in it. */
  const [verified, setVerified] = useState<{
    token: string;
    who: Investigator | null;
  } | null>(null);

  useEffect(() => {
    if (!token) return;
    /* A token in sessionStorage is a claim, not a session: the backend may
       have restarted against a different database, or a supervisor may have
       revoked it. Verify before rendering the workbench around it. */
    let cancelled = false;
    currentInvestigator().then((found) => {
      if (!cancelled) setVerified({ token, who: found });
    });
    return () => {
      cancelled = true;
    };
  }, [token]);

  if (!token) return <SignInPanel />;

  if (verified?.token !== token) {
    return (
      <div className="grid min-h-screen place-items-center bg-[var(--page)] text-[13px] text-[var(--faint)]">
        Checking session…
      </div>
    );
  }

  if (!verified.who) return <SignInPanel />;
  return <>{children}</>;
}

function SignInPanel() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<SignInStatus | null>(null);

  useEffect(() => {
    /* Two narrow things, deliberately readable without a credential. Whether
       any workbench account exists -- without it a fresh installation is
       indistinguishable from a wrong password, and the person in front of it
       has no way to learn that the answer is a command-line step. And, only
       when the backend is in demonstration mode, the roster of demo sign-ins. */
    signInStatus().then(setStatus);
  }, []);

  const fresh = status?.bootstrap_needed ?? false;
  const demos = status?.demo_accounts ?? [];

  /* Filling the fields rather than signing in outright. One more click, and
     the person demonstrating gets to point at the credential going into the
     box -- which is the part worth showing, since the whole section of the
     design this page belongs to is about who is allowed to act. */
  const fill = (account: DemoAccount) => {
    setUsername(account.username);
    setPassword(account.password);
    setError(null);
  };

  const submit = useCallback(
    async (e: React.FormEvent) => {
      e.preventDefault();
      setBusy(true);
      setError(null);
      try {
        await signIn(username, password);
        setPassword("");
      } catch (ex) {
        setError(ex instanceof Error ? ex.message : "Sign-in failed");
      } finally {
        setBusy(false);
      }
    },
    [username, password],
  );

  return (
    <div className="grid min-h-screen place-items-center bg-[var(--page)] px-4">
      <form
        method="post"
        onSubmit={submit}
        className="w-full max-w-[360px] rounded-xl border border-[var(--border)] bg-[var(--surface)] p-6 shadow-sm"
      >
        <div className="mb-5 flex items-center gap-2.5">
          <span
            className="grid h-8 w-8 shrink-0 place-items-center rounded-lg text-[15px] font-bold text-white"
            style={{ background: "var(--accent)" }}
            aria-hidden
          >
            ◈
          </span>
          <div className="leading-tight">
            <span className="block font-[family-name:var(--font-display)] text-[15px] font-bold">
              VIGILO
            </span>
            <span className="eyebrow block text-[10px]">
              Investigator sign-in
            </span>
          </div>
        </div>

        {fresh ? (
          <div className="mb-4 rounded-lg border border-[var(--border)] bg-[var(--sunken)] p-3 text-[12px] leading-relaxed text-[var(--muted)]">
            No workbench accounts exist yet. Create the first one:
            <code className="mt-1.5 block font-[family-name:var(--font-mono)] text-[11px] text-[var(--text)]">
              python -m fig.cli investigator add --username you
            </code>
          </div>
        ) : null}

        {demos.length > 0 ? (
          <div className="mb-4 rounded-lg border border-[var(--border)] bg-[var(--sunken)] p-3">
            <p className="eyebrow mb-2 text-[10px]">
              Demonstration mode · FIG_DEMO_MODE is set
            </p>
            <div className="flex flex-col gap-1.5">
              {demos.map((account) => (
                <button
                  key={account.username}
                  type="button"
                  onClick={() => fill(account)}
                  title={account.can}
                  className="w-full rounded-md border border-[var(--border)] bg-[var(--surface)] px-2.5 py-2 text-left transition-colors hover:border-[var(--accent)]"
                >
                  <span className="flex items-baseline justify-between gap-2">
                    <span className="font-[family-name:var(--font-mono)] text-[12px] font-medium">
                      {account.username}
                    </span>
                    <span className="eyebrow shrink-0 text-[9px]">
                      {account.role.toLowerCase()}
                    </span>
                  </span>
                  <span className="mt-0.5 block font-[family-name:var(--font-mono)] text-[10.5px] text-[var(--faint)]">
                    {account.password}
                  </span>
                  <span className="mt-1 block text-[10.5px] leading-snug text-[var(--muted)]">
                    {account.can}
                  </span>
                </button>
              ))}
            </div>
            <p className="mt-2.5 text-[10.5px] leading-relaxed text-[var(--faint)]">
              These accounts exist only because the platform is running in
              demonstration mode, and the platform created them itself. Real
              accounts are never listed here, and no real password can be —
              they are stored as hashes the server cannot reverse.
            </p>
          </div>
        ) : null}

        <label
          htmlFor="signin-user"
          className="mb-1 block text-[11px] text-[var(--muted)]"
        >
          Username
        </label>
        <input
          id="signin-user"
          name="username"
          autoComplete="username"
          autoFocus
          required
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          className="mb-3 w-full rounded-lg border border-[var(--border)] bg-[var(--page)] px-3 py-2 text-[13px] outline-none focus:border-[var(--accent)]"
        />

        <label
          htmlFor="signin-pass"
          className="mb-1 block text-[11px] text-[var(--muted)]"
        >
          Password
        </label>
        <input
          id="signin-pass"
          name="password"
          type="password"
          autoComplete="current-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className="w-full rounded-lg border border-[var(--border)] bg-[var(--page)] px-3 py-2 text-[13px] outline-none focus:border-[var(--accent)]"
        />

        <div
          role="alert"
          className="min-h-[18px] pt-2 text-[12px] text-[var(--crit)]"
        >
          {error}
        </div>

        <button
          type="submit"
          disabled={busy}
          className="mt-2 w-full rounded-lg px-3 py-2.5 text-[13px] font-semibold text-white transition-opacity disabled:opacity-60"
          style={{ background: "var(--accent)" }}
        >
          {busy ? "Signing in…" : "Sign in"}
        </button>

        <p className="mt-4 text-[11px] leading-relaxed text-[var(--faint)]">
          Releasing or rejecting a held payment is recorded against the account
          that did it. The reviewer is taken from this session, not from the
          request.
        </p>
      </form>
    </div>
  );
}
