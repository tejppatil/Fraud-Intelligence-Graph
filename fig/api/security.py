"""Transport-level protections for the API: throttling and response headers.

Two things live here, and they share a justification.

The platform's whole argument is the difference between a *report* and a
*control*. An assessment produced after settlement describes money that has
already moved; one produced before it can stop the payment. The same
distinction applies to the platform's own front door. `auth_attempts` records
every failed sign-in, and the transaction assessor reads those records as
takeover evidence -- but recording a credential-stuffing run while answering
every request in it at line speed is a report about an attack that succeeded.
A rate limiter is the control.

The second inhabitant is the set of response headers that tell a browser not to
frame, sniff or cache investigative material. They are cheap, they are not
interesting, and their absence is the sort of thing that is only noticed after
it matters.

Both are deliberately in-process and single-node, and that is stated rather than
hidden: the counters live in this process's memory, so two workers behind a load
balancer would each enforce their own share of the limit. The fix is a shared
counter in Redis, and it is a change to :class:`RateLimiter` alone. A limiter
that is honest about being per-process is more useful than one that quietly
assumes it is the only one running.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict

from fastapi import HTTPException, Request


# ---------------------------------------------------------------- secrets
#
# One derivation function for every stored credential in the platform, so that
# raising the work factor is one edit rather than a search. The iteration count
# differs by what is being protected and is passed in by the caller: a
# four-digit PIN has so little entropy that the work factor is the only thing
# standing between a stolen database and every PIN in it, while a workbench
# password carries authority over other people's reserved money and is worth
# more still.
def derive(secret: str, salt: str, iterations: int) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", secret.encode(), salt.encode(), iterations
    ).hex()


def new_salt() -> str:
    return secrets.token_hex(16)


def constant_time_equal(a: str, b: str) -> bool:
    """Comparison whose duration does not depend on where the strings differ.

    A naive `==` returns faster the earlier the mismatch, which leaks the
    correct prefix one character at a time to anyone patient enough to measure.
    """
    return secrets.compare_digest(a, b)


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(1, int(raw))
    except ValueError:
        return default


def demo_mode() -> bool:
    """Whether demonstration affordances are switched on.

    Off by default and off in any deployment that does not deliberately set it.
    It gates two things, and both are things a real deployment must not have:
    the simulated-origin header that lets a demonstration pretend several
    handsets are on different networks, and the roster of demonstration
    sign-ins the workbench offers to fill in for you.

    The rule for anything behind this flag is the same rule the simulated
    origin already follows: it is visibly marked as a demonstration artefact
    wherever it appears, so nothing produced under it can be mistaken for the
    real thing.
    """
    return os.getenv("FIG_DEMO_MODE", "").strip() in ("1", "true", "TRUE", "yes")


def rate_limiting_enabled() -> bool:
    """Off only when explicitly switched off.

    The default is on. A protection that has to be remembered is not a
    protection, so the deployment has to opt *out*, and the two places that do
    -- the test suite and the load harness -- say so in their own configuration
    where a reader will see it.
    """
    return os.getenv("FIG_RATE_LIMIT_ENABLED", "1").strip().lower() not in (
        "0", "false", "no", "off",
    )


@dataclass(frozen=True)
class Verdict:
    """The outcome of one rate-limit check.

    `first_block` exists so that a throttled burst is recorded once rather than
    once per rejected request. Writing a row for every request in a flood would
    turn a denial-of-service attempt into a disk-filling one, and the tenth
    thousand rejection tells an investigator nothing the first did not.
    """

    allowed: bool
    retry_after: int = 0
    remaining: int = 0
    first_block: bool = False


class RateLimiter:
    """Sliding-window counter, keyed by caller.

    A fixed window would let a caller spend its whole allowance in the last
    second of one window and again in the first second of the next, which is
    twice the intended rate at exactly the moment a brute-force run cares
    about. The window here slides: each key keeps the timestamps of its recent
    requests and the oldest ones fall out as they age.
    """

    #: Keys with no recent activity are dropped when the table grows past this.
    #: Without it the table retains an entry for every address ever seen, which
    #: is the same unbounded-growth mistake as an uncapped graph projection --
    #: slower to show up, and fatal in the same way on a small instance.
    MAX_TRACKED_KEYS = 20_000

    def __init__(self, limit: int, window_seconds: int, name: str = "") -> None:
        self.limit = limit
        self.window = float(window_seconds)
        self.name = name
        self._hits: Dict[str, Deque[float]] = {}
        self._blocked: Dict[str, float] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> Verdict:
        """Record one request against `key` and say whether it is allowed."""
        if not rate_limiting_enabled():
            return Verdict(allowed=True, remaining=self.limit)

        now = time.monotonic()
        cutoff = now - self.window
        with self._lock:
            window = self._hits.get(key)
            if window is None:
                window = self._hits[key] = deque()
            while window and window[0] < cutoff:
                window.popleft()

            if len(window) >= self.limit:
                retry_after = int(window[0] + self.window - now) + 1
                # First rejection since this key was last under the limit.
                last_block = self._blocked.get(key, 0.0)
                first_block = last_block < cutoff
                self._blocked[key] = now
                return Verdict(
                    allowed=False,
                    retry_after=max(1, retry_after),
                    remaining=0,
                    first_block=first_block,
                )

            window.append(now)
            if len(self._hits) > self.MAX_TRACKED_KEYS:
                self._evict(cutoff)
            return Verdict(allowed=True, remaining=self.limit - len(window))

    def _evict(self, cutoff: float) -> None:
        """Drop keys whose windows are empty. Called with the lock held.

        Eviction is by inactivity, never by age of first contact: dropping a
        key that is still inside its window would reset the allowance of
        whichever caller happened to be evicted, which is exactly backwards.
        """
        stale = [k for k, w in self._hits.items() if not w or w[-1] < cutoff]
        for k in stale:
            self._hits.pop(k, None)
            self._blocked.pop(k, None)

    def usage(self, key: str) -> dict:
        now = time.monotonic()
        cutoff = now - self.window
        with self._lock:
            window = self._hits.get(key, deque())
            active = sum(1 for t in window if t >= cutoff)
        return {
            "limit": self.limit,
            "window_seconds": int(self.window),
            "used": active,
            "remaining": max(0, self.limit - active),
        }

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
            self._blocked.clear()


def enforce(verdict: Verdict, what: str = "requests") -> None:
    """Turn a refused verdict into the HTTP answer for it.

    `Retry-After` is not decoration. A client that is told only "no" retries
    immediately and makes the situation worse; one that is told when to come
    back can behave.
    """
    if verdict.allowed:
        return
    raise HTTPException(
        status_code=429,
        detail=(
            f"too many {what} from this address; "
            f"retry in {verdict.retry_after}s"
        ),
        headers={"Retry-After": str(verdict.retry_after)},
    )


# --------------------------------------------------------------- the limiters
#
# Three tiers, because the cost of a request and the damage a flood of it can
# do are not the same thing.
#
#   credential  sign-in, registration, device linking. Strict: these are the
#               endpoints where guessing pays, and no legitimate person signs
#               in thirty times in five minutes.
#   write       payments, top-ups, reviews. Moderate: a burst is plausible
#               during a demonstration, a sustained flood is not.
#   read        everything else. Loose enough that the workbench's two-second
#               polling and a phone on the same network never notice it.
#
# The numbers are per address per window and are overridable, because the right
# value depends on whether this is one examiner with a handset or a lab full of
# them behind one NAT.
_LIMITERS: dict[str, RateLimiter] = {}
_LIMITER_LOCK = threading.Lock()

_TIERS = {
    "credential": ("FIG_RATE_LIMIT_CREDENTIAL", 30, 300),
    "write": ("FIG_RATE_LIMIT_WRITE", 120, 60),
    "read": ("FIG_RATE_LIMIT_READ", 600, 60),
}


#: Demonstration mode multiplies the credential allowance.
#:
#: A payment app being demonstrated legitimately signs in many times from one
#: address: four scenarios, each registering users, linking a second handset and
#: failing a few authentications on purpose. Thirty attempts in five minutes is
#: the right number for a deployment and the wrong one for that, and a
#: demonstration that locks itself out four minutes in teaches nobody anything.
#:
#: It is raised only under FIG_DEMO_MODE -- the same flag that gates the
#: simulated-origin header and the sign-in roster -- and `/api/live/status`
#: reports the limit in force, so a raised allowance is never invisible. The
#: production default is untouched.
DEMO_CREDENTIAL_MULTIPLIER = 20


def limiter(tier: str) -> RateLimiter:
    with _LIMITER_LOCK:
        existing = _LIMITERS.get(tier)
        if existing is not None:
            return existing
        env_name, default_limit, window = _TIERS[tier]
        limit = _env_int(env_name, default_limit)
        if tier == "credential" and demo_mode() and not os.getenv(env_name):
            limit *= DEMO_CREDENTIAL_MULTIPLIER
        made = RateLimiter(limit, window, name=tier)
        _LIMITERS[tier] = made
        return made


def limits_in_force() -> dict[str, dict[str, int | bool]]:
    """What the limiter is actually enforcing, for the status endpoint.

    Reported rather than assumed, because a demonstration raises one of these
    and an operator reading the status page should see that rather than infer it.
    """
    return {
        tier: {**limiter(tier).usage("-"), "enabled": rate_limiting_enabled()}
        for tier in _TIERS
    }


def reset_limiters() -> None:
    """Drop all counters. Used by tests, which must not leak state into each
    other, and by any caller that has just changed the configured limits."""
    with _LIMITER_LOCK:
        for lim in _LIMITERS.values():
            lim.reset()
        _LIMITERS.clear()


def client_key(request: Request) -> str:
    """The address a limit is counted against.

    Read from the socket, or from the proxy header when one is in front. This
    mirrors :func:`fig.api.live.client_ip` deliberately: a limiter keyed on
    something the caller can set is not a limiter, and the simulated-origin
    header used by the demonstration is *not* consulted here. A demo that could
    change its own rate-limit bucket by picking a different network in a
    dropdown would be able to bypass the control it is demonstrating.
    """
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip() or "unknown"
    return (request.client.host if request.client else "unknown")


def check(request: Request, tier: str) -> Verdict:
    """Count this request and raise 429 if the tier's limit is spent."""
    verdict = limiter(tier).hit(client_key(request))
    enforce(verdict, what={"credential": "sign-in attempts"}.get(tier, "requests"))
    return verdict


# ------------------------------------------------------------------- headers
#
# The workbench renders investigative material about identifiable people. These
# say: do not put it in a frame, do not guess at its type, do not keep a copy,
# and do not leak the URL -- which names an account -- to wherever the user
# clicks next.
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}

#: Applied to API responses only. The two bundled clients are served from this
#: same origin and are allowed to be cached like any other static asset; what
#: must not be cached is the case file.
NO_STORE = {"Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache"}
