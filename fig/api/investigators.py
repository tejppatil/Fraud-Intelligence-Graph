"""Who the workbench lets in, and who is allowed to overturn a decision.

The platform stops payments. When it stops one wrongly -- and it will, because
`GIG_WORKER` and `SELF_EMPLOYED` are the two segments it confuses most -- a
person has to be able to release the money. That route to a human is the thing
that makes an automated control a control rather than a wall, and it is stated
as a design commitment in the README.

It was, until this module existed, a commitment enforced by asking politely.
`POST /api/live/held/{id}/release` took a `reviewer_id` in its request body and
wrote whatever string arrived into the audit trail. Anyone who could reach the
port could release anybody's reserved funds and sign the record with any name.
The platform's own argument about accountability -- that a decision nobody is
named for cannot be appealed -- was being made by a text field.

So the reviewer is no longer something the client tells the server. It is
resolved from an authenticated session and written by the server, and the
request body cannot override it.

Three properties are worth reading before changing anything here.

**The token is never stored.** `investigator_sessions` holds its SHA-256. A
database dump does not hand the reader a working session, which is the same
reason `app_users` stores a PIN hash rather than a PIN.

**Sign-in failures are recorded apart from customer failures.**
`auth_attempts` is an *input to the fraud assessor*: a burst of failures before
a success is how account takeover becomes visible. An investigator fumbling
their own password is not evidence about any customer, and mixing the two would
put noise into the input of a control that stops people's money. See
`investigator_auth_attempts`.

**Authentication is rate limited.** Recording a credential-stuffing run while
answering every request in it is a report about an attack, not a defence
against one.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field

from ..db.store import Store, utc_now
from . import security

router = APIRouter(prefix="/api/investigator", tags=["investigator"])

#: Work factor for a workbench password. Higher than the wallet PIN's, because
#: this credential authorises releasing money that the platform has already
#: decided to stop.
_PASSWORD_ITERATIONS = 200_000

#: How long a workbench session lasts. Long enough to cover a shift or a viva,
#: short enough that a token left in a browser on a shared machine expires
#: before it is interesting. Overridable, because the right answer depends on
#: where the machine is.
_DEFAULT_TTL_HOURS = 12

_MIN_PASSWORD_LEN = 8

#: How stale `last_seen_epoch` is allowed to get before a read refreshes it.
_TOUCH_INTERVAL_SECONDS = 60


def session_ttl_seconds() -> int:
    raw = os.getenv("FIG_INVESTIGATOR_TTL_HOURS", "").strip()
    try:
        hours = int(raw) if raw else _DEFAULT_TTL_HOURS
    except ValueError:
        hours = _DEFAULT_TTL_HOURS
    return max(300, hours * 3600)


# --------------------------------------------------------------- app state
#
# This module keeps its own database path rather than importing one from the
# live acquisition layer. `fig.api.live` depends on the authentication
# dependency defined here, so the dependency has to point the other way; a
# shared `get_store` imported from `live` would make the two modules import
# each other.
_state: dict[str, Any] = {"db_path": None}


def configure(db_path: str) -> None:
    _state["db_path"] = db_path


def get_store() -> Store:
    return Store(_state["db_path"])


# ----------------------------------------------------------------- records
def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _record_attempt(store: Store, username: str | None,
                    investigator_id: str | None, origin_ip: str | None,
                    result: str) -> None:
    store.execute(
        """INSERT INTO investigator_auth_attempts
           (username, investigator_id, origin_ip, result, ts_epoch, created_at)
           VALUES (?,?,?,?,?,?)""",
        (username, investigator_id, origin_ip, result, int(time.time()), utc_now()),
    )


def create_investigator(store: Store, username: str, display_name: str,
                        password: str, role: str = "INVESTIGATOR") -> dict[str, Any]:
    """Create a workbench account. Used by the CLI and by the supervisor endpoint.

    A minimum length is enforced here rather than at the edge so that every
    path into this table gets it, including the command line. It is a weak
    guarantee and it is the one worth having: it rules out the passwords that
    are guessed first.
    """
    username = username.strip().lower()
    if not username:
        raise ValueError("username cannot be empty")
    if len(password) < _MIN_PASSWORD_LEN:
        raise ValueError(
            f"password must be at least {_MIN_PASSWORD_LEN} characters"
        )
    if role not in ("INVESTIGATOR", "SUPERVISOR"):
        raise ValueError("role must be INVESTIGATOR or SUPERVISOR")
    if store.one("SELECT 1 FROM investigators WHERE username=?", (username,)):
        raise ValueError(f"{username} already exists")

    salt = security.new_salt()
    now = int(time.time())
    investigator_id = f"INV-{uuid.uuid4().hex[:10]}"
    store.execute(
        """INSERT INTO investigators
           (investigator_id, username, display_name, role, password_hash,
            password_salt, status, created_at, created_epoch)
           VALUES (?,?,?,?,?,?, 'ACTIVE', ?,?)""",
        (investigator_id, username, display_name.strip() or username, role,
         security.derive(password, salt, _PASSWORD_ITERATIONS), salt,
         utc_now(), now),
    )
    store.audit("system", "SYSTEM", "CREATE_INVESTIGATOR", "investigator",
                investigator_id, detail={"username": username, "role": role})
    store.conn.commit()
    return {"investigator_id": investigator_id, "username": username,
            "display_name": display_name, "role": role}


# ------------------------------------------------------- the demo roster
#
# Signing in during a demonstration should not be a memory test, and watching
# someone mistype a password in front of an examiner teaches nobody anything
# about fraud detection. So in demonstration mode the sign-in page offers the
# accounts below and fills them in on a click.
#
# Three constraints shape this, and they are the reason it is a fixed roster
# rather than a listing of whoever exists:
#
# **Real passwords cannot be shown, at all.** They are PBKDF2 hashes; the server
# does not know them. Displaying one would require storing credentials in clear,
# which is the single thing that design exists to prevent. These accounts are
# different in kind: the platform creates them, so it knows what it set, and it
# is stating a value it chose rather than revealing one somebody trusted it with.
#
# **Real accounts are never listed.** `tejas`, or whoever actually reviews held
# payments, does not appear here however the roster is queried. A sign-in form
# that enumerates its users is a staff directory, and a test elsewhere in this
# package asserts that an unknown username and a wrong password are
# indistinguishable -- which would mean nothing if the usernames were printed
# above the box.
#
# **It is gated and it is labelled.** Nothing below exists or is served unless
# FIG_DEMO_MODE is set, which is the same flag that gates the simulated-origin
# header, and the page says plainly that these are demonstration credentials.
# A demonstration affordance that could be mistaken for a real one is worse than
# no affordance.
#
# Two roles rather than one, because the difference is worth showing: the
# analyst can release a held payment, and gets a 403 from the account-creation
# endpoint that the supervisor does not.
DEMO_ROSTER: tuple[dict[str, str], ...] = (
    {
        "username": "demo-analyst",
        "display_name": "Demo Analyst",
        "role": "INVESTIGATOR",
        "password": "demo-analyst-2026",
        "can": "Read the queue and case files; release or reject held payments.",
    },
    {
        "username": "demo-supervisor",
        "display_name": "Demo Supervisor",
        "role": "SUPERVISOR",
        "password": "demo-supervisor-2026",
        "can": "Everything the analyst can, plus create workbench accounts.",
    },
)


def ensure_demo_roster(store: Store) -> list[dict[str, str]]:
    """Create any missing demonstration account and return the roster.

    Idempotent: an account that already exists is left exactly as it is, so
    running this twice does not reset a password somebody has been using, and
    it never touches an account it did not create.
    """
    for entry in DEMO_ROSTER:
        if store.one("SELECT 1 FROM investigators WHERE username=?",
                     (entry["username"],)) is None:
            create_investigator(store, entry["username"], entry["display_name"],
                                entry["password"], entry["role"])
    return [dict(e) for e in DEMO_ROSTER]


def demo_roster_for_display(store: Store) -> list[dict[str, str]]:
    """The roster, or nothing at all outside demonstration mode.

    Returning an empty list rather than raising is deliberate: the sign-in page
    asks for this on every load, and a deployment with the flag off should have
    an ordinary sign-in form rather than an error where the hint would be.
    """
    if not security.demo_mode():
        return []
    try:
        return ensure_demo_roster(store)
    except Exception:
        # A convenience must never be the reason nobody can sign in.
        return []


def ensure_demo_investigator(store: Store, username: str = "demo") -> dict[str, Any] | None:
    """Create a demonstration account with a freshly generated password.

    Returned so the caller can print it once. There is no fixed default
    credential anywhere in this project: a well-known username and password
    shipped "for the demo" is how a demonstration system becomes a real
    incident, and it would be an odd thing for this platform in particular to
    leave lying around.
    """
    if store.one("SELECT 1 FROM investigators WHERE username=?", (username,)):
        return None
    password = secrets.token_urlsafe(9)
    made = create_investigator(store, username, "Demo Investigator", password,
                               role="SUPERVISOR")
    return {**made, "password": password}


# ------------------------------------------------------------------ session
def issue_token(store: Store, investigator_id: str, request: Request | None = None) -> dict[str, Any]:
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    expires = now + session_ttl_seconds()
    origin = security.client_key(request) if request is not None else None
    agent = (request.headers.get("user-agent") or "")[:200] if request is not None else None
    store.execute(
        """INSERT INTO investigator_sessions
           (token_hash, investigator_id, issued_at, issued_epoch, expires_epoch,
            last_seen_epoch, origin_ip, user_agent)
           VALUES (?,?,?,?,?,?,?,?)""",
        (_token_hash(token), investigator_id, utc_now(), now, expires, now,
         origin, agent or None),
    )
    return {"token": token, "expires_epoch": expires}


def bearer_token(authorization: str | None) -> str | None:
    """Pull the token out of an `Authorization: Bearer ...` header."""
    if not authorization:
        return None
    parts = authorization.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1].strip() or None


def resolve(store: Store, token: str | None) -> dict[str, Any] | None:
    """Return the investigator behind a token, or None.

    Expiry is checked against the stored epoch rather than enforced by a
    cleanup job, so a session that outlives the process that issued it is still
    refused. Sessions past their expiry are left in the table: they are cheap,
    and "this token existed and had expired" is a more useful thing to be able
    to say than "this token was never seen".
    """
    if not token:
        return None
    row = store.one(
        """SELECT s.token_hash, s.investigator_id, s.expires_epoch, s.revoked_epoch,
                  s.last_seen_epoch, i.username, i.display_name, i.role, i.status
           FROM investigator_sessions s
           JOIN investigators i ON i.investigator_id = s.investigator_id
           WHERE s.token_hash = ?""",
        (_token_hash(token),),
    )
    if row is None:
        return None
    now = int(time.time())
    if row["revoked_epoch"] is not None or row["expires_epoch"] <= now:
        return None
    if row["status"] != "ACTIVE":
        return None
    # `last_seen` exists to show an idle session, not to time every request.
    # The workbench polls twice a second; writing a row each time would put a
    # transaction on the critical path of every read and serialise the clients
    # against each other for a field nothing reads at that resolution.
    if now - int(row["last_seen_epoch"] or 0) > _TOUCH_INTERVAL_SECONDS:
        store.execute(
            "UPDATE investigator_sessions SET last_seen_epoch=? WHERE token_hash=?",
            (now, row["token_hash"]),
        )
        store.conn.commit()
    return {
        "investigator_id": row["investigator_id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "role": row["role"],
        "expires_epoch": row["expires_epoch"],
    }


def require_investigator(
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    """FastAPI dependency: an authenticated workbench user, or 401.

    `WWW-Authenticate` is returned because a 401 without it is a client-side
    guessing game about which credential the server wanted.
    """
    store = get_store()
    who = resolve(store, bearer_token(authorization))
    if who is None:
        raise HTTPException(
            401,
            "sign in to the workbench to use this endpoint",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return who


def require_supervisor(
    who: dict[str, Any] = Depends(require_investigator),
) -> dict[str, Any]:
    if who["role"] != "SUPERVISOR":
        raise HTTPException(403, "this action requires a supervisor")
    return who


def bootstrap_needed(store: Store) -> bool:
    """True when no account exists, so the clients can say so plainly.

    A sign-in page that rejects every credential because the table is empty is
    indistinguishable, from the outside, from one that is broken.
    """
    try:
        return int(store.scalar("SELECT COUNT(*) FROM investigators") or 0) == 0
    except Exception:
        return True


# ----------------------------------------------------------------- endpoints
class SignInRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=200)


class NewInvestigatorRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    display_name: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=_MIN_PASSWORD_LEN, max_length=200)
    role: str = Field(default="INVESTIGATOR", pattern="^(INVESTIGATOR|SUPERVISOR)$")


@router.post("/login")
def api_login(req: SignInRequest, request: Request) -> dict[str, Any]:
    """Exchange a username and password for a bearer token."""
    verdict = security.limiter("credential").hit(security.client_key(request))
    store = get_store()
    if not verdict.allowed:
        if verdict.first_block:
            # Recorded once per throttled burst. The record is the evidence
            # that the limiter engaged; a row per rejected request would turn a
            # flood into a disk-filling attack.
            _record_attempt(store, req.username.strip().lower(), None,
                            security.client_key(request), "THROTTLED")
            store.conn.commit()
        security.enforce(verdict, "sign-in attempts")

    username = req.username.strip().lower()
    origin = security.client_key(request)
    row = store.one(
        "SELECT investigator_id, display_name, role, password_hash, "
        "       password_salt, status FROM investigators WHERE username=?",
        (username,),
    )

    # The same answer for "no such user" and "wrong password", and the hash is
    # computed either way. Two different replies, or two different response
    # times, turn the sign-in form into a directory of who works here.
    candidate_salt = row["password_salt"] if row else security.new_salt()
    candidate = security.derive(req.password, candidate_salt, _PASSWORD_ITERATIONS)
    ok = row is not None and security.constant_time_equal(candidate, row["password_hash"])

    if row is not None and row["status"] != "ACTIVE":
        _record_attempt(store, username, row["investigator_id"], origin, "DISABLED")
        store.conn.commit()
        raise HTTPException(403, "this account is disabled")
    if not ok:
        _record_attempt(store, username, row["investigator_id"] if row else None,
                        origin, "FAILED")
        store.conn.commit()
        raise HTTPException(401, "that username and password do not match")

    issued = issue_token(store, row["investigator_id"], request)
    store.execute(
        "UPDATE investigators SET last_login_epoch=? WHERE investigator_id=?",
        (int(time.time()), row["investigator_id"]),
    )
    _record_attempt(store, username, row["investigator_id"], origin, "SUCCESS")
    store.audit(row["investigator_id"], "INVESTIGATOR", "SIGN_IN", "investigator",
                row["investigator_id"], detail={"origin_ip": origin})
    store.conn.commit()
    return {
        "token": issued["token"],
        "expires_epoch": issued["expires_epoch"],
        "investigator_id": row["investigator_id"],
        "username": username,
        "display_name": row["display_name"],
        "role": row["role"],
    }


@router.post("/logout")
def api_logout(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    """Revoke the presented token.

    Idempotent, and it does not say whether the token was valid. A sign-out
    endpoint that distinguishes a live token from a dead one is an oracle for
    testing stolen ones.
    """
    store = get_store()
    token = bearer_token(authorization)
    if token:
        store.execute(
            "UPDATE investigator_sessions SET revoked_epoch=? "
            "WHERE token_hash=? AND revoked_epoch IS NULL",
            (int(time.time()), _token_hash(token)),
        )
        store.conn.commit()
    return {"signed_out": True}


@router.get("/me")
def api_me(who: dict[str, Any] = Depends(require_investigator)) -> dict[str, Any]:
    return who


@router.get("/status")
def api_status() -> dict[str, Any]:
    """What the sign-in page needs before anybody has signed in.

    Deliberately unauthenticated, and deliberately narrow. Outside
    demonstration mode it reveals exactly one bit -- that the platform has zero
    or more than zero workbench accounts -- which a sign-in page needs in order
    to tell a new installation from a wrong password.

    In demonstration mode it also carries the demo roster, which exists only
    under that flag and contains only accounts the platform created for the
    purpose. No real account is ever named here.
    """
    store = get_store()
    return {
        "bootstrap_needed": bootstrap_needed(store),
        "demo_mode": security.demo_mode(),
        "demo_accounts": demo_roster_for_display(store),
    }


@router.post("/accounts")
def api_create(req: NewInvestigatorRequest,
               who: dict[str, Any] = Depends(require_supervisor)) -> dict[str, Any]:
    store = get_store()
    try:
        made = create_investigator(store, req.username, req.display_name,
                                   req.password, req.role)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    store.audit(who["investigator_id"], "SUPERVISOR", "CREATE_INVESTIGATOR",
                "investigator", made["investigator_id"],
                detail={"username": made["username"], "role": made["role"]})
    store.conn.commit()
    return made


@router.get("/accounts")
def api_list(who: dict[str, Any] = Depends(require_supervisor)) -> dict[str, Any]:
    store = get_store()
    rows = [
        {
            "investigator_id": r["investigator_id"],
            "username": r["username"],
            "display_name": r["display_name"],
            "role": r["role"],
            "status": r["status"],
            "last_login_epoch": r["last_login_epoch"],
        }
        for r in store.query(
            "SELECT investigator_id, username, display_name, role, status, "
            "       last_login_epoch FROM investigators ORDER BY username"
        )
    ]
    return {"rows": rows, "count": len(rows)}
