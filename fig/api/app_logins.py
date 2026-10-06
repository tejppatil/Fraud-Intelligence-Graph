"""FigPay logins for accounts that already exist in the platform.

The accounts the workbench investigates came from the ledger, not from the
app, so no phone could sign in to any of them. That left the most interesting
demonstration impossible: a handful of phones operating accounts the platform
already knows about, and moving money between them.

A supervisor can now issue such an account a login -- a phone number and a
six-digit PIN. Three things about it are deliberate.

**It is an ordinary login.** It is an `app_users` row like any other, so the
sign-in path has no special case. The phone that signs in with it has never
held the account, so the account is bound to it as `ADDED` -- which is exactly
what the device-binding check already reports as "operated from a phone it was
never opened on", the real-world shape of an account handed to somebody else.

**The PIN is shown once.** It is returned to the supervisor who issued it and
stored only as the salted hash. It never reaches the audit log.

**A customer's own registration is never overwritten.** Only accounts with no
app login, or with one this path issued, can be issued (or re-issued) a login.
A supervisor able to reset a real customer's PIN would be an account-takeover
tool with an audit trail.
"""
from __future__ import annotations

import secrets
import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from ..db.store import Store, utc_now
from . import live
from .investigators import get_store, require_supervisor

router = APIRouter(prefix="/api/investigator/app-logins", tags=["investigator"])


class IssueError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _new_phone(store: Store) -> str:
    """A free ten-digit mobile-style number. Not a real subscriber's."""
    while True:
        candidate = "9" + "".join(secrets.choice("0123456789") for _ in range(9))
        if store.one("SELECT 1 FROM app_users WHERE phone=?", (candidate,)) is None:
            return candidate


def _ledger_opening(store: Store, account_id: str) -> int:
    """Opening figure that makes the phone's balance equal the ledger's net.

    `_balance_paise` is opening + inflow - outflow. An account with a positive
    history starts at 0 and shows its net; one that has paid out more than it
    received starts with exactly the shortfall, so it shows 0 rather than a
    negative balance nobody could have.
    """
    inflow = int(store.scalar(
        "SELECT COALESCE(SUM(amount_paise),0) FROM transactions "
        "WHERE dst_account_id=? AND status='SUCCESS'", (account_id,)) or 0)
    outflow = int(store.scalar(
        "SELECT COALESCE(SUM(amount_paise),0) FROM transactions "
        "WHERE src_account_id=? AND status IN ('SUCCESS','PENDING')",
        (account_id,)) or 0)
    return max(0, outflow - inflow)


def issue_login(store: Store, account_id: str, issued_by: str,
                phone: str | None = None, reissue: bool = False) -> dict[str, Any]:
    acct = store.one("SELECT account_id, vpa FROM accounts WHERE account_id=?",
                     (account_id,))
    if acct is None:
        raise IssueError(404, f"no account {account_id}")

    existing = store.one("SELECT user_id, phone FROM app_users WHERE account_id=?",
                         (account_id,))
    issued_before = store.one(
        "SELECT 1 FROM app_login_issues WHERE account_id=?", (account_id,))
    if existing is not None and issued_before is None:
        raise IssueError(409, f"{account_id} has its own app registration; "
                              f"it cannot be issued a login")
    if existing is not None and not reissue:
        raise IssueError(409, f"{account_id} already has an issued login; "
                              f"re-issue it to replace the PIN")

    pin = "".join(secrets.choice("0123456789") for _ in range(6))
    pin_hash, salt = live._hash_pin(pin)
    now = int(time.time())

    if existing is not None:
        user_id, number = existing["user_id"], existing["phone"]
        store.execute("UPDATE app_users SET pin_hash=?, pin_salt=? WHERE user_id=?",
                      (pin_hash, salt, user_id))
        store.execute("UPDATE app_login_issues SET revoked_epoch=? "
                      "WHERE account_id=? AND revoked_epoch IS NULL",
                      (now, account_id))
    else:
        number = (phone or "").strip() or _new_phone(store)
        if store.one("SELECT 1 FROM app_users WHERE phone=?", (number,)):
            raise IssueError(409, f"{number} is already registered")
        user_id = f"U-{uuid.uuid4().hex[:10]}"
        store.execute(
            """INSERT INTO app_users
               (user_id, phone, display_name, pin_hash, pin_salt, account_id,
                created_at, created_epoch, status)
               VALUES (?,?,?,?,?,?,?,?, 'ACTIVE')""",
            (user_id, number, account_id, pin_hash, salt, account_id,
             utc_now(), now),
        )
        store.execute(
            "INSERT OR IGNORE INTO app_account_state "
            "(account_id, opening_balance_paise, created_at) VALUES (?,?,?)",
            (account_id, _ledger_opening(store, account_id), utc_now()),
        )

    store.execute(
        """INSERT INTO app_login_issues
           (issue_id, account_id, user_id, phone, issued_by, issued_at,
            issued_epoch) VALUES (?,?,?,?,?,?,?)""",
        (f"LI-{uuid.uuid4().hex[:10]}", account_id, user_id, number, issued_by,
         utc_now(), now),
    )
    store.audit(issued_by, "SUPERVISOR", "ISSUE_APP_LOGIN", "account", account_id,
                detail={"phone": number, "reissued": existing is not None})
    store.conn.commit()
    return {"account_id": account_id, "user_id": user_id, "phone": number,
            "pin": pin, "vpa": acct["vpa"], "reissued": existing is not None}


def list_logins(store: Store) -> list[dict[str, Any]]:
    return [
        {"account_id": r["account_id"], "phone": r["phone"],
         "issued_by": r["issued_by"], "issued_at": r["issued_at"],
         "active": r["revoked_epoch"] is None}
        for r in store.query(
            "SELECT account_id, phone, issued_by, issued_at, revoked_epoch "
            "FROM app_login_issues ORDER BY issued_epoch DESC")
    ]


# ------------------------------------------------------------------- API
class IssueRequest(BaseModel):
    account_id: str = Field(min_length=1, max_length=40)
    phone: str | None = Field(default=None, pattern=r"^\d{10}$")
    reissue: bool = False


@router.post("")
def api_issue(req: IssueRequest,
              who: dict[str, Any] = Depends(require_supervisor)) -> dict[str, Any]:
    store = get_store()
    try:
        return issue_login(store, req.account_id, who["investigator_id"],
                           phone=req.phone, reissue=req.reissue)
    except IssueError as exc:
        raise HTTPException(exc.status, exc.detail) from exc


@router.get("")
def api_list(who: dict[str, Any] = Depends(require_supervisor)) -> dict[str, Any]:
    return {"rows": list_logins(get_store())}
