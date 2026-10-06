"""Payment rails, and the rules each one actually carries.

A payment app is not one thing with a dropdown. UPI, IMPS, NEFT and RTGS are
different rails with different limits, different settlement behaviour and
different things the sender has to supply, and an app that treats the choice as
a cosmetic label is a demo rather than a payment app.

The limits below follow the published Indian retail rails as of 2026. They are
kept as data in one place for the same reason the decision policy is: an
operating limit that lives inside a handler is a limit nobody can review.

Two of these matter to the fraud layer rather than to the customer:

  * **RTGS has a floor, not a ceiling.** It exists for large value, so a
    payment below two lakh is refused on that rail. An operator pushing money
    out in RTGS-sized pieces is doing something structurally different from one
    smurfing through UPI, and the rail records which.

  * **NEFT settles in batches.** A NEFT payment accepted at 23:50 does not move
    until the next window, which is a real gap between "accepted" and "gone"
    that a fraud control can use. It is modelled here as a stated settlement
    window rather than pretended away.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

#: Beneficiary detail a rail requires before it will accept a payment.
NEEDS_VPA = "vpa"
NEEDS_BANK_ACCOUNT = "bank_account"


@dataclass(frozen=True)
class Channel:
    code: str
    label: str
    #: What the sender must supply to identify the payee on this rail.
    requires: str
    #: Inclusive bounds in paise. `max_paise` of None means no per-payment cap.
    min_paise: int = 100
    max_paise: int | None = None
    #: Rough time until the money is actually with the payee.
    settlement: str = "instant"
    #: Shown under the rail in the app so the choice is informed.
    blurb: str = ""

    def validate(self, amount_paise: int) -> str | None:
        """Return a human-readable refusal, or None if the rail accepts it."""
        if amount_paise < self.min_paise:
            return (f"{self.label} needs at least "
                    f"{_rupees(self.min_paise)}; this is {_rupees(amount_paise)}.")
        if self.max_paise is not None and amount_paise > self.max_paise:
            return (f"{self.label} allows at most {_rupees(self.max_paise)} "
                    f"per payment; this is {_rupees(amount_paise)}.")
        return None


def _rupees(paise: int) -> str:
    r = paise / 100
    if r >= 1e7:
        return f"Rs.{r / 1e7:.2f} cr"
    if r >= 1e5:
        return f"Rs.{r / 1e5:.2f} L"
    return f"Rs.{r:,.0f}"


CHANNELS: dict[str, Channel] = {
    "UPI": Channel(
        code="UPI", label="UPI", requires=NEEDS_VPA,
        min_paise=100, max_paise=1_00_000_00,          # Rs. 1,00,000
        settlement="instant",
        blurb="Pay to a UPI ID or QR code. Instant, up to Rs.1,00,000.",
    ),
    "IMPS": Channel(
        code="IMPS", label="IMPS", requires=NEEDS_BANK_ACCOUNT,
        min_paise=100, max_paise=5_00_000_00,          # Rs. 5,00,000
        settlement="instant",
        blurb="Instant bank transfer, any hour, up to Rs.5,00,000.",
    ),
    "NEFT": Channel(
        code="NEFT", label="NEFT", requires=NEEDS_BANK_ACCOUNT,
        min_paise=100, max_paise=None,
        settlement="next batch (about 30 minutes)",
        blurb="Bank transfer with no upper limit. Settles in half-hourly batches.",
    ),
    "RTGS": Channel(
        code="RTGS", label="RTGS", requires=NEEDS_BANK_ACCOUNT,
        min_paise=2_00_000_00, max_paise=None,         # Rs. 2,00,000 floor
        settlement="instant",
        blurb="For large value only. Minimum Rs.2,00,000, settles one by one.",
    ),
    "CARD": Channel(
        code="CARD", label="Card", requires=NEEDS_VPA,
        min_paise=100, max_paise=2_00_000_00,
        settlement="instant",
        blurb="Card payment, up to Rs.2,00,000.",
    ),
    "WALLET": Channel(
        code="WALLET", label="Wallet", requires=NEEDS_VPA,
        min_paise=100, max_paise=10_000_00,            # Rs. 10,000
        settlement="instant",
        blurb="Wallet-to-wallet, up to Rs.10,000.",
    ),
}


def get(code: str) -> Channel | None:
    return CHANNELS.get((code or "").upper())


def as_list() -> list[dict[str, Any]]:
    """The rails, for the app to render. Ordered as a customer would meet them."""
    order = ("UPI", "IMPS", "NEFT", "RTGS", "CARD", "WALLET")
    return [
        {
            "code": c.code,
            "label": c.label,
            "requires": c.requires,
            "min_paise": c.min_paise,
            "max_paise": c.max_paise,
            "settlement": c.settlement,
            "blurb": c.blurb,
        }
        for c in (CHANNELS[k] for k in order)
    ]


# ------------------------------------------------------------------- IFSC
#: An IFSC is four letters, a zero, then six alphanumerics. Validating the
#: shape is not validating the bank -- a well-formed code for a branch that
#: does not exist still fails at the rail -- but it catches the typo that would
#: otherwise become a payment to nobody.
IFSC_LENGTH = 11


def valid_ifsc(code: str) -> bool:
    c = (code or "").strip().upper()
    return (
        len(c) == IFSC_LENGTH
        and c[:4].isalpha()
        and c[4] == "0"
        and c[5:].isalnum()
    )


def normalise_ifsc(code: str) -> str:
    return (code or "").strip().upper()


def valid_account_number(number: str) -> bool:
    n = (number or "").strip()
    return n.isdigit() and 9 <= len(n) <= 18
