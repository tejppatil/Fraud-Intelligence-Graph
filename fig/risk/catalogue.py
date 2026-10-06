"""Plain-language descriptions of every payment-time check.

The account rules describe themselves: `rules.yaml` gives each one a name and
an explanation template. The payment-time checks in `fig.risk.transaction` are
code, and their weights are a dictionary of identifiers. An investigator
looking at a held payment is owed more than `device_binding_fresh: 30`, so this
module says, once, what each check looks for.

Kept beside the weights rather than inside the assessor so that the Rules page
can list every check without running one, and a test can insist that no check
is added without a description.
"""
from __future__ import annotations

from typing import Any

from ..config import ChainConfig
from . import policy
from .transaction import WEIGHTS

#: code -> (component, description)
CHECKS: dict[str, tuple[str, str]] = {
    "device_unknown_to_account": (
        "digital_infra",
        ("The payment came from a phone this account has never used before."),
    ),
    "device_new_to_platform": (
        "digital_infra",
        ("The phone was first seen by the platform within 15 minutes of the "
         "payment: install-then-pay, the takeover shape."),
    ),
    "device_binding_fresh": (
        "digital_infra",
        ("The account was added to this phone (not opened on it) within the "
         "last 24 hours."),
    ),
    "device_fingerprint_shared": (
        "digital_infra",
        ("The phone's fingerprint is also used by other accounts, and is "
         "rare enough in the population for that to mean something."),
    ),
    "device_automation_hints": (
        "digital_infra",
        ("The handset reported signs of an emulator or automation. Lightly "
         "weighted: it is the client's own claim."),
    ),
    "device_timezone_mismatch": (
        "digital_infra",
        ("The phone's clock is set to a different region from the one its "
         "address geolocates to."),
    ),
    "auth_failure_burst": (
        "digital_infra",
        ("Several failed sign-ins on this account shortly before the session "
         "the payment was made in."),
    ),
    "auth_step_down_to_otp": (
        "digital_infra",
        ("The session was opened with a one-time code after stronger methods "
         "failed."),
    ),
    "repeated_policy_blocks": (
        "ip_origin",
        ("Two or more earlier payments from this account were refused by the "
         "access policy in the last 24 hours: connections being tried until "
         "one is accepted."),
    ),
    "amount_above_history": (
        "financial_behaviour",
        ("The amount is well above this account's own 95th-percentile "
         "payment."),
    ),
    "velocity_burst": (
        "financial_behaviour",
        ("More than five payments from this account in the past hour."),
    ),
    "first_time_payee": (
        "financial_behaviour",
        ("First payment from this account to this payee. The weakest signal "
         "in the set; on its own it never stops a payment."),
    ),
    "rapid_pass_through": (
        "financial_behaviour",
        ("Money paid out within 30 minutes of arriving, at 70% or more of "
         "what came in. Not counted separately when it is part of a mule "
         "chain."),
    ),
    "payee_recently_opened": (
        "graph_structure",
        ("The payee account was opened only recently."),
    ),
    "payee_fan_in": (
        "graph_structure",
        ("The payee has received from many distinct senders in the last 24 "
         "hours: a collection account's shape."),
    ),
    "payee_already_prioritised": (
        "graph_structure",
        ("The platform already ranks the payee ELEVATED or higher."),
    ),
    "mule_chain": (
        "financial_behaviour",
        ("This payment completes a chain of three or more settled hops in 24 "
         "hours, each forwarding at least half of what it received. "
         "Evidence, not a verdict: capped below the decline threshold."),
    ),
    "access_policy": (
        "access_policy",
        ("Where the payment was made from. Outside the allowed countries, or "
         "over a VPN, proxy, Tor or datacenter connection, it is refused "
         "before scoring; if the country cannot be established it is held."),
    ),
}


def check_catalogue() -> list[dict[str, Any]]:
    chain = ChainConfig.from_env()
    weights = {**WEIGHTS,
               "mule_chain": chain.weight_3,
               "access_policy": 0.0}
    return [
        {"code": code, "component": component, "description": text,
         "weight": weights.get(code, 0.0),
         "hard_block": code == "access_policy"}
        for code, (component, text) in CHECKS.items()
    ]


POLICY_CODES = (policy.GEO_BLOCKED, policy.ANONYMISER_BLOCKED, policy.GEO_UNKNOWN)
