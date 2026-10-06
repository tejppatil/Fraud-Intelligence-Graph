"""Payment rails and the rules each one carries.

Separate from `fig.risk` on purpose: these are the constraints of the payment
system itself -- what UPI will carry, what RTGS refuses below -- and they apply
whether or not a fraud control exists. A payment that breaks a rail's rules is
rejected before the risk engine is asked anything, because there is nothing to
assess about a payment that cannot be made.
"""

from .channels import (
    CHANNELS,
    Channel,
    as_list,
    get,
    normalise_ifsc,
    valid_account_number,
    valid_ifsc,
)

__all__ = [
    "CHANNELS",
    "Channel",
    "get",
    "as_list",
    "valid_ifsc",
    "normalise_ifsc",
    "valid_account_number",
]
