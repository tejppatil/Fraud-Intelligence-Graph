"""Feature assembly for the mule classifier.

The features come from the behavioural profiles the rest of the platform
already computes, so the model sees exactly what the rules see and no more. It
gets no privileged view.

Two properties matter more than the feature list itself.

**No label may reach the matrix.** `ground_truth` is read only by the
evaluation harness. `ProfileBuilder` already refuses to emit a forbidden field;
this module asserts it again at the boundary, because a leak here would produce
an excellent model and a worthless one, and the failure is silent.

**The column order is part of the model.** A model trained on one ordering and
served another produces confident nonsense rather than an error, so the order
is written into the model card and checked on load.
"""
from __future__ import annotations

from typing import Any, Iterable

import numpy as np

from ..analytics.profile import FORBIDDEN_FEATURES
from ..db.store import Store

#: Fields that are identifiers, bookkeeping or free text rather than behaviour.
#: `community_id` is excluded deliberately: it is an arbitrary integer label
#: from a clustering pass, and a tree model will happily memorise particular
#: community numbers, which generalises to nothing.
NON_FEATURES = {
    "as_of_epoch",
    "community_id",
    "peer_cohort",
    "account_type",
}

#: Categorical fields worth keeping, one-hot encoded rather than dropped.
CATEGORICAL = ("account_type",)

#: Account types the encoder knows about. Anything else falls into the
#: implicit "other" bucket of all-zeros, so an unseen type degrades to a
#: missing signal rather than an exception at inference time.
ACCOUNT_TYPES = ("SAVINGS", "CURRENT", "WALLET", "MERCHANT", "ESCROW")


class LeakageError(RuntimeError):
    """A label-bearing field reached the feature matrix."""


def feature_names(profiles: dict[str, dict[str, Any]]) -> list[str]:
    """The sorted numeric feature columns, plus the one-hot account types.

    Sorted so that two runs over the same data produce the same ordering
    regardless of dictionary insertion order.
    """
    numeric: set[str] = set()
    for feats in profiles.values():
        for k, v in feats.items():
            if k in NON_FEATURES or k in FORBIDDEN_FEATURES:
                continue
            if isinstance(v, bool) or isinstance(v, (int, float)):
                numeric.add(k)
    names = sorted(numeric)
    names += [f"account_type={t}" for t in ACCOUNT_TYPES]
    return names


def _row(feats: dict[str, Any], names: list[str]) -> list[float]:
    out: list[float] = []
    acct_type = str(feats.get("account_type") or "").upper()
    for name in names:
        if name.startswith("account_type="):
            out.append(1.0 if acct_type == name.split("=", 1)[1] else 0.0)
            continue
        v = feats.get(name)
        # A feature the profile did not compute is NaN, not zero. LightGBM
        # handles missing values natively by learning a default direction, and
        # zero would be a claim the platform is not entitled to make.
        out.append(float(v) if isinstance(v, (int, float)) and v is not None
                   else float("nan"))
    return out


def build_matrix(
    profiles: dict[str, dict[str, Any]],
    names: list[str] | None = None,
) -> tuple[np.ndarray, list[str], list[str]]:
    """Return (X, accounts, names).

    Raises :class:`LeakageError` if any profile carries a label field.
    """
    for account, feats in profiles.items():
        leaked = FORBIDDEN_FEATURES & set(feats)
        if leaked:
            raise LeakageError(
                f"{account}: profile carries label field(s) {sorted(leaked)}; "
                f"the classifier must never see ground truth"
            )
    names = names or feature_names(profiles)
    accounts = sorted(profiles)
    X = np.asarray([_row(profiles[a], names) for a in accounts], dtype=np.float64)
    return X, accounts, names


def load_labels(store: Store, accounts: Iterable[str]) -> np.ndarray:
    """Binary labels from `ground_truth`, for training and evaluation only.

    This is the one place in the codebase that reads ground truth outside the
    evaluation harness, and it exists only so a supervised model can be fitted
    at all. No detector, rule, or scoring path calls it, and the trained model
    carries no trace of the labels beyond its own parameters.
    """
    positives = {
        r[0] for r in store.query(
            "SELECT account_id FROM ground_truth WHERE role <> 'BENIGN'"
        )
    }
    return np.asarray([1 if a in positives else 0 for a in accounts], dtype=np.int8)
