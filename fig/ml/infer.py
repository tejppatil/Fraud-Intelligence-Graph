"""Load the trained classifier and score accounts, with SHAP attributions.

The output of this module is a `model_score` component for risk fusion, and it
has to obey the same contract as every other component:

  * it decomposes into named reasons with real values, so the SHAP drivers are
    rendered as sentences rather than as a bare number;
  * when no model is present the component is **unavailable**, never zero --
    the fusion layer excludes absent components from the weighted mean, and a
    zero would be an active claim that the model found nothing;
  * it is weighted below financial behaviour and graph structure in
    `FusionConfig`, because a statistical score is weaker evidence than a
    settlement record.
"""
from __future__ import annotations

import json
import pickle
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from ..analytics.profile import load_profiles
from ..db.store import Store
from .features import build_matrix
from .train import CARD_PATH, MODEL_PATH

#: How many SHAP drivers to render per account. Three is what fits in a
#: sentence an investigator will actually read.
TOP_DRIVERS = 3

#: Human wording for the feature names that surface most often. Anything not
#: listed falls back to the raw name with underscores removed, which is ugly
#: but never wrong.
FEATURE_PROSE = {
    "forward_ratio": "share of inflow passed straight on",
    "forward_ratio_z": "pass-through rate against peers",
    "median_retention_s": "how long money is held",
    "median_retention_s_z": "holding time against peers",
    "new_counterparty_ratio": "share of counterparties never seen before",
    "new_counterparty_ratio_z": "new-counterparty rate against peers",
    "unique_senders": "distinct senders",
    "unique_senders_z": "distinct senders against peers",
    "unique_receivers": "distinct receivers",
    "unique_receivers_z": "distinct receivers against peers",
    "in_value_paise_z": "inbound value against peers",
    "out_value_paise_z": "outbound value against peers",
    "account_age_days": "account age",
    "shared_device_peers": "accounts sharing a device",
    "shared_ip_peers": "accounts sharing an address",
    "ip_count": "distinct addresses used",
    "ip_count_z": "address churn against peers",
    "device_count": "distinct devices used",
    "burstiness": "burstiness of activity",
    "burstiness_z": "burstiness against peers",
    "night_value_ratio": "share of value moved at night",
    "counterparty_entropy_in": "spread of senders",
    "counterparty_entropy_out": "spread of receivers",
    "k_core": "density of the surrounding community",
    "community_size": "size of the surrounding community",
    "pagerank": "centrality in the money graph",
    "betweenness": "how often money routes through this account",
    "amount_roundness": "roundness of amounts",
    "channel_diversity": "spread across payment channels",
}


def _prose(name: str) -> str:
    if name.startswith("account_type="):
        return f"account type {name.split('=', 1)[1].lower()}"
    return FEATURE_PROSE.get(name, name.replace("_", " "))


@dataclass
class ModelScore:
    account: str
    probability: float
    drivers: list[str]

    def as_tuple(self) -> tuple[float, list[str]]:
        """The shape the transaction assessor expects."""
        return self.probability, self.drivers


class Classifier:
    """A trained model, its calibrator and its feature order."""

    def __init__(self, model, calibrator, features: list[str], version: str) -> None:
        self.model = model
        self.calibrator = calibrator
        self.features = features
        self.version = version
        self._explainer = None

    # ------------------------------------------------------------- loading
    @classmethod
    def load(cls, path: Path | str | None = None) -> "Classifier | None":
        """Load the model, or return None if there is not one.

        None is a supported state, not an error. The platform is designed to
        run without a model and to say so, and a deployment that has not
        trained one should degrade rather than refuse to start.
        """
        p = Path(path or MODEL_PATH)
        if not p.exists():
            return None
        try:
            with p.open("rb") as fh:
                blob = pickle.load(fh)
            return cls(blob["model"], blob["calibrator"], blob["features"],
                       blob.get("version", "unversioned"))
        except Exception:
            # A model file that cannot be read is the same situation as no
            # model at all: the component is unavailable and everything else
            # continues to work.
            return None

    @staticmethod
    def card(path: Path | str | None = None) -> dict[str, Any] | None:
        p = Path(path or CARD_PATH)
        if not p.exists():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None

    # ------------------------------------------------------------- scoring
    def predict(self, X: np.ndarray) -> np.ndarray:
        raw = self.model.predict_proba(X)[:, 1]
        return np.asarray(self.calibrator.predict(raw), dtype=np.float64)

    def _shap(self, X: np.ndarray) -> np.ndarray | None:
        """SHAP values for the positive class, or None if shap is absent.

        Exact for a tree ensemble rather than sampled, which is why the
        drivers can be stated as fact rather than as an approximation.
        """
        try:
            import shap
        except ImportError:
            return None
        if self._explainer is None:
            self._explainer = shap.TreeExplainer(self.model)
        try:
            values = self._explainer.shap_values(X)
        except Exception:
            return None
        if isinstance(values, list):              # older shap: one array per class
            values = values[1] if len(values) > 1 else values[0]
        values = np.asarray(values)
        if values.ndim == 3:                      # (n, features, classes)
            values = values[:, :, -1]
        return values

    def score_accounts(
        self,
        store: Store,
        window: str = "24h",
        profiles: dict[str, dict] | None = None,
    ) -> dict[str, ModelScore]:
        """Score every profiled account. Returns {account_id: ModelScore}."""
        profiles = profiles if profiles is not None else load_profiles(store, window)
        if not profiles:
            return {}
        X, accounts, _ = build_matrix(profiles, self.features)
        probs = self.predict(X)
        shap_values = self._shap(X)

        out: dict[str, ModelScore] = {}
        for i, account in enumerate(accounts):
            drivers: list[str] = []
            if shap_values is not None:
                row = shap_values[i]
                # Only drivers that pushed the score *up* are reported. A
                # negative contribution is a reason the model was less
                # concerned, which belongs in a contra-factor list rather than
                # in a list of reasons for concern.
                order = np.argsort(-row)
                for j in order[:TOP_DRIVERS]:
                    if row[j] <= 0:
                        break
                    name = self.features[j]
                    raw = profiles[account].get(name.split("=")[0])
                    value = (f" {raw:,.2f}".rstrip("0").rstrip(".")
                             if isinstance(raw, float)
                             else f" {raw}" if raw is not None else "")
                    drivers.append(f"{_prose(name)}{value}")
            out[account] = ModelScore(account, float(probs[i]), drivers)
        return out


def load_classifier(path: Path | str | None = None) -> Classifier | None:
    return Classifier.load(path)
