"""Machine learning layer: the mule classifier and its explanations.

The model is one component among seven in risk fusion, weighted below
financial behaviour and graph structure. It modulates the deterministic layers
rather than replacing them, which is the design's stated position: rules run
first and are always explainable, and a model outage degrades quality rather
than correctness.

Everything here is optional. `load_classifier()` returns None when no model has
been trained, and the fusion layer reports the component as unavailable rather
than as zero.
"""

from .features import LeakageError, build_matrix, feature_names, load_labels
from .infer import Classifier, ModelScore, load_classifier

__all__ = [
    "Classifier",
    "ModelScore",
    "load_classifier",
    "build_matrix",
    "feature_names",
    "load_labels",
    "LeakageError",
]
