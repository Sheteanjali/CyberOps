
"""
CyberLab AI - Trained ML Phishing Predictor
===========================================

File: backend/ml_predictor.py
Version: 3.1.0

Features:
- Real inference from trained phishing model
- Exact training feature order
- Strict feature validation
- Finite numeric input checks
- Verified phishing class mapping
- Probability validation
- Model prediction and confidence
- Explainable AI (XAI) integration
- Model metadata and correlation interface

No synthetic, random or hardcoded predictions.
"""

from __future__ import annotations

import logging
import math
from pathlib import Path
from typing import Any

import joblib
import numpy as np


ENGINE_VERSION = "3.1.0"

logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent.parent

MODEL_PATH = ROOT / "models" / "phishing_model.joblib"


# ============================================================
# LOAD TRAINED MODEL
# ============================================================

if not MODEL_PATH.is_file():
    raise RuntimeError(
        f"Trained phishing model not found: {MODEL_PATH}. "
        "Run: python -m backend.train_model"
    )

try:
    SAVED_MODEL = joblib.load(MODEL_PATH)
except Exception as exc:
    logger.exception("Failed to load phishing model")
    raise RuntimeError(
        f"Unable to load trained phishing model: {exc}"
    ) from exc


if not isinstance(SAVED_MODEL, dict):
    raise RuntimeError(
        "Invalid phishing model package: expected a dictionary."
    )

if "model" not in SAVED_MODEL:
    raise RuntimeError(
        "Invalid phishing model package: 'model' is missing."
    )

if "features" not in SAVED_MODEL:
    raise RuntimeError(
        "Invalid phishing model package: 'features' is missing."
    )

MODEL = SAVED_MODEL["model"]
FEATURES = SAVED_MODEL["features"]
MODEL_TYPE = type(MODEL).__name__


# ============================================================
# VALIDATE TRAINED MODEL
# ============================================================

if not hasattr(MODEL, "predict"):
    raise RuntimeError(
        "The trained model does not support predict()."
    )

if not hasattr(MODEL, "predict_proba"):
    raise RuntimeError(
        "The trained model does not support predict_proba()."
    )

if not isinstance(FEATURES, (list, tuple)):
    raise RuntimeError(
        "Saved model features must be a list or tuple."
    )

if not FEATURES:
    raise RuntimeError(
        "The trained model has no saved feature names."
    )

if not all(
    isinstance(name, str) and name.strip()
    for name in FEATURES
):
    raise RuntimeError(
        "Saved model contains invalid feature names."
    )

if len(set(FEATURES)) != len(FEATURES):
    raise RuntimeError(
        "Saved model contains duplicate feature names."
    )

FEATURES = tuple(FEATURES)


# ============================================================
# CLASS MAPPING
# ============================================================

def _get_class_labels() -> list[Any]:
    classes = getattr(MODEL, "classes_", None)

    if classes is None:
        raise RuntimeError(
            "The trained classifier does not expose class labels."
        )

    labels = [
        value.item()
        if isinstance(value, np.generic)
        else value
        for value in classes
    ]

    if len(labels) != 2:
        raise RuntimeError(
            "Expected a binary phishing classifier with "
            "classes 0 and 1."
        )

    if set(labels) != {0, 1}:
        raise RuntimeError(
            "Unexpected model labels. Expected "
            "0 = legitimate and 1 = phishing."
        )

    return labels


CLASS_LABELS = _get_class_labels()
PHISHING_CLASS_INDEX = CLASS_LABELS.index(1)


def _get_phishing_class_index() -> int:
    """Retained for backward compatibility."""
    return PHISHING_CLASS_INDEX


# ============================================================
# FEATURE VALIDATION
# ============================================================

def _validate_features(features: Any) -> None:
    if not isinstance(features, dict):
        raise ValueError(
            "URL features must be supplied as a dictionary."
        )

    missing = [
        name for name in FEATURES
        if name not in features
    ]

    if missing:
        raise ValueError(
            "ML prediction cannot continue because "
            "required features are missing: "
            + ", ".join(missing)
        )


def _build_feature_vector(features: dict) -> np.ndarray:
    _validate_features(features)

    values = []

    for name in FEATURES:
        value = features[name]

        if isinstance(value, bool):
            value = int(value)

        try:
            number = float(value)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(
                f"Feature '{name}' contains an invalid "
                "numeric value."
            ) from exc

        if not math.isfinite(number):
            raise ValueError(
                f"Feature '{name}' contains NaN or infinity."
            )

        values.append(number)

    return np.asarray([values], dtype=np.float64)


# ============================================================
# PROBABILITY VALIDATION
# ============================================================

def _validated_probabilities(raw: Any) -> np.ndarray:
    try:
        probabilities = np.asarray(raw, dtype=np.float64)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(
            "The trained model returned invalid probabilities."
        ) from exc

    if probabilities.shape != (1, len(CLASS_LABELS)):
        raise RuntimeError(
            "The trained model returned an unexpected "
            "probability array shape."
        )

    if not np.all(np.isfinite(probabilities)):
        raise RuntimeError(
            "The trained model returned NaN or infinite "
            "probabilities."
        )

    if np.any(probabilities < -1e-8) or np.any(
        probabilities > 1 + 1e-8
    ):
        raise RuntimeError(
            "The trained model returned probabilities "
            "outside the range 0 to 1."
        )

    if not np.isclose(
        float(probabilities[0].sum()),
        1.0,
        atol=1e-6,
    ):
        raise RuntimeError(
            "The trained model returned probabilities "
            "that do not sum to 1."
        )

    return probabilities[0]


# ============================================================
# REAL ML PREDICTION
# ============================================================

def predict(features: dict) -> dict[str, Any]:
    """
    Run the actual trained phishing classifier.

    Existing response keys are preserved for
    compatibility with main.py and frontend code.
    """

    x = _build_feature_vector(features)

    try:
        raw_probabilities = MODEL.predict_proba(x)
        raw_predictions = MODEL.predict(x)
    except Exception as exc:
        logger.exception("Phishing model inference failed")
        raise RuntimeError(
            "ML inference failed. Check that the saved "
            "model and URL feature extractor are compatible."
        ) from exc

    probabilities = _validated_probabilities(
        raw_probabilities
    )

    try:
        prediction_values = np.asarray(
            raw_predictions
        ).reshape(-1)

        if len(prediction_values) != 1:
            raise ValueError(
                "Unexpected prediction array length."
            )

        prediction = int(prediction_values[0])
    except (TypeError, ValueError, OverflowError) as exc:
        raise RuntimeError(
            "The trained model returned an invalid class."
        ) from exc

    if prediction not in (0, 1):
        raise RuntimeError(
            "The trained model predicted an unknown class."
        )

    phishing_probability = float(
        probabilities[PHISHING_CLASS_INDEX]
    )

    legitimate_probability = float(
        probabilities[CLASS_LABELS.index(0)]
    )

    confidence = float(
        probabilities[CLASS_LABELS.index(prediction)]
    )

    if phishing_probability >= 0.70:
        model_label = "Likely Phishing"
    elif phishing_probability >= 0.40:
        model_label = "Suspicious"
    else:
        model_label = "Likely Benign"

    return {
        "phishing_probability": round(
            phishing_probability * 100, 2
        ),
        "legitimate_probability": round(
            legitimate_probability * 100, 2
        ),
        "prediction": prediction,
        "predicted_class": (
            "Phishing"
            if prediction == 1
            else "Legitimate"
        ),
        "model_label": model_label,
        "confidence": round(confidence * 100, 2),
        "model_type": MODEL_TYPE,
        "feature_count": len(FEATURES),
        "features_used": list(FEATURES),
        "model_loaded": True,
        "model_file": MODEL_PATH.name,
        "prediction_source": (
            "Live inference from trained "
            "phishing detection model"
        ),
    }


# ============================================================
# EXPLAINABLE AI
# ============================================================

def explain_prediction(
    features: dict,
    top_n: int = 10,
):
    """
    Explain the actual trained model prediction
    using the existing XAI service.
    """

    _validate_features(features)

    # Validate numeric inputs before invoking XAI.
    _build_feature_vector(features)

    if isinstance(top_n, bool) or not isinstance(top_n, int):
        raise ValueError("top_n must be an integer.")

    if not 1 <= top_n <= len(FEATURES):
        raise ValueError(
            f"top_n must be between 1 and {len(FEATURES)}."
        )

    from .model_explainability import explain

    return explain(
        MODEL,
        FEATURES,
        features,
        top_n,
    )


# ============================================================
# MODEL METADATA
# ============================================================

def model_metadata() -> dict[str, Any]:
    return {
        "engine_version": ENGINE_VERSION,
        "model_type": MODEL_TYPE,
        "model_file": MODEL_PATH.name,
        "feature_count": len(FEATURES),
        "features": list(FEATURES),
        "classes": list(CLASS_LABELS),
        "supports_probability": True,
        "loaded": True,
    }


# ============================================================
# SOC CORRELATION INTERFACE
# ============================================================

def correlation_view(result: dict | None) -> dict[str, Any]:
    """
    Convert a prediction result into the existing
    SOC correlation response structure.
    """

    if result is None:
        result = {}

    if not isinstance(result, dict):
        raise ValueError(
            "ML correlation result must be a dictionary."
        )

    return {
        "engine": "ml_predictor",
        "engine_version": ENGINE_VERSION,
        "available": result.get("model_loaded") is True,
        "prediction": result.get("prediction"),
        "predicted_class": result.get("predicted_class"),
        "phishing_probability": result.get(
            "phishing_probability"
        ),
        "legitimate_probability": result.get(
            "legitimate_probability"
        ),
        "confidence": result.get("confidence"),
        "model_label": result.get("model_label"),
        "model_type": result.get("model_type"),
        "feature_count": result.get("feature_count"),
        "prediction_source": result.get(
            "prediction_source"
        ),
    }


# ============================================================
# ENGINE CAPABILITIES
# ============================================================

def capabilities() -> dict[str, Any]:
    return {
        "engine_version": ENGINE_VERSION,
        "live_model_inference": True,
        "synthetic_predictions": False,
        "strict_feature_validation": True,
        "xai": True,
        "correlation_ready": True,
        "model_loaded": True,
    }
