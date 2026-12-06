
"""
CyberLab AI - Advanced Model Explainability Engine
===================================================

File: backend/model_explainability.py
Version: 4.2.0

Provides:
- Real trained-model predictions and phishing probabilities
- Global feature importance
- Transparent local feature-ranking proxy
- Feature groups and readable explanations
- Optional genuine SHAP attribution
- Schema-aware explanation fingerprints
- Explicit limitations and capability reporting
- Strict feature and output validation

No fabricated SHAP values or synthetic predictions.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import logging
import math
from typing import Any

import numpy as np

ENGINE_VERSION = "4.2.0"
logger = logging.getLogger(__name__)


# ============================================================
# FEATURE KNOWLEDGE
# ============================================================

FEATURE_LABELS = {
    "url_length": "URL Length",
    "hostname_length": "Hostname Length",
    "path_length": "Path Length",
    "query_length": "Query Length",
    "subdomain_count": "Subdomain Count",
    "dot_count": "Dot Count",
    "hyphen_count": "Hyphen Count",
    "digit_count": "Digit Count",
    "special_char_count": "Special Character Count",
    "at_count": "@ Symbol Count",
    "slash_count": "Slash Count",
    "equal_count": "Equals Symbol Count",
    "question_count": "Question Mark Count",
    "ampersand_count": "Ampersand Count",
    "percent_count": "Percent-Encoding Count",
    "url_entropy": "URL Entropy",
    "has_ip": "IP Address in URL",
    "ip_in_url": "IP Address in URL",
    "is_ip_host": "IP Address as Host",
    "has_at_symbol": "@ Symbol in URL",
    "has_punycode": "Punycode Hostname",
    "has_shortener": "URL Shortener",
    "has_https": "HTTPS Usage",
    "uses_https": "HTTPS Usage",
    "suspicious_keyword_count": "Suspicious Keyword Count",
    "brand_mismatch_count": "Brand/Domain Mismatch",
    "redirect_parameter_count": "Redirect Parameter Count",
}

FEATURE_GROUPS = {
    "url_length": "URL Structure",
    "hostname_length": "URL Structure",
    "path_length": "URL Structure",
    "query_length": "URL Structure",
    "subdomain_count": "Domain Structure",
    "dot_count": "Domain Structure",
    "hyphen_count": "Domain Structure",
    "digit_count": "Lexical Pattern",
    "special_char_count": "Lexical Pattern",
    "at_count": "Obfuscation",
    "slash_count": "URL Structure",
    "equal_count": "Query Structure",
    "question_count": "Query Structure",
    "ampersand_count": "Query Structure",
    "percent_count": "Obfuscation",
    "url_entropy": "Lexical Pattern",
    "has_ip": "Host Identity",
    "ip_in_url": "Host Identity",
    "is_ip_host": "Host Identity",
    "has_at_symbol": "Obfuscation",
    "has_punycode": "Impersonation",
    "has_shortener": "Obfuscation",
    "has_https": "Transport",
    "uses_https": "Transport",
    "suspicious_keyword_count": "Phishing Language",
    "brand_mismatch_count": "Impersonation",
    "redirect_parameter_count": "Redirection",
}

RISK_DIRECTION = {
    name: "higher_risk"
    for name in (
        "url_length",
        "hostname_length",
        "path_length",
        "query_length",
        "subdomain_count",
        "dot_count",
        "hyphen_count",
        "digit_count",
        "special_char_count",
        "at_count",
        "percent_count",
        "url_entropy",
        "has_ip",
        "ip_in_url",
        "is_ip_host",
        "has_at_symbol",
        "has_punycode",
        "has_shortener",
        "suspicious_keyword_count",
        "brand_mismatch_count",
        "redirect_parameter_count",
    )
}

RISK_DIRECTION["has_https"] = "contextual"
RISK_DIRECTION["uses_https"] = "contextual"

RISK_DIRECTION["slash_count"] = "contextual"
RISK_DIRECTION["equal_count"] = "contextual"
RISK_DIRECTION["question_count"] = "contextual"
RISK_DIRECTION["ampersand_count"] = "contextual"


# ============================================================
# GENERAL HELPERS
# ============================================================

def _safe_float(value, default=None):
    try:
        if value is None:
            return default

        number = float(value)

        if not math.isfinite(number):
            return default

        return number

    except (TypeError, ValueError, OverflowError):
        return default


def _normalize_probability(value):
    """
    Convert an actual probability from 0-1 to percent.

    This helper expects a probability, not an already
    formatted percentage.
    """
    number = _safe_float(value)

    if number is None or not 0 <= number <= 1:
        return None

    return round(number * 100, 2)


def _display_name(name):
    return FEATURE_LABELS.get(
        name,
        str(name).replace("_", " ").strip().title(),
    )


def _feature_group(name):
    return FEATURE_GROUPS.get(name, "Other")


def _model_name(model):
    return (
        type(model).__name__
        if model is not None
        else "Unknown"
    )


def _fingerprint(payload):
    encoded = json.dumps(
        payload,
        sort_keys=True,
        default=str,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


def _json_scalar(value):
    if isinstance(value, np.generic):
        return value.item()

    return value


def _normalize_top_n(value, default, maximum):
    try:
        if isinstance(value, bool):
            raise ValueError

        number = int(value)

        return max(
            1,
            min(number, maximum),
        )

    except (TypeError, ValueError, OverflowError):
        return min(default, maximum)


def _validate_schema(feature_names):
    if feature_names is None:
        raise ValueError(
            "Feature schema is unavailable."
        )

    names = list(feature_names)

    if not names:
        raise ValueError(
            "Feature schema is empty."
        )

    if not all(
        isinstance(name, str) and name.strip()
        for name in names
    ):
        raise ValueError(
            "Feature names must be nonempty strings."
        )

    if len(set(names)) != len(names):
        raise ValueError(
            "Feature schema contains duplicate names."
        )

    return names


# ============================================================
# FEATURE VECTOR
# ============================================================

def _build_vector(feature_names, features):
    """
    Use the exact feature order supplied by ml_predictor.

    Missing and nonnumeric features are rejected rather
    than silently replaced with zero.
    """

    names = _validate_schema(feature_names)

    if isinstance(features, dict):
        missing = [
            name
            for name in names
            if name not in features
        ]

        if missing:
            raise ValueError(
                "Missing required features: "
                + ", ".join(missing)
            )

        values = [
            features[name]
            for name in names
        ]

    elif hasattr(features, "columns") and hasattr(
        features, "iloc"
    ):
        missing = [
            name
            for name in names
            if name not in features.columns
        ]

        if missing:
            raise ValueError(
                "Missing DataFrame features: "
                + ", ".join(missing)
            )

        if len(features) != 1:
            raise ValueError(
                "Expected exactly one sample."
            )

        values = [
            features.iloc[0][name]
            for name in names
        ]

    elif isinstance(
        features,
        (list, tuple, np.ndarray),
    ):
        try:
            array = np.asarray(
                features,
                dtype=object,
            )
        except Exception as exc:
            raise ValueError(
                "Unable to construct feature vector."
            ) from exc

        if array.ndim == 2 and array.shape[0] == 1:
            array = array[0]

        if (
            array.ndim != 1
            or len(array) != len(names)
        ):
            raise ValueError(
                "Feature vector length does not match "
                "the trained model schema."
            )

        values = array.tolist()

    else:
        raise ValueError(
            "Features must be a dictionary, DataFrame, "
            "or numeric sequence."
        )

    numeric = []

    for name, value in zip(names, values):
        if isinstance(value, bool):
            value = int(value)

        number = _safe_float(value)

        if number is None:
            raise ValueError(
                f"Invalid numeric feature: {name}"
            )

        numeric.append(number)

    vector = np.asarray(
        [numeric],
        dtype=np.float64,
    )

    return names, vector


# ============================================================
# MODEL CLASS AND PROBABILITY
# ============================================================

def _classes(model):
    labels = getattr(
        model,
        "classes_",
        None,
    )

    if labels is None:
        raise ValueError(
            "Model does not expose class labels."
        )

    return [
        _json_scalar(value)
        for value in labels
    ]


def _phishing_index(model):
    labels = _classes(model)

    if len(labels) != 2 or set(labels) != {0, 1}:
        raise ValueError(
            "Expected class labels 0=legitimate "
            "and 1=phishing."
        )

    return labels.index(1)


def _get_prediction(model, feature_names, features):
    try:
        _, vector = _build_vector(
            feature_names,
            features,
        )

        result = np.asarray(
            model.predict(vector)
        ).reshape(-1)

        if len(result) != 1:
            return None

        value = _json_scalar(result[0])

        return int(value) if value in (0, 1) else None

    except Exception:
        logger.debug(
            "XAI prediction unavailable",
            exc_info=True,
        )

        return None


def _get_probability(
    model,
    feature_names,
    features,
):
    if not hasattr(model, "predict_proba"):
        return None

    try:
        _, vector = _build_vector(
            feature_names,
            features,
        )

        index = _phishing_index(model)

        probabilities = np.asarray(
            model.predict_proba(vector),
            dtype=float,
        )

        if probabilities.shape != (1, 2):
            return None

        if not np.all(
            np.isfinite(probabilities)
        ):
            return None

        if (
            np.any(probabilities < 0)
            or np.any(probabilities > 1)
        ):
            return None

        if not np.isclose(
            probabilities[0].sum(),
            1.0,
            atol=1e-6,
        ):
            return None

        return _normalize_probability(
            probabilities[0, index]
        )

    except Exception:
        logger.debug(
            "XAI probability unavailable",
            exc_info=True,
        )

        return None


# ============================================================
# GLOBAL FEATURE IMPORTANCE
# ============================================================

def _get_importances(model):
    values = getattr(
        model,
        "feature_importances_",
        None,
    )

    if values is None:
        return None

    try:
        importances = np.asarray(
            values,
            dtype=float,
        ).reshape(-1)

        if not np.all(
            np.isfinite(importances)
        ):
            return None

        if np.any(importances < 0):
            return None

        return importances.tolist()

    except (TypeError, ValueError):
        return None


# ============================================================
# FEATURE ANALYSIS
# ============================================================

def _build_feature_rows(
    model,
    feature_names,
    features,
):
    importances = _get_importances(model)

    if importances is None:
        return None

    names, vector = _build_vector(
        feature_names,
        features,
    )

    if len(importances) != len(names):
        raise ValueError(
            "Feature importance count does not match "
            "the model feature schema."
        )

    rows = []

    for index, name in enumerate(names):
        value = float(vector[0, index])
        weight = float(importances[index])

        # Transparent heuristic ranking.
        # This is NOT genuine model attribution.
        proxy = abs(value) * weight

        rows.append({
            "feature": name,
            "display_name": _display_name(name),
            "group": _feature_group(name),
            "value": round(value, 6),
            "global_importance": round(weight, 8),
            "impact_proxy": round(proxy, 8),
            "risk_direction": RISK_DIRECTION.get(
                name,
                "unknown",
            ),
        })

    return rows


def _normalize_local_impacts(rows):
    total = sum(
        row["impact_proxy"]
        for row in rows
    )

    for row in rows:
        row["relative_local_impact_percent"] = round(
            row["impact_proxy"] / total * 100
            if total > 0
            else 0.0,
            2,
        )

    return rows


def _group_summary(rows):
    groups = {}

    for row in rows:
        name = row["group"]

        if name not in groups:
            groups[name] = {
                "group": name,
                "feature_count": 0,
                "global_importance": 0.0,
                "impact_proxy": 0.0,
            }

        groups[name]["feature_count"] += 1

        groups[name]["global_importance"] += (
            row["global_importance"]
        )

        groups[name]["impact_proxy"] += (
            row["impact_proxy"]
        )

    total = sum(
        item["impact_proxy"]
        for item in groups.values()
    )

    result = []

    for item in groups.values():
        item["global_importance"] = round(
            item["global_importance"],
            8,
        )

        item["impact_proxy"] = round(
            item["impact_proxy"],
            8,
        )

        item["relative_impact_percent"] = round(
            item["impact_proxy"] / total * 100
            if total > 0
            else 0.0,
            2,
        )

        result.append(item)

    return sorted(
        result,
        key=lambda item: item["impact_proxy"],
        reverse=True,
    )


# ============================================================
# HUMAN-READABLE EXPLANATIONS
# ============================================================

def _feature_explanation(row):
    name = row["feature"]
    value = row["value"]
    label = row["display_name"]

    if name in {
        "has_ip",
        "ip_in_url",
        "is_ip_host",
    } and value > 0:
        reason = (
            "The URL uses an IP-based host. "
            "This can reduce normal domain identity context."
        )

    elif name == "has_punycode" and value > 0:
        reason = (
            "The hostname contains Punycode, which may "
            "appear in internationalized-domain impersonation."
        )

    elif name == "has_shortener" and value > 0:
        reason = (
            "A shortened URL can conceal the final "
            "destination from the user."
        )

    elif name in {
        "has_at_symbol",
        "at_count",
    } and value > 0:
        reason = (
            "An @ symbol can make the visible "
            "URL authority confusing."
        )

    elif (
        name == "brand_mismatch_count"
        and value > 0
    ):
        reason = (
            "Brand-related text may be inconsistent "
            "with the observed domain identity."
        )

    elif (
        name == "redirect_parameter_count"
        and value > 0
    ):
        reason = (
            "Redirect parameters can obscure "
            "the intended navigation destination."
        )

    elif (
        name == "suspicious_keyword_count"
        and value > 0
    ):
        reason = (
            "The URL contains keywords associated "
            "with phishing-style lures."
        )

    elif name in {
        "has_https",
        "uses_https",
    }:
        reason = (
            "HTTPS is contextual evidence. "
            "It does not prove website legitimacy."
        )

    elif name == "url_entropy":
        reason = (
            "Character-distribution complexity is "
            "represented by this feature."
        )

    else:
        reason = (
            f"{label} was supplied to the trained model. "
            "Its displayed ranking combines the feature "
            "magnitude with global importance."
        )

    return {
        "feature": name,
        "display_name": label,
        "value": value,
        "relative_impact_percent": row[
            "relative_local_impact_percent"
        ],
        "explanation": reason,
    }


def _build_narrative(
    top_rows,
    probability,
):
    parts = []

    if probability is not None:
        parts.append(
            "The trained classifier estimated "
            f"{probability:.2f}% phishing probability."
        )

    if top_rows:
        names = [
            row["display_name"]
            for row in top_rows[:3]
        ]

        parts.append(
            "The highest heuristic feature rankings "
            "for this sample are "
            + ", ".join(names)
            + "."
        )

    parts.append(
        "These rankings are not causal explanations "
        "or genuine local model attributions."
    )

    return " ".join(parts)


# ============================================================
# OPTIONAL GENUINE SHAP
# ============================================================

def _try_shap(
    model,
    feature_names,
    features,
    top_n,
):
    try:
        import shap

    except ImportError:
        return {
            "available": False,
            "reason": "SHAP is not installed.",
        }

    except Exception:
        return {
            "available": False,
            "reason": "SHAP could not be imported.",
        }

    try:
        names, vector = _build_vector(
            feature_names,
            features,
        )

        class_index = _phishing_index(model)

        explainer = shap.TreeExplainer(model)

        raw_values = explainer.shap_values(
            vector
        )

        # Normalize supported SHAP result formats.
        if isinstance(raw_values, list):
            if len(raw_values) != 2:
                raise ValueError(
                    "Unexpected SHAP class output."
                )

            values = np.asarray(
                raw_values[class_index],
                dtype=float,
            )

        else:
            values = np.asarray(
                raw_values,
                dtype=float,
            )

            # SHAP versions may return:
            # (samples, features, classes)
            if values.ndim == 3:
                expected_shape = (
                    1,
                    len(names),
                    2,
                )

                if values.shape != expected_shape:
                    raise ValueError(
                        "Unexpected SHAP output dimensions."
                    )

                values = values[
                    0,
                    :,
                    class_index,
                ]

        if values.ndim == 2:
            if values.shape != (
                1,
                len(names),
            ):
                raise ValueError(
                    "Unexpected SHAP feature dimensions."
                )

            values = values[0]

        if values.shape != (len(names),):
            raise ValueError(
                "SHAP feature count does not match "
                "the trained model."
            )

        if not np.all(
            np.isfinite(values)
        ):
            raise ValueError(
                "SHAP returned nonfinite values."
            )

        model_output = getattr(
            explainer,
            "model_output",
            "raw",
        )

        rows = []

        for index, name in enumerate(names):
            contribution = float(
                values[index]
            )

            rows.append({
                "feature": name,
                "display_name": _display_name(name),
                "value": round(
                    float(vector[0, index]),
                    6,
                ),
                "shap_value": round(
                    contribution,
                    8,
                ),
                "absolute_shap_value": round(
                    abs(contribution),
                    8,
                ),
                "direction": (
                    "toward_phishing"
                    if contribution > 0
                    else "away_from_phishing"
                    if contribution < 0
                    else "neutral"
                ),
            })

        rows.sort(
            key=lambda row: row[
                "absolute_shap_value"
            ],
            reverse=True,
        )

        return {
            "available": True,
            "method": "TreeSHAP",
            "target_class": 1,
            "model_output": str(
                model_output
            ),
            "top_features": rows[:top_n],
            "note": (
                "These are genuine model-specific "
                "attributions in the stated output "
                "space, not proof of real-world causation."
            ),
        }

    except Exception as exc:
        logger.debug(
            "SHAP explanation unavailable",
            exc_info=True,
        )

        return {
            "available": False,
            "reason": (
                "SHAP explanation unavailable: "
                + type(exc).__name__
            ),
        }


# ============================================================
# MAIN EXPLANATION API
# ============================================================

def explain(
    model,
    feature_names,
    features,
    top_n=10,
    *,
    include_shap=False,
):
    """
    Backward compatible with:

        explain(model, feature_names, features, top_n)

    Optional:

        explain(
            model,
            feature_names,
            features,
            top_n=10,
            include_shap=True,
        )
    """

    if model is None:
        return {
            "available": False,
            "reason": "Model is not available.",
            "engine_version": ENGINE_VERSION,
        }

    try:
        names = _validate_schema(
            feature_names
        )

    except (TypeError, ValueError) as exc:
        return {
            "available": False,
            "reason": str(exc),
            "engine_version": ENGINE_VERSION,
        }

    top_n = _normalize_top_n(
        top_n,
        default=10,
        maximum=min(50, len(names)),
    )

    importances = _get_importances(model)

    if importances is None:
        return {
            "available": False,
            "reason": (
                "Model does not expose "
                "feature_importances_."
            ),
            "model_type": _model_name(model),
            "engine_version": ENGINE_VERSION,
        }

    try:
        rows = _build_feature_rows(
            model,
            names,
            features,
        )

    except (TypeError, ValueError) as exc:
        return {
            "available": False,
            "reason": str(exc),
            "model_type": _model_name(model),
            "engine_version": ENGINE_VERSION,
        }

    if not rows:
        return {
            "available": False,
            "reason": (
                "No compatible numeric features "
                "were available."
            ),
            "engine_version": ENGINE_VERSION,
        }

    rows = _normalize_local_impacts(
        rows
    )

    rows.sort(
        key=lambda row: row[
            "impact_proxy"
        ],
        reverse=True,
    )

    top_features = rows[:top_n]

    global_rows = sorted(
        rows,
        key=lambda row: row[
            "global_importance"
        ],
        reverse=True,
    )

    probability = _get_probability(
        model,
        names,
        features,
    )

    prediction = _get_prediction(
        model,
        names,
        features,
    )

    groups = _group_summary(
        rows
    )

    human_explanations = [
        _feature_explanation(row)
        for row in top_features
    ]

    # Fingerprint includes schema and all rankings,
    # not only the displayed top features.
    fingerprint_payload = {
        "engine_version": ENGINE_VERSION,
        "model_type": _model_name(model),
        "feature_schema": names,
        "prediction": prediction,
        "phishing_probability": probability,
        "all_feature_rankings": rows,
    }

    result = {
        "available": True,
        "engine": (
            "Advanced Phishing Model "
            "Explainability Engine"
        ),
        "engine_version": ENGINE_VERSION,
        "model_type": _model_name(model),
        "method": (
            "global feature importance + "
            "transparent local ranking proxy"
        ),
        "prediction": prediction,
        "phishing_probability": probability,
        "feature_count": len(rows),
        "top_features": top_features,
        "top_global_features": global_rows[:top_n],
        "feature_groups": groups,
        "human_explanations": human_explanations,
        "narrative": _build_narrative(
            top_features,
            probability,
        ),
        "explanation_fingerprint": _fingerprint(
            fingerprint_payload
        ),
        "transparency": {
            "global_importance_source": (
                "model.feature_importances_"
            ),
            "local_proxy_formula": (
                "abs(feature_value) * "
                "global_feature_importance"
            ),
            "causal_explanation": False,
            "model_specific_local_attribution": False,
            "feature_values_observed": True,
            "fingerprint_scope": (
                "engine version, model type, "
                "feature schema, prediction, "
                "probability and feature rankings"
            ),
        },
        "limitations": [
            (
                "Global feature importance describes "
                "the trained model overall, not "
                "an individual prediction."
            ),
            (
                "The local ranking proxy is a "
                "heuristic, not a SHAP attribution."
            ),
            (
                "Feature scales affect the proxy. "
                "Rankings are not directly comparable "
                "across differently scaled features."
            ),
            (
                "The fingerprint does not hash "
                "the actual model weights."
            ),
            (
                "Phishing probability is model "
                "evidence, not proof of maliciousness."
            ),
            (
                "HTTPS alone does not establish "
                "website legitimacy."
            ),
        ],
    }

    if include_shap:
        result["shap"] = _try_shap(
            model,
            names,
            features,
            top_n,
        )

        if result["shap"].get("available"):
            result["transparency"][
                "model_specific_local_attribution"
            ] = True

    else:
        result["shap"] = {
            "available": False,
            "reason": "SHAP was not requested.",
        }

    return result


# ============================================================
# GLOBAL MODEL EXPLANATION
# ============================================================

def explain_global(
    model,
    feature_names,
    top_n=15,
):
    importances = _get_importances(
        model
    )

    if importances is None:
        return {
            "available": False,
            "reason": (
                "Model does not expose "
                "feature_importances_."
            ),
        }

    try:
        names = _validate_schema(
            feature_names
        )

    except (TypeError, ValueError) as exc:
        return {
            "available": False,
            "reason": str(exc),
        }

    if len(names) != len(importances):
        return {
            "available": False,
            "reason": (
                "Feature names and importance "
                "values have different lengths."
            ),
        }

    top_n = _normalize_top_n(
        top_n,
        default=15,
        maximum=max(
            1,
            min(100, len(names)),
        ),
    )

    rows = []

    for name, weight in zip(
        names,
        importances,
    ):
        rows.append({
            "feature": str(name),
            "display_name": _display_name(
                str(name)
            ),
            "group": _feature_group(
                str(name)
            ),
            "importance": round(
                float(weight),
                8,
            ),
        })

    rows.sort(
        key=lambda row: row[
            "importance"
        ],
        reverse=True,
    )

    total = sum(
        row["importance"]
        for row in rows
    )

    for row in rows:
        row["importance_percent"] = round(
            row["importance"] / total * 100
            if total > 0
            else 0.0,
            2,
        )

    return {
        "available": True,
        "model_type": _model_name(model),
        "feature_count": len(rows),
        "top_features": rows[:top_n],
        "method": "tree global feature importance",
        "note": (
            "Global importance describes the "
            "trained model overall, not a "
            "specific URL."
        ),
    }


# ============================================================
# ENGINE CAPABILITIES
# ============================================================

def capabilities():
    try:
        shap_installed = (
            importlib.util.find_spec("shap")
            is not None
        )

    except (ImportError, ValueError):
        shap_installed = False

    return {
        "engine": (
            "Advanced Phishing Model "
            "Explainability Engine"
        ),
        "version": ENGINE_VERSION,
        "global_feature_importance": True,
        "local_transparent_proxy": True,
        "feature_grouping": True,
        "human_readable_explanations": True,
        "prediction_probability": True,
        "explanation_fingerprint": True,
        "optional_shap": True,
        "shap_installed": shap_installed,
        "fabricated_attributions": False,
    }


# ============================================================
# END OF CYBERLAB XAI ENGINE v4.2
# ============================================================
