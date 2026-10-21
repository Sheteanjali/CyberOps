
"""
============================================================
File: backend/train_model.py
Project: CyberLab AI
Version: 4.0.0

Advanced Phishing URL Model Training Engine

Features:
- Real PhiUSIIL dataset
- Existing url_analyzer.extract_features() integration
- Exact 30-feature compatibility
- Correct PhiUSIIL label conversion
- Dataset and feature validation
- Duplicate URL conflict detection
- Duplicate leakage prevention
- Stratified train/test split
- Optional domain-grouped evaluation
- Random Forest with balanced class weights
- Optional randomized hyperparameter search
- Optional cross-validation
- Accuracy, precision, recall, F1
- ROC-AUC, PR-AUC, balanced accuracy, MCC
- Confusion matrix and classification report
- Threshold analysis
- Feature importance
- Permutation importance
- Model and dataset metadata
- Atomic model artifact writing
- Saved model verification
- Structured metrics export

IMPORTANT:
The saved model package preserves:
    package["model"]
    package["features"]

These are required by the existing ml_predictor.py.

Training uses real extracted features. No synthetic
training samples or fabricated evaluation results.

Dependencies:
    pip install numpy pandas scikit-learn joblib

Optional environment configuration:
    CYBERLAB_TRAIN_CV=1
    CYBERLAB_TRAIN_TUNE=1
    CYBERLAB_GROUP_SPLIT=1
    CYBERLAB_PERMUTATION=1
    CYBERLAB_MAX_ROWS=0
============================================================
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import platform
import sys
import tempfile
import time

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd

from sklearn import __version__ as sklearn_version
from sklearn.ensemble import RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import (
    GroupShuffleSplit,
    RandomizedSearchCV,
    StratifiedKFold,
    cross_validate,
    train_test_split,
)

try:
    from .url_analyzer import extract_features
except ImportError:
    from backend.url_analyzer import extract_features


# ============================================================
# PROJECT PATHS
# ============================================================

ROOT = Path(__file__).resolve().parent.parent

DATASET_PATH = (
    ROOT
    / "data"
    / "PhiUSIIL_Phishing_URL_Dataset.csv"
)

MODEL_DIR = ROOT / "models"

MODEL_PATH = (
    MODEL_DIR / "phishing_model.joblib"
)

METRICS_PATH = (
    MODEL_DIR / "model_metrics.json"
)


# ============================================================
# EXACT EXISTING FEATURE SCHEMA
# ============================================================

FEATURES = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "at_count",
    "percent_count",
    "equals_count",
    "digit_count",
    "subdomain_count",
    "uses_https",
    "is_ip_host",
    "has_punycode",
    "has_shortener",
    "has_userinfo",
    "suspicious_keyword_count",
    "brand_mismatch_count",
    "double_slash_path",
    "many_subdomains",
    "host_entropy",
    "url_entropy",
    "path_depth",
    "query_parameter_count",
    "encoded_character_count",
    "digit_ratio",
    "longest_hostname_label",
    "custom_port",
    "redirect_parameter_count",
    "suspicious_extension_count",
    "fragment_present",
    "hostname_label_count",
]


# ============================================================
# CONFIGURATION
# ============================================================

VERSION = "4.0.0"

TEST_SIZE = 0.20
RANDOM_STATE = 42

N_ESTIMATORS = 300
MAX_DEPTH = 16
MIN_SAMPLES_SPLIT = 4
MIN_SAMPLES_LEAF = 2

PROGRESS_INTERVAL = 5000
MAX_PRINTED_ERRORS = 10

DEFAULT_THRESHOLD = 0.50

CV_FOLDS = 5
SEARCH_ITERATIONS = 12

MAX_FEATURE_ABS_VALUE = 1e9


def _env_bool(name, default=False):
    raw = os.getenv(name)

    if raw is None:
        return default

    return raw.strip().lower() in {
        "1", "true", "yes", "on"
    }


def _env_int(name, default=0):
    try:
        return max(0, int(os.getenv(name, default)))
    except (TypeError, ValueError):
        return default


ENABLE_CV = _env_bool("CYBERLAB_TRAIN_CV")
ENABLE_TUNING = _env_bool("CYBERLAB_TRAIN_TUNE")
ENABLE_GROUP_SPLIT = _env_bool("CYBERLAB_GROUP_SPLIT")
ENABLE_PERMUTATION = _env_bool(
    "CYBERLAB_PERMUTATION"
)

MAX_ROWS = _env_int(
    "CYBERLAB_MAX_ROWS",
    0
)


# ============================================================
# UTILITIES
# ============================================================

def _utc_now():
    return datetime.now(
        timezone.utc
    ).isoformat()


def _line():
    print("=" * 70)


def _section(title):
    print()
    _line()
    print(title)
    _line()


def _sha256_file(path):
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        while True:
            block = file.read(1024 * 1024)

            if not block:
                break

            digest.update(block)

    return digest.hexdigest()


def _json_safe(value):
    if isinstance(value, dict):
        return {
            str(k): _json_safe(v)
            for k, v in value.items()
        }

    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]

    if isinstance(value, np.ndarray):
        return _json_safe(value.tolist())

    if isinstance(value, np.integer):
        return int(value)

    if isinstance(value, np.floating):
        return float(value)

    if isinstance(value, np.bool_):
        return bool(value)

    if isinstance(value, Path):
        return str(value)

    return value


def _atomic_joblib_dump(payload, destination):
    destination.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            suffix=".joblib",
            prefix=".model_",
            dir=destination.parent,
            delete=False
        ) as temp:
            temp_path = Path(temp.name)

        joblib.dump(
            payload,
            temp_path,
            compress=3
        )

        os.replace(
            temp_path,
            destination
        )

    finally:
        if temp_path and temp_path.exists():
            temp_path.unlink()


def _atomic_json_dump(payload, destination):
    destination.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".json",
            prefix=".metrics_",
            dir=destination.parent,
            delete=False
        ) as temp:
            temp_path = Path(temp.name)

            json.dump(
                _json_safe(payload),
                temp,
                indent=4,
                allow_nan=False
            )

        os.replace(
            temp_path,
            destination
        )

    finally:
        if temp_path and temp_path.exists():
            temp_path.unlink()


# ============================================================
# DATASET COLUMN DISCOVERY
# ============================================================

def find_url_column(dataframe):
    candidates = [
        "URL",
        "url",
        "Url",
        "URI",
        "uri",
        "Website",
        "website",
    ]

    for column in candidates:
        if column in dataframe.columns:
            return column

    raise RuntimeError(
        "Could not find URL column. "
        f"Available columns: {list(dataframe.columns)}"
    )


def find_label_column(dataframe):
    candidates = [
        "label",
        "Label",
        "LABEL",
        "class",
        "Class",
        "result",
        "Result",
    ]

    for column in candidates:
        if column in dataframe.columns:
            return column

    raise RuntimeError(
        "Could not find label column. "
        f"Available columns: {list(dataframe.columns)}"
    )


# ============================================================
# LABEL NORMALIZATION
# ============================================================

def convert_label(value):
    """
    PhiUSIIL:
        1 = Legitimate
        0 = Phishing

    CyberLab AI:
        0 = Legitimate
        1 = Phishing
    """

    try:
        numeric = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"Invalid label: {value!r}"
        ) from exc

    if not math.isfinite(numeric):
        raise ValueError(
            "Label must be finite."
        )

    if numeric not in {0.0, 1.0}:
        raise ValueError(
            f"Label must be 0 or 1: {value!r}"
        )

    return 1 - int(numeric)


# ============================================================
# FEATURE NORMALIZATION
# ============================================================

def normalize_feature_value(feature_name, value):
    if isinstance(value, bool):
        return float(int(value))

    try:
        numeric = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"Feature {feature_name!r} is not numeric."
        ) from exc

    if not np.isfinite(numeric):
        raise ValueError(
            f"Feature {feature_name!r} is not finite."
        )

    if abs(numeric) > MAX_FEATURE_ABS_VALUE:
        raise ValueError(
            f"Feature {feature_name!r} is out of range."
        )

    return numeric


# ============================================================
# FEATURE EXTRACTION
# ============================================================

def build_feature_row(url):
    if pd.isna(url):
        raise ValueError("URL is empty.")

    url = str(url).strip()

    if not url:
        raise ValueError("URL is empty.")

    analysis = extract_features(url)

    if not isinstance(analysis, dict):
        raise RuntimeError(
            "URL analyzer must return a dictionary."
        )

    extracted = analysis.get("features")

    if not isinstance(extracted, dict):
        raise RuntimeError(
            "URL analyzer returned no features dictionary."
        )

    missing = [
        name
        for name in FEATURES
        if name not in extracted
    ]

    if missing:
        raise RuntimeError(
            "Missing analyzer features: "
            + ", ".join(missing)
        )

    return {
        name: normalize_feature_value(
            name,
            extracted[name]
        )
        for name in FEATURES
    }


def verify_feature_schema():
    row = build_feature_row(
        "https://example.com/account/test?id=123"
    )

    if list(row.keys()) != FEATURES:
        raise RuntimeError(
            "Feature schema mismatch."
        )

    print(
        f"[OK] Analyzer schema verified: "
        f"{len(FEATURES)} features"
    )


# ============================================================
# URL CANONICALIZATION FOR DEDUPLICATION
# ============================================================

def _canonical_url(value):
    """
    Conservative canonicalization.

    Fragments are removed. Query parameter order
    and path casing are preserved.
    """

    raw = str(value).strip()

    if not raw:
        return ""

    if "://" not in raw:
        raw = "https://" + raw

    try:
        parsed = urlsplit(raw)

        host = (
            parsed.hostname or ""
        ).lower().rstrip(".")

        if not host:
            return raw

        scheme = parsed.scheme.lower()

        port = parsed.port

        default_port = (
            (scheme == "https" and port == 443)
            or (scheme == "http" and port == 80)
        )

        authority = host

        if port and not default_port:
            authority += f":{port}"

        return (
            f"{scheme}://{authority}"
            f"{parsed.path or '/'}"
            f"{'?' + parsed.query if parsed.query else ''}"
        )

    except (ValueError, TypeError):
        return raw


def _hostname(value):
    raw = str(value).strip()

    if "://" not in raw:
        raw = "https://" + raw

    try:
        return (
            urlsplit(raw).hostname or ""
        ).lower().rstrip(".")
    except ValueError:
        return ""


def _group_domain(value):
    """
    Group by hostname.

    This is conservative for preventing exact-host
    overlap but does not guarantee separation of
    related registrable domains.
    """

    return _hostname(value) or _canonical_url(value)


# ============================================================
# DATASET LOADING
# ============================================================

def load_dataset():
    if not DATASET_PATH.is_file():
        raise RuntimeError(
            "PhiUSIIL dataset not found:\n"
            f"{DATASET_PATH}"
        )

    print(f"Dataset: {DATASET_PATH}")

    dataframe = pd.read_csv(
        DATASET_PATH,
        low_memory=False
    )

    if dataframe.empty:
        raise RuntimeError(
            "Dataset is empty."
        )

    url_column = find_url_column(
        dataframe
    )

    label_column = find_label_column(
        dataframe
    )

    if MAX_ROWS:
        dataframe = dataframe.iloc[
            :MAX_ROWS
        ].copy()

    print(f"Rows loaded: {len(dataframe)}")
    print(f"URL column: {url_column}")
    print(f"Label column: {label_column}")

    return (
        dataframe,
        url_column,
        label_column
    )


# ============================================================
# DUPLICATE / CONFLICT HANDLING
# ============================================================

def prepare_dataset(
    dataframe,
    url_column,
    label_column
):
    """
    Remove conflicting labels for the same canonical URL.

    This prevents the same URL being simultaneously
    labeled phishing and legitimate.
    """

    records = []
    invalid_labels = 0

    for url, label in dataframe[
        [url_column, label_column]
    ].itertuples(index=False, name=None):

        if pd.isna(url):
            continue

        try:
            converted = convert_label(label)
        except ValueError:
            invalid_labels += 1
            continue

        canonical = _canonical_url(url)

        if not canonical:
            continue

        records.append({
            "url": str(url).strip(),
            "canonical_url": canonical,
            "label": converted,
            "host_group": _group_domain(url)
        })

    if not records:
        raise RuntimeError(
            "No valid labeled URL records."
        )

    clean = pd.DataFrame(records)

    label_counts = clean.groupby(
        "canonical_url"
    )["label"].nunique()

    conflicting_urls = set(
        label_counts[
            label_counts > 1
        ].index
    )

    conflict_rows = clean[
        "canonical_url"
    ].isin(conflicting_urls).sum()

    clean = clean[
        ~clean["canonical_url"].isin(
            conflicting_urls
        )
    ].copy()

    before_dedup = len(clean)

    clean = clean.drop_duplicates(
        subset=["canonical_url"],
        keep="first"
    ).reset_index(drop=True)

    stats = {
        "input_rows": len(dataframe),
        "invalid_label_rows": invalid_labels,
        "conflicting_url_count": len(
            conflicting_urls
        ),
        "conflicting_rows_removed": int(
            conflict_rows
        ),
        "duplicate_rows_removed": (
            before_dedup - len(clean)
        ),
        "unique_labeled_urls": len(clean)
    }

    if clean["label"].nunique() != 2:
        raise RuntimeError(
            "Both legitimate and phishing classes "
            "are required after deduplication."
        )

    return clean, stats


# ============================================================
# BUILD FEATURE MATRIX
# ============================================================

def build_training_data(
    dataframe,
    url_column=None,
    label_column=None
):
    """
    Backward-compatible function.

    Accepts either:
      1. Original dataset + URL/label column names
      2. Prepared dataset with 'url' and 'label'

    Returns:
        X, y, skipped_count

    Group information is attached to X.attrs.
    """

    if (
        "url" in dataframe.columns
        and "label" in dataframe.columns
        and url_column is None
    ):
        clean = dataframe

    else:
        clean, _ = prepare_dataset(
            dataframe,
            url_column,
            label_column
        )

    rows = []
    labels = []
    groups = []

    skipped = 0
    printed_errors = 0

    started = time.perf_counter()

    total = len(clean)

    print(
        "Extracting real URL features "
        "using url_analyzer.py..."
    )

    for index, record in enumerate(
        clean.itertuples(index=False),
        start=1
    ):
        try:
            row = build_feature_row(
                record.url
            )

            rows.append(row)
            labels.append(
                int(record.label)
            )
            groups.append(
                _group_domain(record.url)
            )

        except Exception as exc:
            skipped += 1

            if printed_errors < MAX_PRINTED_ERRORS:
                printed_errors += 1

                # Avoid logging full URLs because
                # they can contain sensitive parameters.
                print(
                    f"[SKIPPED #{index}] "
                    f"{type(exc).__name__}: "
                    f"{str(exc)[:160]}"
                )

        if (
            index % PROGRESS_INTERVAL == 0
            or index == total
        ):
            elapsed = max(
                time.perf_counter() - started,
                0.001
            )

            rate = index / elapsed

            eta = (
                (total - index) / rate
                if rate > 0
                else 0
            )

            print(
                f"Processed {index}/{total} | "
                f"Valid {len(rows)} | "
                f"Skipped {skipped} | "
                f"{rate:.1f} URLs/s | "
                f"ETA {eta / 60:.1f} min"
            )

    if not rows:
        raise RuntimeError(
            "No valid feature rows generated."
        )

    X = pd.DataFrame(
        rows,
        columns=FEATURES,
        dtype=np.float64
    )

    y = pd.Series(
        labels,
        name="phishing_label",
        dtype=np.int64
    )

    if not np.isfinite(
        X.to_numpy()
    ).all():
        raise RuntimeError(
            "Feature matrix contains invalid values."
        )

    if sorted(y.unique().tolist()) != [0, 1]:
        raise RuntimeError(
            "Feature extraction removed one of the classes."
        )

    X.attrs["host_groups"] = groups

    return X, y, skipped


# ============================================================
# TRAIN / TEST SPLIT
# ============================================================

def split_dataset(X, y):
    """
    Default: stratified random split.

    Optional: hostname-grouped split to reduce
    host-level train/test overlap.

    Grouped splitting may produce unequal class
    proportions; both classes are validated.
    """

    indices = np.arange(len(X))

    if ENABLE_GROUP_SPLIT:
        groups = X.attrs.get(
            "host_groups"
        )

        if not groups or len(groups) != len(X):
            raise RuntimeError(
                "Host groups are unavailable."
            )

        splitter = GroupShuffleSplit(
            n_splits=1,
            test_size=TEST_SIZE,
            random_state=RANDOM_STATE
        )

        train_idx, test_idx = next(
            splitter.split(
                X,
                y,
                groups=groups
            )
        )

        strategy = "hostname_grouped"

        train_hosts = {
            groups[i]
            for i in train_idx
        }

        test_hosts = {
            groups[i]
            for i in test_idx
        }

        if train_hosts.intersection(test_hosts):
            raise RuntimeError(
                "Host leakage detected."
            )

    else:
        train_idx, test_idx = train_test_split(
            indices,
            test_size=TEST_SIZE,
            random_state=RANDOM_STATE,
            stratify=y
        )

        strategy = "stratified_random"

    X_train = X.iloc[
        train_idx
    ].copy()

    X_test = X.iloc[
        test_idx
    ].copy()

    y_train = y.iloc[
        train_idx
    ].copy()

    y_test = y.iloc[
        test_idx
    ].copy()

    if (
        y_train.nunique() != 2
        or y_test.nunique() != 2
    ):
        raise RuntimeError(
            "Train/test split must contain both classes."
        )

    metadata = {
        "strategy": strategy,
        "test_size_requested": TEST_SIZE,
        "training_samples": len(X_train),
        "testing_samples": len(X_test),
        "training_class_distribution": {
            str(k): int(v)
            for k, v in y_train.value_counts().items()
        },
        "testing_class_distribution": {
            str(k): int(v)
            for k, v in y_test.value_counts().items()
        }
    }

    return (
        X_train,
        X_test,
        y_train,
        y_test,
        metadata
    )


# ============================================================
# RANDOM FOREST
# ============================================================

def _base_estimator():
    return RandomForestClassifier(
        n_estimators=N_ESTIMATORS,
        max_depth=MAX_DEPTH,
        min_samples_split=MIN_SAMPLES_SPLIT,
        min_samples_leaf=MIN_SAMPLES_LEAF,
        class_weight="balanced",
        random_state=RANDOM_STATE,
        n_jobs=-1
    )


def train_random_forest(
    X_train,
    y_train
):
    started = time.perf_counter()

    model = _base_estimator()

    if ENABLE_TUNING:
        print(
            "Running randomized hyperparameter search..."
        )

        search_space = {
            "n_estimators": [
                200, 300, 400, 500
            ],
            "max_depth": [
                10, 16, 24, None
            ],
            "min_samples_split": [
                2, 4, 8, 12
            ],
            "min_samples_leaf": [
                1, 2, 4
            ],
            "max_features": [
                "sqrt", "log2", 0.75
            ],
            "class_weight": [
                "balanced",
                "balanced_subsample"
            ]
        }

        search = RandomizedSearchCV(
            estimator=model,
            param_distributions=search_space,
            n_iter=SEARCH_ITERATIONS,
            scoring="f1",
            cv=StratifiedKFold(
                n_splits=CV_FOLDS,
                shuffle=True,
                random_state=RANDOM_STATE
            ),
            random_state=RANDOM_STATE,
            n_jobs=1,
            verbose=1,
            refit=True,
            error_score="raise"
        )

        search.fit(
            X_train,
            y_train
        )

        model = search.best_estimator_

        print(
            "Best parameters:",
            search.best_params_
        )

    else:
        model.fit(
            X_train,
            y_train
        )

    elapsed = (
        time.perf_counter() - started
    )

    print(
        f"[OK] Training completed in "
        f"{elapsed:.2f} seconds."
    )

    return model


# ============================================================
# OPTIONAL CROSS-VALIDATION
# ============================================================

def run_cross_validation(
    X_train,
    y_train
):
    if not ENABLE_CV:
        return {
            "enabled": False,
            "results": None
        }

    print(
        "Running training-set cross-validation..."
    )

    cv = StratifiedKFold(
        n_splits=CV_FOLDS,
        shuffle=True,
        random_state=RANDOM_STATE
    )

    scores = cross_validate(
        _base_estimator(),
        X_train,
        y_train,
        cv=cv,
        scoring={
            "accuracy": "accuracy",
            "precision": "precision",
            "recall": "recall",
            "f1": "f1",
            "roc_auc": "roc_auc"
        },
        n_jobs=1,
        error_score="raise"
    )

    results = {}

    for name, values in scores.items():
        if not name.startswith("test_"):
            continue

        metric_name = name.replace(
            "test_", ""
        )

        results[metric_name] = {
            "mean": round(
                float(np.mean(values)),
                6
            ),
            "std": round(
                float(np.std(values)),
                6
            ),
            "fold_scores": [
                round(float(v), 6)
                for v in values
            ]
        }

    return {
        "enabled": True,
        "folds": CV_FOLDS,
        "results": results
    }


# ============================================================
# THRESHOLD ANALYSIS
# ============================================================

def analyze_thresholds(
    y_true,
    phishing_probabilities
):
    """
    Diagnostic threshold comparison on held-out test data.

    This does NOT change the saved model threshold.
    Selecting a production threshold requires a
    separate validation/calibration set.
    """

    results = []

    for threshold in [
        0.30,
        0.40,
        0.50,
        0.60,
        0.70
    ]:
        predicted = (
            phishing_probabilities >= threshold
        ).astype(int)

        results.append({
            "threshold": threshold,
            "precision": round(
                float(
                    precision_score(
                        y_true,
                        predicted,
                        zero_division=0
                    )
                ),
                6
            ),
            "recall": round(
                float(
                    recall_score(
                        y_true,
                        predicted,
                        zero_division=0
                    )
                ),
                6
            ),
            "f1": round(
                float(
                    f1_score(
                        y_true,
                        predicted,
                        zero_division=0
                    )
                ),
                6
            )
        })

    return {
        "selected_threshold": DEFAULT_THRESHOLD,
        "selection_method": (
            "Fixed default threshold; not tuned on test set"
        ),
        "diagnostics": results
    }


# ============================================================
# MODEL EVALUATION
# ============================================================

def evaluate_model(
    model,
    X_test,
    y_test
):
    predictions = model.predict(
        X_test
    )

    probabilities = model.predict_proba(
        X_test
    )

    classes = list(
        model.classes_
    )

    if 1 not in classes:
        raise RuntimeError(
            "Model does not contain phishing class 1."
        )

    phishing_index = classes.index(1)

    phishing_probabilities = probabilities[
        :,
        phishing_index
    ]

    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    )

    tn, fp, fn, tp = (
        int(v)
        for v in matrix.ravel()
    )

    metrics = {
        "accuracy": round(
            float(
                accuracy_score(
                    y_test,
                    predictions
                )
            ),
            6
        ),
        "precision": round(
            float(
                precision_score(
                    y_test,
                    predictions,
                    zero_division=0
                )
            ),
            6
        ),
        "recall": round(
            float(
                recall_score(
                    y_test,
                    predictions,
                    zero_division=0
                )
            ),
            6
        ),
        "f1_score": round(
            float(
                f1_score(
                    y_test,
                    predictions,
                    zero_division=0
                )
            ),
            6
        ),
        "balanced_accuracy": round(
            float(
                balanced_accuracy_score(
                    y_test,
                    predictions
                )
            ),
            6
        ),
        "matthews_corrcoef": round(
            float(
                matthews_corrcoef(
                    y_test,
                    predictions
                )
            ),
            6
        ),
        "roc_auc": round(
            float(
                roc_auc_score(
                    y_test,
                    phishing_probabilities
                )
            ),
            6
        ),
        "pr_auc": round(
            float(
                average_precision_score(
                    y_test,
                    phishing_probabilities
                )
            ),
            6
        ),
        "confusion_matrix": matrix.tolist(),
        "true_negative": tn,
        "false_positive": fp,
        "false_negative": fn,
        "true_positive": tp,
        "false_positive_rate": round(
            fp / (fp + tn)
            if fp + tn
            else 0.0,
            6
        ),
        "false_negative_rate": round(
            fn / (fn + tp)
            if fn + tp
            else 0.0,
            6
        ),
        "specificity": round(
            tn / (tn + fp)
            if tn + fp
            else 0.0,
            6
        ),
        "average_test_phishing_probability": round(
            float(
                np.mean(
                    phishing_probabilities
                )
            ),
            6
        ),
        "classification_report": classification_report(
            y_test,
            predictions,
            labels=[0, 1],
            target_names=[
                "Legitimate",
                "Phishing"
            ],
            output_dict=True,
            zero_division=0
        ),
        "threshold_analysis": analyze_thresholds(
            y_test,
            phishing_probabilities
        )
    }

    return metrics


# ============================================================
# FEATURE IMPORTANCE
# ============================================================

def get_feature_importance(model):
    result = []

    for feature, importance in zip(
        FEATURES,
        model.feature_importances_
    ):
        result.append({
            "feature": feature,
            "importance": round(
                float(importance),
                6
            )
        })

    return sorted(
        result,
        key=lambda item: item["importance"],
        reverse=True
    )


def get_permutation_importance(
    model,
    X_test,
    y_test
):
    if not ENABLE_PERMUTATION:
        return {
            "enabled": False,
            "results": []
        }

    # Limit computation on large datasets.
    sample_size = min(
        len(X_test),
        3000
    )

    sample = X_test.sample(
        n=sample_size,
        random_state=RANDOM_STATE
    )

    labels = y_test.loc[
        sample.index
    ]

    result = permutation_importance(
        model,
        sample,
        labels,
        n_repeats=3,
        random_state=RANDOM_STATE,
        scoring="f1",
        n_jobs=1
    )

    importance = []

    for index, feature in enumerate(FEATURES):
        importance.append({
            "feature": feature,
            "importance_mean": round(
                float(
                    result.importances_mean[index]
                ),
                6
            ),
            "importance_std": round(
                float(
                    result.importances_std[index]
                ),
                6
            )
        })

    importance.sort(
        key=lambda item: item["importance_mean"],
        reverse=True
    )

    return {
        "enabled": True,
        "evaluation_samples": sample_size,
        "results": importance
    }


# ============================================================
# MODEL METADATA
# ============================================================

def build_metadata(
    model,
    training_rows,
    testing_rows,
    valid_rows,
    skipped_rows,
    dataset_stats,
    split_metadata
):
    return {
        "engine": "CyberLab AI ML Training",
        "training_engine_version": VERSION,
        "model_name": "RandomForestClassifier",
        "project": (
            "AI-Powered Cybersecurity Simulator "
            "with OSINT-Based Phishing Detection"
        ),
        "dataset": DATASET_PATH.name,
        "dataset_sha256": _sha256_file(
            DATASET_PATH
        ),
        "trained_at": _utc_now(),
        "python_version": platform.python_version(),
        "sklearn_version": sklearn_version,
        "numpy_version": np.__version__,
        "pandas_version": pd.__version__,
        "feature_count": len(FEATURES),
        "training_samples": int(training_rows),
        "testing_samples": int(testing_rows),
        "valid_dataset_rows": int(valid_rows),
        "skipped_dataset_rows": int(skipped_rows),
        "label_mapping": {
            "0": "Legitimate",
            "1": "Phishing"
        },
        "original_dataset_label_mapping": {
            "0": "Phishing",
            "1": "Legitimate"
        },
        "random_state": RANDOM_STATE,
        "prediction_threshold": DEFAULT_THRESHOLD,
        "dataset_quality": dataset_stats,
        "split": split_metadata,
        "hyperparameters": model.get_params(),
        "feature_extraction": (
            "backend.url_analyzer.extract_features"
        ),
        "training_data_source": "Real PhiUSIIL URLs",
        "synthetic_samples_used": False,
        "limitations": [
            (
                "Random Forest probabilities are not "
                "guaranteed to be calibrated."
            ),
            (
                "Evaluation on one dataset does not "
                "establish real-world deployment accuracy."
            ),
            (
                "URLs from related domains may share "
                "patterns even after exact URL deduplication."
            ),
            (
                "The model uses lexical URL features, "
                "not live website-content inspection."
            )
        ]
    }


# ============================================================
# SAVE MODEL
# ============================================================

def save_model(
    model,
    metrics,
    training_rows,
    testing_rows,
    valid_rows,
    skipped_rows,
    dataset_stats=None,
    split_metadata=None,
    permutation_data=None,
    cv_data=None
):
    MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    metadata = build_metadata(
        model=model,
        training_rows=training_rows,
        testing_rows=testing_rows,
        valid_rows=valid_rows,
        skipped_rows=skipped_rows,
        dataset_stats=dataset_stats or {},
        split_metadata=split_metadata or {}
    )

    # Keep the existing ml_predictor.py contract.
    model_package = {
        "model": model,
        "features": list(FEATURES),
        "metadata": metadata
    }

    _atomic_joblib_dump(
        model_package,
        MODEL_PATH
    )

    metrics_output = {
        "model": "RandomForestClassifier",
        "dataset": DATASET_PATH.name,
        "trained_at": metadata["trained_at"],
        "sklearn_version": sklearn_version,
        "feature_count": len(FEATURES),
        "features": list(FEATURES),
        "training_samples": int(training_rows),
        "testing_samples": int(testing_rows),
        "valid_dataset_rows": int(valid_rows),
        "skipped_dataset_rows": int(skipped_rows),
        "label_mapping": metadata["label_mapping"],
        "metrics": metrics,
        "feature_importance": get_feature_importance(
            model
        ),
        "permutation_importance": permutation_data or {
            "enabled": False,
            "results": []
        },
        "cross_validation": cv_data or {
            "enabled": False,
            "results": None
        },
        "dataset_quality": dataset_stats or {},
        "split": split_metadata or {},
        "metadata": metadata,
        "model_artifact_sha256": _sha256_file(
            MODEL_PATH
        )
    }

    _atomic_json_dump(
        metrics_output,
        METRICS_PATH
    )

    return metrics_output


# ============================================================
# VERIFY SAVED MODEL
# ============================================================

def verify_saved_model():
    if not MODEL_PATH.is_file():
        raise RuntimeError(
            "Model artifact was not created."
        )

    # joblib uses pickle internally.
    # Only load artifacts created by this trusted
    # training process, never untrusted uploads.
    package = joblib.load(
        MODEL_PATH
    )

    if not isinstance(package, dict):
        raise RuntimeError(
            "Model package is invalid."
        )

    if "model" not in package:
        raise RuntimeError(
            "Missing model key."
        )

    if "features" not in package:
        raise RuntimeError(
            "Missing features key."
        )

    if list(package["features"]) != FEATURES:
        raise RuntimeError(
            "Saved feature schema mismatch."
        )

    model = package["model"]

    if not hasattr(model, "predict"):
        raise RuntimeError(
            "Saved estimator cannot predict."
        )

    if not hasattr(model, "predict_proba"):
        raise RuntimeError(
            "Saved estimator lacks predict_proba."
        )

    if list(model.classes_) != [0, 1]:
        raise RuntimeError(
            "Saved model class mapping is incorrect."
        )

    sample = pd.DataFrame(
        [build_feature_row(
            "https://example.com/account/test?id=123"
        )],
        columns=FEATURES
    )

    probabilities = model.predict_proba(
        sample
    )

    if probabilities.shape != (1, 2):
        raise RuntimeError(
            "Saved model probability output is invalid."
        )

    if not np.isfinite(probabilities).all():
        raise RuntimeError(
            "Saved model produced invalid probabilities."
        )

    print(
        "[OK] Saved model verified successfully."
    )

    return True


# ============================================================
# COMPLETE TRAINING PIPELINE
# ============================================================

def train():
    started = time.perf_counter()

    _section(
        "CYBERLAB AI - ADVANCED PHISHING MODEL TRAINING"
    )

    print(f"Python: {sys.version.split()[0]}")
    print(f"Scikit-learn: {sklearn_version}")
    print(f"Feature count: {len(FEATURES)}")

    print(
        "Cross-validation:",
        ENABLE_CV
    )
    print(
        "Hyperparameter tuning:",
        ENABLE_TUNING
    )
    print(
        "Grouped split:",
        ENABLE_GROUP_SPLIT
    )

    # --------------------------------------------------------
    # STEP 1: FEATURE SCHEMA
    # --------------------------------------------------------

    _section(
        "1. VERIFY URL ANALYZER"
    )

    verify_feature_schema()

    # --------------------------------------------------------
    # STEP 2: LOAD DATASET
    # --------------------------------------------------------

    _section(
        "2. LOAD PHIUSIIL DATASET"
    )

    dataframe, url_column, label_column = (
        load_dataset()
    )

    # --------------------------------------------------------
    # STEP 3: DATA QUALITY
    # --------------------------------------------------------

    _section(
        "3. DATASET QUALITY AND DEDUPLICATION"
    )

    clean, dataset_stats = prepare_dataset(
        dataframe,
        url_column,
        label_column
    )

    print(
        json.dumps(
            dataset_stats,
            indent=2
        )
    )

    # --------------------------------------------------------
    # STEP 4: FEATURE EXTRACTION
    # --------------------------------------------------------

    _section(
        "4. EXTRACT URL FEATURES"
    )

    X, y, skipped_count = build_training_data(
        clean
    )

    print(
        f"Valid feature rows: {len(X)}"
    )

    print(
        f"Skipped feature rows: {skipped_count}"
    )

    print(
        "Class distribution:",
        y.value_counts().to_dict()
    )

    # --------------------------------------------------------
    # STEP 5: SPLIT
    # --------------------------------------------------------

    _section(
        "5. TRAIN / TEST SPLIT"
    )

    (
        X_train,
        X_test,
        y_train,
        y_test,
        split_metadata
    ) = split_dataset(X, y)

    print(
        json.dumps(
            split_metadata,
            indent=2
        )
    )

    # --------------------------------------------------------
    # STEP 6: CROSS-VALIDATION
    # --------------------------------------------------------

    _section(
        "6. OPTIONAL CROSS-VALIDATION"
    )

    cv_data = run_cross_validation(
        X_train,
        y_train
    )

    # --------------------------------------------------------
    # STEP 7: MODEL TRAINING
    # --------------------------------------------------------

    _section(
        "7. TRAIN RANDOM FOREST"
    )

    model = train_random_forest(
        X_train,
        y_train
    )

    # --------------------------------------------------------
    # STEP 8: EVALUATION
    # --------------------------------------------------------

    _section(
        "8. MODEL EVALUATION"
    )

    metrics = evaluate_model(
        model,
        X_test,
        y_test
    )

    for key in [
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "balanced_accuracy",
        "matthews_corrcoef",
        "roc_auc",
        "pr_auc",
        "false_positive_rate",
        "false_negative_rate"
    ]:
        print(
            f"{key:<28}: {metrics[key]:.6f}"
        )

    print(
        "\nConfusion Matrix [[TN, FP], [FN, TP]]:"
    )

    print(
        metrics["confusion_matrix"]
    )

    # --------------------------------------------------------
    # STEP 9: EXPLAINABILITY
    # --------------------------------------------------------

    _section(
        "9. FEATURE IMPORTANCE"
    )

    importance = get_feature_importance(
        model
    )

    for index, item in enumerate(
        importance[:15],
        start=1
    ):
        print(
            f"{index:2}. "
            f"{item['feature']:<32} "
            f"{item['importance']:.6f}"
        )

    permutation_data = get_permutation_importance(
        model,
        X_test,
        y_test
    )

    # --------------------------------------------------------
    # STEP 10: SAVE
    # --------------------------------------------------------

    _section(
        "10. SAVE MODEL AND METRICS"
    )

    metrics_output = save_model(
        model=model,
        metrics=metrics,
        training_rows=len(X_train),
        testing_rows=len(X_test),
        valid_rows=len(X),
        skipped_rows=skipped_count,
        dataset_stats=dataset_stats,
        split_metadata=split_metadata,
        permutation_data=permutation_data,
        cv_data=cv_data
    )

    print(
        f"Model saved: {MODEL_PATH}"
    )

    print(
        f"Metrics saved: {METRICS_PATH}"
    )

    # --------------------------------------------------------
    # STEP 11: VERIFY
    # --------------------------------------------------------

    _section(
        "11. VERIFY SAVED MODEL"
    )

    verify_saved_model()

    # --------------------------------------------------------
    # COMPLETE
    # --------------------------------------------------------

    elapsed = (
        time.perf_counter() - started
    )

    _section(
        "MODEL TRAINING COMPLETE"
    )

    print(
        f"Accuracy : {metrics['accuracy']:.6f}"
    )
    print(
        f"Precision: {metrics['precision']:.6f}"
    )
    print(
        f"Recall   : {metrics['recall']:.6f}"
    )
    print(
        f"F1 Score : {metrics['f1_score']:.6f}"
    )
    print(
        f"ROC-AUC  : {metrics['roc_auc']:.6f}"
    )
    print(
        f"PR-AUC   : {metrics['pr_auc']:.6f}"
    )

    print(
        f"Valid URLs: {len(X)}"
    )

    print(
        f"Features: {len(FEATURES)}"
    )

    print(
        f"Total time: {elapsed / 60:.2f} minutes"
    )

    print(
        "[SUCCESS] phishing_model.joblib "
        "is ready for ml_predictor.py"
    )

    return metrics_output


# ============================================================
# CAPABILITIES
# ============================================================

def capabilities():
    return {
        "engine": "CyberLab AI ML Training",
        "version": VERSION,
        "dataset": DATASET_PATH.name,
        "model": "RandomForestClassifier",
        "feature_count": len(FEATURES),
        "features": list(FEATURES),
        "training_enabled": True,
        "cross_validation_enabled": ENABLE_CV,
        "hyperparameter_tuning_enabled": ENABLE_TUNING,
        "grouped_split_enabled": ENABLE_GROUP_SPLIT,
        "permutation_importance_enabled":
            ENABLE_PERMUTATION,
        "output_model": str(MODEL_PATH),
        "output_metrics": str(METRICS_PATH),
        "label_mapping": {
            "0": "Legitimate",
            "1": "Phishing"
        },
        "real_dataset_required": True,
        "synthetic_data_generation": False
    }


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    try:
        train()

    except KeyboardInterrupt:
        print(
            "\n[STOPPED] Training cancelled."
        )
        raise SystemExit(130)

    except Exception as exc:
        print()
        _line()
        print("MODEL TRAINING FAILED")
        _line()
        print(
            f"{type(exc).__name__}: {exc}"
        )
        raise
