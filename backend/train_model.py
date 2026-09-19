# ============================================================
# File Name: train_model.py
# Project: AI-Powered Cybersecurity Simulator with
#          OSINT-Based Phishing Detection
#
# Description:
# Trains the phishing-detection Random Forest model using
# real URLs from the PhiUSIIL Phishing URL Dataset.
#
# Every training URL is processed using the SAME
# url_analyzer.extract_features() function used during live
# investigation, so training and prediction use an identical
# feature schema.
#
# PhiUSIIL original labels:
#     1 = Legitimate
#     0 = Phishing
#
# Project labels:
#     0 = Legitimate
#     1 = Phishing
#
# The trained model, exact feature list and training metadata
# are saved together in phishing_model.joblib.
# ============================================================

from datetime import datetime, timezone
from pathlib import Path
import json
import sys
import time

import joblib
import numpy as np
import pandas as pd

from sklearn import __version__ as sklearn_version
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from .url_analyzer import extract_features


# ============================================================
# PROJECT PATHS
# ============================================================

ROOT = Path(__file__).resolve().parent.parent

DATASET_PATH = (
    ROOT
    / "data"
    / "PhiUSIIL_Phishing_URL_Dataset.csv"
)

MODEL_DIR = (
    ROOT
    / "models"
)

MODEL_PATH = (
    MODEL_DIR
    / "phishing_model.joblib"
)

METRICS_PATH = (
    MODEL_DIR
    / "model_metrics.json"
)


# ============================================================
# EXACT FEATURES RETURNED BY url_analyzer.py
# ============================================================
#
# IMPORTANT:
# Do not rename these independently.
#
# train_model.py and ml_predictor.py must use the same
# feature names returned by:
#
#     url_analyzer.extract_features(url)["features"]
#
# ============================================================

FEATURES = [

    # --------------------------------------------------------
    # CORE STRUCTURAL / LEXICAL FEATURES
    # --------------------------------------------------------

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

    # --------------------------------------------------------
    # DEEP URL FEATURES
    # --------------------------------------------------------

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
# TRAINING CONFIGURATION
# ============================================================

TEST_SIZE = 0.20
RANDOM_STATE = 42

N_ESTIMATORS = 300
MAX_DEPTH = 16
MIN_SAMPLES_SPLIT = 4
MIN_SAMPLES_LEAF = 2

PROGRESS_INTERVAL = 5000

# Print only the first few invalid rows so the terminal
# does not get flooded with thousands of messages.
MAX_PRINTED_ERRORS = 10


# ============================================================
# DISPLAY HELPERS
# ============================================================

def _line():

    print(
        "=" * 64
    )


def _section(title):

    print()

    _line()

    print(
        title
    )

    _line()


def _utc_now():

    return datetime.now(
        timezone.utc
    ).isoformat()


# ============================================================
# FIND DATASET URL COLUMN
# ============================================================

def find_url_column(
    dataframe
):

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
        "Could not find the URL column in the dataset. "
        f"Available columns: {list(dataframe.columns)}"
    )


# ============================================================
# FIND DATASET LABEL COLUMN
# ============================================================

def find_label_column(
    dataframe
):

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
        "Could not find the label column in the dataset. "
        f"Available columns: {list(dataframe.columns)}"
    )


# ============================================================
# NORMALIZE PHIUSIIL LABEL
# ============================================================

def convert_label(
    value
):

    """
    PhiUSIIL convention:

        1 = Legitimate
        0 = Phishing

    Project convention:

        0 = Legitimate
        1 = Phishing
    """

    try:

        numeric = int(
            float(value)
        )

    except (
        TypeError,
        ValueError
    ) as exc:

        raise ValueError(
            f"Invalid dataset label: {value!r}"
        ) from exc

    if numeric not in {
        0,
        1
    }:

        raise ValueError(
            "Dataset label must be 0 or 1. "
            f"Received: {numeric}"
        )

    return (
        1
        - numeric
    )


# ============================================================
# NORMALIZE FEATURE VALUE
# ============================================================

def normalize_feature_value(
    feature_name,
    value
):

    """
    Convert bool/int/float feature values into finite floats.

    RandomForest accepts numeric values. Boolean URL features
    therefore become 0.0 or 1.0.
    """

    if isinstance(
        value,
        bool
    ):

        return float(
            int(value)
        )

    try:

        numeric = float(
            value
        )

    except (
        TypeError,
        ValueError
    ) as exc:

        raise ValueError(
            f"Feature '{feature_name}' is not numeric: "
            f"{value!r}"
        ) from exc

    if not np.isfinite(
        numeric
    ):

        raise ValueError(
            f"Feature '{feature_name}' contains "
            f"a non-finite value: {value!r}"
        )

    return numeric


# ============================================================
# EXTRACT ONE TRAINING ROW
# ============================================================

def build_feature_row(
    url
):

    """
    Process one dataset URL through the real project
    url_analyzer.py.

    This is intentionally the same feature extraction path
    used by the live phishing investigator.
    """

    if pd.isna(
        url
    ):

        raise ValueError(
            "URL is empty."
        )

    url = str(
        url
    ).strip()

    if not url:

        raise ValueError(
            "URL is empty."
        )

    analysis = extract_features(
        url
    )

    if not isinstance(
        analysis,
        dict
    ):

        raise RuntimeError(
            "extract_features() did not return a dictionary."
        )

    extracted = analysis.get(
        "features"
    )

    if not isinstance(
        extracted,
        dict
    ):

        raise RuntimeError(
            "url_analyzer.py did not return a valid "
            "'features' dictionary."
        )

    missing = [
        feature
        for feature in FEATURES
        if feature not in extracted
    ]

    if missing:

        raise RuntimeError(
            "url_analyzer.py is missing required feature(s): "
            + ", ".join(
                missing
            )
        )

    feature_row = {}

    for feature in FEATURES:

        feature_row[
            feature
        ] = normalize_feature_value(
            feature,
            extracted[
                feature
            ]
        )

    return feature_row


# ============================================================
# VERIFY ANALYZER FEATURE SCHEMA
# ============================================================

def verify_feature_schema():

    """
    Run one known safe test URL before processing the complete
    dataset. This catches train/analyzer schema mismatches
    immediately instead of silently skipping 235k rows.
    """

    test_url = (
        "https://example.com/"
        "account/test?id=123"
    )

    try:

        row = build_feature_row(
            test_url
        )

    except Exception as exc:

        raise RuntimeError(
            "Feature-schema validation failed before training. "
            "train_model.py and url_analyzer.py are not "
            f"compatible. Reason: {exc}"
        ) from exc

    if len(
        row
    ) != len(
        FEATURES
    ):

        raise RuntimeError(
            "Feature-schema validation failed. "
            f"Expected {len(FEATURES)} features but "
            f"received {len(row)}."
        )

    print(
        "[OK] URL analyzer feature schema validated."
    )

    print(
        f"[OK] Feature count: {len(FEATURES)}"
    )


# ============================================================
# LOAD AND VALIDATE DATASET
# ============================================================

def load_dataset():

    if not DATASET_PATH.exists():

        raise RuntimeError(
            "PhiUSIIL dataset was not found.\n"
            f"Expected location:\n{DATASET_PATH}"
        )

    print(
        f"Dataset: {DATASET_PATH.name}"
    )

    dataframe = pd.read_csv(
        DATASET_PATH,
        low_memory=False
    )

    if dataframe.empty:

        raise RuntimeError(
            "Dataset is empty."
        )

    print(
        f"Total dataset rows: {len(dataframe)}"
    )

    url_column = find_url_column(
        dataframe
    )

    label_column = find_label_column(
        dataframe
    )

    print(
        f"URL column: {url_column}"
    )

    print(
        f"Label column: {label_column}"
    )

    return (
        dataframe,
        url_column,
        label_column
    )


# ============================================================
# BUILD TRAINING DATA
# ============================================================

def build_training_data(
    dataframe,
    url_column,
    label_column
):

    feature_rows = []
    labels = []

    skipped_count = 0
    printed_errors = 0

    total_rows = len(
        dataframe
    )

    started = time.perf_counter()

    print()

    print(
        "Extracting URL features using url_analyzer.py..."
    )

    print(
        "This may take time because every real dataset URL "
        "is being processed through the project analyzer."
    )

    print()

    for position, row in enumerate(
        dataframe[
            [
                url_column,
                label_column
            ]
        ].itertuples(
            index=False,
            name=None
        ),
        start=1
    ):

        raw_url = row[0]
        raw_label = row[1]

        try:

            feature_row = build_feature_row(
                raw_url
            )

            label = convert_label(
                raw_label
            )

            feature_rows.append(
                feature_row
            )

            labels.append(
                label
            )

        except Exception as exc:

            skipped_count += 1

            if (
                printed_errors
                < MAX_PRINTED_ERRORS
            ):

                printed_errors += 1

                safe_url = str(
                    raw_url
                )[:120]

                print(
                    f"[SKIPPED #{position}] "
                    f"{type(exc).__name__}: {exc}"
                )

                print(
                    f"    URL: {safe_url}"
                )

        if (
            position % PROGRESS_INTERVAL
            == 0
            or position == total_rows
        ):

            elapsed = (
                time.perf_counter()
                - started
            )

            rate = (
                position / elapsed
                if elapsed > 0
                else 0
            )

            remaining = (
                total_rows
                - position
            )

            eta_seconds = (
                remaining / rate
                if rate > 0
                else 0
            )

            print(
                f"Processed {position}/{total_rows} | "
                f"Valid: {len(feature_rows)} | "
                f"Skipped: {skipped_count} | "
                f"Rate: {rate:.1f} URLs/s | "
                f"ETA: {eta_seconds / 60:.1f} min"
            )

    if not feature_rows:

        raise RuntimeError(
            "No valid training samples were generated. "
            "Check the [SKIPPED] errors printed above."
        )

    X = pd.DataFrame(
        feature_rows,
        columns=FEATURES,
        dtype=float
    )

    y = pd.Series(
        labels,
        name="phishing_label",
        dtype=int
    )

    if X.isnull().any().any():

        raise RuntimeError(
            "Training features contain missing values."
        )

    values = X.to_numpy(
        dtype=float
    )

    if not np.isfinite(
        values
    ).all():

        raise RuntimeError(
            "Training features contain NaN or infinite values."
        )

    unique_labels = sorted(
        y.unique().tolist()
    )

    if unique_labels != [
        0,
        1
    ]:

        raise RuntimeError(
            "Training data must contain both legitimate "
            "and phishing samples. "
            f"Found labels: {unique_labels}"
        )

    return (
        X,
        y,
        skipped_count
    )


# ============================================================
# TRAIN RANDOM FOREST
# ============================================================

def train_random_forest(
    X_train,
    y_train
):

    model = RandomForestClassifier(

        n_estimators=
            N_ESTIMATORS,

        max_depth=
            MAX_DEPTH,

        min_samples_split=
            MIN_SAMPLES_SPLIT,

        min_samples_leaf=
            MIN_SAMPLES_LEAF,

        class_weight=
            "balanced",

        random_state=
            RANDOM_STATE,

        n_jobs=
            -1
    )

    print(
        "Training RandomForestClassifier..."
    )

    started = time.perf_counter()

    model.fit(
        X_train,
        y_train
    )

    elapsed = (
        time.perf_counter()
        - started
    )

    print(
        f"[OK] Model training completed in "
        f"{elapsed:.2f} seconds."
    )

    return model


# ============================================================
# EVALUATE MODEL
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

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    precision = precision_score(
        y_test,
        predictions,
        pos_label=1,
        zero_division=0
    )

    recall = recall_score(
        y_test,
        predictions,
        pos_label=1,
        zero_division=0
    )

    f1 = f1_score(
        y_test,
        predictions,
        pos_label=1,
        zero_division=0
    )

    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=[
            0,
            1
        ]
    ).tolist()

    phishing_index = None

    classes = list(
        model.classes_
    )

    if 1 in classes:

        phishing_index = classes.index(
            1
        )

    average_phishing_probability = None

    if phishing_index is not None:

        average_phishing_probability = float(
            probabilities[
                :,
                phishing_index
            ].mean()
        )

    return {
        "accuracy":
            round(
                float(accuracy),
                6
            ),

        "precision":
            round(
                float(precision),
                6
            ),

        "recall":
            round(
                float(recall),
                6
            ),

        "f1_score":
            round(
                float(f1),
                6
            ),

        "confusion_matrix":
            matrix,

        "average_test_phishing_probability":
            (
                round(
                    average_phishing_probability,
                    6
                )
                if average_phishing_probability
                is not None
                else None
            )
    }


# ============================================================
# FEATURE IMPORTANCE
# ============================================================

def get_feature_importance(
    model
):

    importance = []

    for feature, score in zip(
        FEATURES,
        model.feature_importances_
    ):

        importance.append({
            "feature":
                feature,

            "importance":
                round(
                    float(score),
                    6
                )
        })

    importance.sort(
        key=lambda item: item[
            "importance"
        ],
        reverse=True
    )

    return importance


# ============================================================
# SAVE TRAINED MODEL
# ============================================================

def save_model(
    model,
    metrics,
    training_rows,
    testing_rows,
    valid_rows,
    skipped_rows
):

    MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    trained_at = _utc_now()

    # --------------------------------------------------------
    # IMPORTANT MODEL FORMAT
    #
    # ml_predictor.py expects a dictionary containing:
    #
    #     saved["model"]
    #     saved["features"]
    #
    # --------------------------------------------------------

    model_package = {

        "model":
            model,

        "features":
            list(
                FEATURES
            ),

        "metadata": {

            "model_name":
                "RandomForestClassifier",

            "project":
                (
                    "AI-Powered Cybersecurity Simulator "
                    "with OSINT-Based Phishing Detection"
                ),

            "dataset":
                DATASET_PATH.name,

            "trained_at":
                trained_at,

            "sklearn_version":
                sklearn_version,

            "python_version":
                sys.version.split()[0],

            "feature_count":
                len(
                    FEATURES
                ),

            "training_samples":
                int(
                    training_rows
                ),

            "testing_samples":
                int(
                    testing_rows
                ),

            "valid_dataset_rows":
                int(
                    valid_rows
                ),

            "skipped_dataset_rows":
                int(
                    skipped_rows
                ),

            "label_mapping": {
                "0":
                    "Legitimate",

                "1":
                    "Phishing"
            },

            "random_state":
                RANDOM_STATE
        }
    }

    joblib.dump(
        model_package,
        MODEL_PATH
    )

    metrics_output = {

        "model":
            "RandomForestClassifier",

        "dataset":
            DATASET_PATH.name,

        "trained_at":
            trained_at,

        "sklearn_version":
            sklearn_version,

        "feature_count":
            len(
                FEATURES
            ),

        "features":
            list(
                FEATURES
            ),

        "training_samples":
            int(
                training_rows
            ),

        "testing_samples":
            int(
                testing_rows
            ),

        "valid_dataset_rows":
            int(
                valid_rows
            ),

        "skipped_dataset_rows":
            int(
                skipped_rows
            ),

        "label_mapping": {
            "0":
                "Legitimate",

            "1":
                "Phishing"
        },

        "metrics":
            metrics,

        "feature_importance":
            get_feature_importance(
                model
            )
    }

    with open(
        METRICS_PATH,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            metrics_output,
            file,
            indent=4
        )


# ============================================================
# VERIFY SAVED MODEL
# ============================================================

def verify_saved_model():

    if not MODEL_PATH.exists():

        raise RuntimeError(
            "Model file was not created."
        )

    saved = joblib.load(
        MODEL_PATH
    )

    if not isinstance(
        saved,
        dict
    ):

        raise RuntimeError(
            "Saved model verification failed: "
            "model package is not a dictionary."
        )

    if "model" not in saved:

        raise RuntimeError(
            "Saved model verification failed: "
            "'model' key is missing."
        )

    if "features" not in saved:

        raise RuntimeError(
            "Saved model verification failed: "
            "'features' key is missing."
        )

    saved_features = saved[
        "features"
    ]

    if list(
        saved_features
    ) != list(
        FEATURES
    ):

        raise RuntimeError(
            "Saved model feature list does not match "
            "the training feature list."
        )

    model = saved[
        "model"
    ]

    if not hasattr(
        model,
        "predict"
    ):

        raise RuntimeError(
            "Saved object is not a valid trained estimator."
        )

    if not hasattr(
        model,
        "predict_proba"
    ):

        raise RuntimeError(
            "Saved model does not support predict_proba()."
        )

    print(
        "[OK] Saved model package verified."
    )


# ============================================================
# MAIN TRAINING PIPELINE
# ============================================================

def train():

    overall_started = (
        time.perf_counter()
    )

    _section(
        "PHISHING MODEL TRAINING"
    )

    print(
        f"Python: {sys.version.split()[0]}"
    )

    print(
        f"Scikit-learn: {sklearn_version}"
    )

    print(
        f"Expected features: {len(FEATURES)}"
    )

    # --------------------------------------------------------
    # 1. VERIFY FEATURE SCHEMA
    # --------------------------------------------------------

    _section(
        "1. VERIFY URL ANALYZER"
    )

    verify_feature_schema()

    # --------------------------------------------------------
    # 2. LOAD REAL DATASET
    # --------------------------------------------------------

    _section(
        "2. LOAD REAL PHIUSIIL DATASET"
    )

    (
        dataframe,
        url_column,
        label_column
    ) = load_dataset()

    # --------------------------------------------------------
    # 3. EXTRACT FEATURES
    # --------------------------------------------------------

    _section(
        "3. EXTRACT REAL URL FEATURES"
    )

    (
        X,
        y,
        skipped_count
    ) = build_training_data(
        dataframe,
        url_column,
        label_column
    )

    legitimate_count = int(
        (
            y == 0
        ).sum()
    )

    phishing_count = int(
        (
            y == 1
        ).sum()
    )

    print()

    print(
        f"Valid samples     : {len(X)}"
    )

    print(
        f"Skipped samples   : {skipped_count}"
    )

    print(
        f"Legitimate samples: {legitimate_count}"
    )

    print(
        f"Phishing samples  : {phishing_count}"
    )

    print(
        f"Feature count     : {X.shape[1]}"
    )

    # --------------------------------------------------------
    # 4. TRAIN / TEST SPLIT
    # --------------------------------------------------------

    _section(
        "4. TRAIN / TEST SPLIT"
    )

    (
        X_train,
        X_test,
        y_train,
        y_test
    ) = train_test_split(

        X,
        y,

        test_size=
            TEST_SIZE,

        random_state=
            RANDOM_STATE,

        stratify=
            y
    )

    print(
        f"Training samples: {len(X_train)}"
    )

    print(
        f"Testing samples : {len(X_test)}"
    )

    # --------------------------------------------------------
    # 5. TRAIN MODEL
    # --------------------------------------------------------

    _section(
        "5. TRAIN RANDOM FOREST"
    )

    model = train_random_forest(
        X_train,
        y_train
    )

    # --------------------------------------------------------
    # 6. EVALUATE MODEL
    # --------------------------------------------------------

    _section(
        "6. MODEL EVALUATION"
    )

    metrics = evaluate_model(
        model,
        X_test,
        y_test
    )

    print(
        f"Accuracy : {metrics['accuracy']:.4f}"
    )

    print(
        f"Precision: {metrics['precision']:.4f}"
    )

    print(
        f"Recall   : {metrics['recall']:.4f}"
    )

    print(
        f"F1 Score : {metrics['f1_score']:.4f}"
    )

    print(
        "Confusion Matrix "
        "[[TN, FP], [FN, TP]]:"
    )

    print(
        metrics[
            "confusion_matrix"
        ]
    )

    # --------------------------------------------------------
    # 7. FEATURE IMPORTANCE
    # --------------------------------------------------------

    _section(
        "7. TOP MODEL FEATURES"
    )

    importance = get_feature_importance(
        model
    )

    for position, item in enumerate(
        importance[:10],
        start=1
    ):

        print(
            f"{position:2}. "
            f"{item['feature']:<30} "
            f"{item['importance']:.6f}"
        )

    # --------------------------------------------------------
    # 8. SAVE MODEL
    # --------------------------------------------------------

    _section(
        "8. SAVE TRAINED MODEL"
    )

    save_model(

        model=
            model,

        metrics=
            metrics,

        training_rows=
            len(
                X_train
            ),

        testing_rows=
            len(
                X_test
            ),

        valid_rows=
            len(
                X
            ),

        skipped_rows=
            skipped_count
    )

    print(
        f"Model saved:\n{MODEL_PATH}"
    )

    print()

    print(
        f"Metrics saved:\n{METRICS_PATH}"
    )

    # --------------------------------------------------------
    # 9. VERIFY MODEL PACKAGE
    # --------------------------------------------------------

    _section(
        "9. VERIFY SAVED MODEL"
    )

    verify_saved_model()

    # --------------------------------------------------------
    # COMPLETE
    # --------------------------------------------------------

    total_seconds = (
        time.perf_counter()
        - overall_started
    )

    _section(
        "MODEL TRAINING COMPLETE"
    )

    print(
        f"Accuracy : {metrics['accuracy']:.4f}"
    )

    print(
        f"Precision: {metrics['precision']:.4f}"
    )

    print(
        f"Recall   : {metrics['recall']:.4f}"
    )

    print(
        f"F1 Score : {metrics['f1_score']:.4f}"
    )

    print()

    print(
        f"Features : {len(FEATURES)}"
    )

    print(
        f"Valid URLs: {len(X)}"
    )

    print(
        f"Skipped   : {skipped_count}"
    )

    print(
        f"Total time: {total_seconds / 60:.2f} minutes"
    )

    print()

    print(
        "[SUCCESS] phishing_model.joblib is ready "
        "for ml_predictor.py."
    )


# ============================================================
# RUN TRAINING
# ============================================================

if __name__ == "__main__":

    try:

        train()

    except KeyboardInterrupt:

        print()
        print(
            "[STOPPED] Training cancelled by user."
        )

        raise SystemExit(
            130
        )

    except Exception as exc:

        print()

        _line()

        print(
            "MODEL TRAINING FAILED"
        )

        _line()

        print(
            f"{type(exc).__name__}: {exc}"
        )

        raise