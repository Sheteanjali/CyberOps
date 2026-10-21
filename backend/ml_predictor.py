# ============================================================

# File Name: ml_predictor.py

# Project: AI-Powered Cybersecurity Simulator with

#          OSINT-Based Phishing Detection

#

# Description:

# Loads the actually trained phishing-detection model and

# performs live ML inference using features extracted from

# the URL entered by the user.

#

# No random, synthetic or hardcoded prediction is generated.

# ============================================================



from pathlib import Path



import joblib

import numpy as np





# ============================================================

# MODEL PATH

# ============================================================



ROOT = Path(__file__).resolve().parent.parent



MODEL_PATH = (

    ROOT

    / "models"

    / "phishing_model.joblib"

)





# ============================================================

# VERIFY MODEL EXISTS

# ============================================================



if not MODEL_PATH.exists():



    raise RuntimeError(

        "Trained phishing model not found at: "

        f"{MODEL_PATH}. "

        "Run: python -m backend.train_model"

    )





# ============================================================

# LOAD TRAINED MODEL

# ============================================================



try:



    SAVED_MODEL = joblib.load(

        MODEL_PATH

    )



except Exception as exc:



    raise RuntimeError(

        "Unable to load trained phishing model. "

        f"Reason: {exc}"

    ) from exc





# ============================================================

# VALIDATE SAVED MODEL PACKAGE

# ============================================================



if not isinstance(

    SAVED_MODEL,

    dict

):



    raise RuntimeError(

        "Invalid phishing model file. "

        "Expected a saved model dictionary."

    )





if "model" not in SAVED_MODEL:



    raise RuntimeError(

        "Invalid model file: "

        "'model' entry is missing."

    )





if "features" not in SAVED_MODEL:



    raise RuntimeError(

        "Invalid model file: "

        "'features' entry is missing."

    )





MODEL = SAVED_MODEL[

    "model"

]



FEATURES = SAVED_MODEL[

    "features"

]





# ============================================================

# MODEL INFORMATION

# ============================================================



MODEL_TYPE = type(

    MODEL

).__name__





# ============================================================

# VERIFY MODEL CAPABILITIES

# ============================================================



if not hasattr(

    MODEL,

    "predict"

):



    raise RuntimeError(

        "Loaded ML model does not support prediction."

    )





if not hasattr(

    MODEL,

    "predict_proba"

):



    raise RuntimeError(

        "Loaded ML model does not support "

        "probability prediction."

    )





# ============================================================

# FEATURE VALIDATION

# ============================================================



def _validate_features(

    features

):



    if not isinstance(

        features,

        dict

    ):



        raise ValueError(

            "URL features must be supplied "

            "as a dictionary."

        )





    # --------------------------------------------------------

    # Never silently replace missing ML features with zero.

    # Training and prediction must use the same features.

    # --------------------------------------------------------



    missing_features = [



        name



        for name in FEATURES



        if name not in features

    ]





    if missing_features:



        raise ValueError(

            "ML prediction cannot continue because "

            "required feature(s) are missing: "

            + ", ".join(

                missing_features

            )

        )





# ============================================================

# CONVERT FEATURE VALUES

# ============================================================



def _build_feature_vector(

    features

):



    values = []





    for name in FEATURES:



        value = features[

            name

        ]





        # Python bool -> ML numeric value

        if isinstance(

            value,

            bool

        ):



            value = int(

                value

            )





        try:



            number = float(

                value

            )



        except (

            TypeError,

            ValueError

        ) as exc:



            raise ValueError(

                f"Feature '{name}' contains "

                f"an invalid numeric value: {value}"

            ) from exc





        # Reject NaN / infinity

        if not np.isfinite(

            number

        ):



            raise ValueError(

                f"Feature '{name}' contains "

                "NaN or infinity."

            )





        values.append(

            number

        )





    return np.asarray(

        [values],

        dtype=np.float64

    )





# ============================================================

# FIND PHISHING CLASS

# ============================================================



def _get_phishing_class_index():



    """

    Our training convention must be:



        0 = legitimate

        1 = phishing



    Find the actual probability column belonging to class 1.

    """



    classes = getattr(

        MODEL,

        "classes_",

        None

    )





    if classes is None:



        raise RuntimeError(

            "The trained classifier does not expose "

            "its class labels."

        )





    class_list = list(

        classes

    )





    if 1 not in class_list:



        raise RuntimeError(

            "The trained model does not contain "

            "phishing class 1. Check dataset label mapping."

        )





    return class_list.index(

        1

    )





# ============================================================

# LIVE ML PREDICTION

# ============================================================



def predict(

    features

):



    # --------------------------------------------------------

    # Validate incoming real URL features

    # --------------------------------------------------------



    _validate_features(

        features

    )





    # --------------------------------------------------------

    # Build feature vector using EXACT training feature order

    # --------------------------------------------------------



    x = _build_feature_vector(

        features

    )





    # --------------------------------------------------------

    # Run actual trained classifier

    # --------------------------------------------------------



    try:



        probabilities = (

            MODEL.predict_proba(

                x

            )[0]

        )





        raw_prediction = (

            MODEL.predict(

                x

            )[0]

        )



    except Exception as exc:



        raise RuntimeError(

            "ML inference failed. "

            "The trained model may not match "

            f"the current URL features. Reason: {exc}"

        ) from exc





    # --------------------------------------------------------

    # Find actual phishing probability

    # --------------------------------------------------------



    phishing_index = (

        _get_phishing_class_index()

    )





    probability = float(

        probabilities[

            phishing_index

        ]

    )





    probability = max(

        0.0,

        min(

            1.0,

            probability

        )

    )





    probability_percent = round(

        probability * 100,

        2

    )





    # --------------------------------------------------------

    # Actual classifier prediction

    # --------------------------------------------------------



    prediction = int(

        raw_prediction

    )





    # --------------------------------------------------------

    # Human-readable interpretation

    #

    # This does NOT replace model prediction.

    # It only explains probability to the user.

    # --------------------------------------------------------



    if probability >= 0.70:



        label = (

            "Likely Phishing"

        )



    elif probability >= 0.40:



        label = (

            "Suspicious"

        )



    else:



        label = (

            "Likely Benign"

        )





    # --------------------------------------------------------

    # Confidence

    # --------------------------------------------------------



    confidence = max(

        probability,

        1.0 - probability

    )





    confidence_percent = round(

        confidence * 100,

        2

    )





    # --------------------------------------------------------

    # Prediction class

    # --------------------------------------------------------



    if prediction == 1:



        predicted_class = (

            "Phishing"

        )



    else:



        predicted_class = (

            "Legitimate"

        )





    # ========================================================

    # FINAL REAL ML RESULT

    # ========================================================



    return {



        "phishing_probability":

            probability_percent,



        "legitimate_probability":

            round(

                (

                    1.0

                    - probability

                )

                * 100,

                2

            ),



        "prediction":

            prediction,



        "predicted_class":

            predicted_class,



        "model_label":

            label,



        "confidence":

            confidence_percent,



        "model_type":

            MODEL_TYPE,



        "feature_count":

            len(

                FEATURES

            ),



        "features_used":

            list(

                FEATURES

            ),



        "model_loaded":

            True,



        "model_file":

            MODEL_PATH.name,



        "prediction_source":

            (

                "Live inference from trained "

                "phishing detection model"

            )

    }



# Advanced XAI helper

def explain_prediction(features,top_n=10):

    from .model_explainability import explain

    _validate_features(features)

    return explain(MODEL,FEATURES,features,top_n)



# ============================================================

# ADVANCED MODEL INTELLIGENCE INTERFACE - v3.0

# ============================================================

ENGINE_VERSION="3.0.0"

def model_metadata():

    classes=getattr(MODEL,"classes_",None)

    return {"engine_version":ENGINE_VERSION,"model_type":MODEL_TYPE,"model_file":MODEL_PATH.name,"feature_count":len(FEATURES),"features":list(FEATURES),"classes":list(classes) if classes is not None else None,"supports_probability":hasattr(MODEL,"predict_proba"),"loaded":True}

def correlation_view(result):

    result=result or {}

    return {"engine":"ml_predictor","engine_version":ENGINE_VERSION,"available":bool(result.get("model_loaded")),"prediction":result.get("prediction"),"predicted_class":result.get("predicted_class"),"phishing_probability":result.get("phishing_probability"),"legitimate_probability":result.get("legitimate_probability"),"confidence":result.get("confidence"),"model_label":result.get("model_label"),"model_type":result.get("model_type"),"feature_count":result.get("feature_count"),"prediction_source":result.get("prediction_source")}

def capabilities():

    return {"engine_version":ENGINE_VERSION,"live_model_inference":True,"synthetic_predictions":False,"strict_feature_validation":True,"xai":True,"correlation_ready":True}
