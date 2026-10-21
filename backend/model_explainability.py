# ============================================================

# File Name: model_explainability.py

# Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection

# Description: Advanced model explainability/XAI engine for phishing

# classification. Provides transparent feature importance,

# local contribution proxies, direction analysis, confidence,

# feature grouping, human-readable explanations and optional

# SHAP support without fabricating unsupported explanations.

# ============================================================



from __future__ import annotations



from hashlib import sha256

from typing import Any,Dict,List,Optional

import json

import math



ENGINE_VERSION="4.0.0"



# ============================================================

# FEATURE KNOWLEDGE

# ============================================================



FEATURE_LABELS={

    "url_length":"URL Length",

    "hostname_length":"Hostname Length",

    "path_length":"Path Length",

    "query_length":"Query Length",

    "subdomain_count":"Subdomain Count",

    "dot_count":"Dot Count",

    "hyphen_count":"Hyphen Count",

    "digit_count":"Digit Count",

    "special_char_count":"Special Character Count",

    "at_count":"@ Symbol Count",

    "slash_count":"Slash Count",

    "equal_count":"Equals Symbol Count",

    "question_count":"Question Mark Count",

    "ampersand_count":"Ampersand Count",

    "percent_count":"Percent-Encoding Count",

    "url_entropy":"URL Entropy",

    "has_ip":"IP Address in URL",

    "ip_in_url":"IP Address in URL",

    "is_ip_host":"IP Address as Host",

    "has_at_symbol":"@ Symbol in URL",

    "has_punycode":"Punycode Hostname",

    "has_shortener":"URL Shortener",

    "has_https":"HTTPS Usage",

    "uses_https":"HTTPS Usage",

    "suspicious_keyword_count":"Suspicious Keyword Count",

    "brand_mismatch_count":"Brand/Domain Mismatch",

    "redirect_parameter_count":"Redirect Parameter Count"

}



FEATURE_GROUPS={

    "url_length":"URL Structure",

    "hostname_length":"URL Structure",

    "path_length":"URL Structure",

    "query_length":"URL Structure",

    "subdomain_count":"Domain Structure",

    "dot_count":"Domain Structure",

    "hyphen_count":"Domain Structure",

    "digit_count":"Lexical Pattern",

    "special_char_count":"Lexical Pattern",

    "at_count":"Obfuscation",

    "slash_count":"URL Structure",

    "equal_count":"Query Structure",

    "question_count":"Query Structure",

    "ampersand_count":"Query Structure",

    "percent_count":"Obfuscation",

    "url_entropy":"Lexical Pattern",

    "has_ip":"Host Identity",

    "ip_in_url":"Host Identity",

    "is_ip_host":"Host Identity",

    "has_at_symbol":"Obfuscation",

    "has_punycode":"Impersonation",

    "has_shortener":"Obfuscation",

    "has_https":"Transport",

    "uses_https":"Transport",

    "suspicious_keyword_count":"Phishing Language",

    "brand_mismatch_count":"Impersonation",

    "redirect_parameter_count":"Redirection"

}



# Direction here means how a larger/true value is commonly interpreted

# by this project's URL-analysis layer.

# It is explanatory context, NOT a learned causal relationship.

RISK_DIRECTION={

    "url_length":"higher_risk",

    "hostname_length":"higher_risk",

    "path_length":"higher_risk",

    "query_length":"higher_risk",

    "subdomain_count":"higher_risk",

    "dot_count":"higher_risk",

    "hyphen_count":"higher_risk",

    "digit_count":"higher_risk",

    "special_char_count":"higher_risk",

    "at_count":"higher_risk",

    "percent_count":"higher_risk",

    "url_entropy":"higher_risk",

    "has_ip":"higher_risk",

    "ip_in_url":"higher_risk",

    "is_ip_host":"higher_risk",

    "has_at_symbol":"higher_risk",

    "has_punycode":"higher_risk",

    "has_shortener":"higher_risk",

    "suspicious_keyword_count":"higher_risk",

    "brand_mismatch_count":"higher_risk",

    "redirect_parameter_count":"higher_risk",

    "has_https":"contextual",

    "uses_https":"contextual"

}



# ============================================================

# HELPERS

# ============================================================



def _safe_float(value,default=None):

    try:

        if value is None:

            return default

        value=float(value)

        if not math.isfinite(value):

            return default

        return value

    except (TypeError,ValueError,OverflowError):

        return default



def _normalize_probability(value):

    value=_safe_float(value,None)

    if value is None:

        return None

    if 0<=value<=1:

        value*=100

    return round(max(0.0,min(100.0,value)),2)



def _feature_value(features,name,index=None):

    if isinstance(features,dict):

        return features.get(name)

    if isinstance(features,(list,tuple)) and index is not None:

        if 0<=index<len(features):

            return features[index]

    try:

        if hasattr(features,"iloc"):

            if hasattr(features,"columns") and name in features.columns:

                return features.iloc[0][name]

            if index is not None:

                return features.iloc[0,index]

    except Exception:

        pass

    return None



def _display_name(name):

    if name in FEATURE_LABELS:

        return FEATURE_LABELS[name]

    return str(name).replace("_"," ").strip().title()



def _feature_group(name):

    return FEATURE_GROUPS.get(name,"Other")



def _fingerprint(payload):

    raw=json.dumps(

        payload,

        sort_keys=True,

        default=str,

        separators=(",",":")

    ).encode("utf-8")

    return sha256(raw).hexdigest()



def _model_name(model):

    return model.__class__.__name__ if model is not None else "Unknown"



def _get_importances(model):

    values=getattr(model,"feature_importances_",None)

    if values is None:

        return None

    try:

        return [float(value) for value in values]

    except Exception:

        return None



def _get_prediction(model,feature_names,features):

    try:

        vector=[

            _safe_float(

                _feature_value(features,name,index),

                0.0

            )

            for index,name in enumerate(feature_names)

        ]

        prediction=model.predict([vector])

        value=prediction[0]

        if hasattr(value,"item"):

            value=value.item()

        return value

    except Exception:

        return None



def _get_probability(model,feature_names,features):

    if not hasattr(model,"predict_proba"):

        return None

    try:

        vector=[

            _safe_float(

                _feature_value(features,name,index),

                0.0

            )

            for index,name in enumerate(feature_names)

        ]

        probabilities=model.predict_proba([vector])[0]

        classes=list(getattr(model,"classes_",[]))

        phishing_index=None

        for candidate in (1,"1","phishing","Phishing","PHISHING"):

            if candidate in classes:

                phishing_index=classes.index(candidate)

                break

        if phishing_index is None:

            phishing_index=1 if len(probabilities)>1 else 0

        return _normalize_probability(probabilities[phishing_index])

    except Exception:

        return None



# ============================================================

# FEATURE ANALYSIS

# ============================================================



def _build_feature_rows(model,feature_names,features):

    importances=_get_importances(model)

    if importances is None:

        return None

    rows=[]

    maximum=min(len(feature_names),len(importances))

    for index in range(maximum):

        name=str(feature_names[index])

        weight=_safe_float(importances[index],0.0)

        raw_value=_feature_value(features,name,index)

        numeric_value=_safe_float(raw_value,None)

        if numeric_value is None:

            continue

        # This is intentionally named a proxy. Tree feature importance

        # does not provide a true per-sample causal contribution.

        impact_proxy=abs(numeric_value)*max(weight,0.0)

        rows.append({

            "feature":name,

            "display_name":_display_name(name),

            "group":_feature_group(name),

            "value":round(numeric_value,6),

            "global_importance":round(weight,8),

            "impact_proxy":round(impact_proxy,8),

            "risk_direction":RISK_DIRECTION.get(name,"unknown")

        })

    return rows



def _normalize_local_impacts(rows):

    total=sum(row["impact_proxy"] for row in rows)

    for row in rows:

        if total>0:

            percentage=row["impact_proxy"]/total*100

        else:

            percentage=0.0

        row["relative_local_impact_percent"]=round(percentage,2)

    return rows



def _group_summary(rows):

    groups={}

    for row in rows:

        group=row["group"]

        if group not in groups:

            groups[group]={

                "group":group,

                "feature_count":0,

                "global_importance":0.0,

                "impact_proxy":0.0

            }

        groups[group]["feature_count"]+=1

        groups[group]["global_importance"]+=row["global_importance"]

        groups[group]["impact_proxy"]+=row["impact_proxy"]

    output=[]

    total=sum(item["impact_proxy"] for item in groups.values())

    for item in groups.values():

        item["global_importance"]=round(

            item["global_importance"],

            8

        )

        item["impact_proxy"]=round(

            item["impact_proxy"],

            8

        )

        item["relative_impact_percent"]=round(

            item["impact_proxy"]/total*100 if total else 0,

            2

        )

        output.append(item)

    output.sort(

        key=lambda item:item["impact_proxy"],

        reverse=True

    )

    return output



# ============================================================

# HUMAN-READABLE XAI

# ============================================================



def _feature_explanation(row):

    name=row["feature"]

    value=row["value"]

    impact=row["relative_local_impact_percent"]

    direction=row["risk_direction"]

    label=row["display_name"]

    if name in {"has_ip","ip_in_url","is_ip_host"} and value>0:

        reason="The URL uses an IP-address-based host, which can reduce normal domain identity context."

    elif name=="has_punycode" and value>0:

        reason="Punycode is present in the hostname and can be associated with internationalized-domain impersonation."

    elif name=="has_shortener" and value>0:

        reason="A URL-shortening pattern is present, which can hide the final destination from the user."

    elif name in {"has_at_symbol","at_count"} and value>0:

        reason="The URL contains an @ symbol, which can make the visible authority portion confusing."

    elif name=="brand_mismatch_count" and value>0:

        reason="Brand-related text appears inconsistent with the domain identity observed by the URL analyzer."

    elif name=="redirect_parameter_count" and value>0:

        reason="Redirect-related parameters are present and may obscure the eventual navigation target."

    elif name=="suspicious_keyword_count" and value>0:

        reason="The URL contains terms that the feature extractor associates with phishing-style lures."

    elif name in {"uses_https","has_https"}:

        reason="HTTPS status is contextual evidence. HTTPS alone cannot establish that a website is legitimate."

    elif name=="url_entropy":

        reason="Character-distribution complexity contributed to the model's global feature weighting."

    elif direction=="higher_risk" and value>0:

        reason=f"A larger value for {label.lower()} is treated as suspicious context by this project's feature layer."

    else:

        reason=f"{label} was available to the trained classifier and has measurable global model importance."

    return {

        "feature":name,

        "display_name":label,

        "value":value,

        "relative_impact_percent":impact,

        "explanation":reason

    }



def _build_narrative(top_rows,probability):

    parts=[]

    if probability is not None:

        parts.append(

            f"The trained classifier estimated a {probability:.2f}% phishing probability."

        )

    if top_rows:

        names=[

            row["display_name"]

            for row in top_rows[:3]

        ]

        parts.append(

            "The strongest transparent feature proxies for this sample are "

            +", ".join(names)+"."

        )

    parts.append(

        "These feature-impact values explain model context; they are not causal proof that any single feature caused the prediction."

    )

    return " ".join(parts)



# ============================================================

# OPTIONAL SHAP

# ============================================================



def _try_shap(model,feature_names,features,top_n):

    """

    Optional genuine SHAP explanation.



    The project does not require SHAP to run.

    If the package/model is unsupported, the engine falls back

    transparently instead of fabricating SHAP values.

    """

    try:

        import shap

    except Exception:

        return {

            "available":False,

            "reason":"SHAP package is not installed."

        }

    try:

        import numpy as np

        vector=np.array([[

            _safe_float(

                _feature_value(features,name,index),

                0.0

            )

            for index,name in enumerate(feature_names)

        ]],dtype=float)

        explainer=shap.TreeExplainer(model)

        shap_values=explainer.shap_values(vector)

        values=shap_values

        if isinstance(values,list):

            values=values[-1]

        values=np.asarray(values)

        if values.ndim==3:

            values=values[0,:,-1]

        elif values.ndim==2:

            values=values[0]

        values=values.flatten()

        rows=[]

        for index,(name,value) in enumerate(

            zip(feature_names,values)

        ):

            feature_value=_safe_float(

                _feature_value(features,name,index),

                0.0

            )

            shap_value=float(value)

            rows.append({

                "feature":str(name),

                "display_name":_display_name(str(name)),

                "value":round(feature_value,6),

                "shap_value":round(shap_value,8),

                "absolute_shap_value":round(

                    abs(shap_value),

                    8

                ),

                "direction":(

                    "toward_phishing"

                    if shap_value>0

                    else "away_from_phishing"

                    if shap_value<0

                    else "neutral"

                )

            })

        rows.sort(

            key=lambda row:row["absolute_shap_value"],

            reverse=True

        )

        return {

            "available":True,

            "method":"TreeSHAP",

            "top_features":rows[:top_n],

            "note":"SHAP values are model-specific local attributions, not proof of real-world causation."

        }

    except Exception as exc:

        return {

            "available":False,

            "reason":f"SHAP explanation unavailable for this model: {type(exc).__name__}"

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

    include_shap=False

):

    """

    Generate a professional model explanation.



    Backward compatible with:

        explain(model,feature_names,features,top_n=10)



    Optional:

        explain(

            model,

            feature_names,

            features,

            top_n=10,

            include_shap=True

        )

    """

    try:

        top_n=max(

            1,

            min(

                int(top_n),

                50

            )

        )

    except (TypeError,ValueError):

        top_n=10

    if model is None:

        return {

            "available":False,

            "reason":"Model is not available.",

            "engine_version":ENGINE_VERSION

        }

    if not feature_names:

        return {

            "available":False,

            "reason":"Feature-name schema is unavailable.",

            "engine_version":ENGINE_VERSION

        }

    importances=_get_importances(model)

    if importances is None:

        return {

            "available":False,

            "reason":"Model does not expose feature_importances_.",

            "model_type":_model_name(model),

            "engine_version":ENGINE_VERSION

        }

    rows=_build_feature_rows(

        model,

        feature_names,

        features

    )

    if not rows:

        return {

            "available":False,

            "reason":"No compatible numeric feature values were available for explanation.",

            "model_type":_model_name(model),

            "engine_version":ENGINE_VERSION

        }

    rows=_normalize_local_impacts(rows)

    rows.sort(

        key=lambda row:row["impact_proxy"],

        reverse=True

    )

    top_features=rows[:top_n]

    global_rows=sorted(

        rows,

        key=lambda row:row["global_importance"],

        reverse=True

    )

    probability=_get_probability(

        model,

        feature_names,

        features

    )

    prediction=_get_prediction(

        model,

        feature_names,

        features

    )

    human_explanations=[

        _feature_explanation(row)

        for row in top_features

    ]

    groups=_group_summary(rows)

    explanation_payload={

        "model":_model_name(model),

        "prediction":prediction,

        "phishing_probability":probability,

        "top_features":top_features

    }

    result={

        "available":True,

        "engine":"Advanced Phishing Model Explainability Engine",

        "engine_version":ENGINE_VERSION,

        "model_type":_model_name(model),

        "method":"global feature importance + transparent local impact proxy",

        "prediction":prediction,

        "phishing_probability":probability,

        "feature_count":len(rows),

        "top_features":top_features,

        "top_global_features":global_rows[:top_n],

        "feature_groups":groups,

        "human_explanations":human_explanations,

        "narrative":_build_narrative(

            top_features,

            probability

        ),

        "explanation_fingerprint":_fingerprint(

            explanation_payload

        ),

        "transparency":{

            "global_importance_source":"model.feature_importances_",

            "local_proxy_formula":"abs(feature_value) * global_feature_importance",

            "causal_explanation":False,

            "model_specific_local_attribution":False,

            "feature_values_observed":True

        },

        "limitations":[

            "Global tree feature importance shows how useful a feature was to the trained model overall; it does not show causation.",

            "The local impact proxy is a transparent heuristic and must not be described as a true SHAP value.",

            "Feature scales can affect the magnitude of the local proxy, so values should be interpreted together with the feature schema.",

            "A high phishing probability is model evidence, not proof that the destination is malicious.",

            "HTTPS or a valid certificate alone does not establish legitimacy."

        ]

    }

    if include_shap:

        result["shap"]=_try_shap(

            model,

            feature_names,

            features,

            top_n

        )

        if result["shap"].get("available"):

            result["transparency"][

                "model_specific_local_attribution"

            ]=True

    else:

        result["shap"]={

            "available":False,

            "reason":"SHAP was not requested."

        }

    return result



# ============================================================

# GLOBAL MODEL EXPLANATION

# ============================================================



def explain_global(

    model,

    feature_names,

    top_n=15

):

    """

    Explain the most important features learned globally by

    the trained tree classifier.

    """

    importances=_get_importances(model)

    if importances is None:

        return {

            "available":False,

            "reason":"Model does not expose feature_importances_."

        }

    try:

        top_n=max(1,min(int(top_n),100))

    except (TypeError,ValueError):

        top_n=15

    rows=[]

    for name,weight in zip(

        feature_names,

        importances

    ):

        rows.append({

            "feature":str(name),

            "display_name":_display_name(str(name)),

            "group":_feature_group(str(name)),

            "importance":round(

                float(weight),

                8

            )

        })

    rows.sort(

        key=lambda row:row["importance"],

        reverse=True

    )

    total=sum(

        row["importance"]

        for row in rows

    )

    for row in rows:

        row["importance_percent"]=round(

            row["importance"]/total*100

            if total

            else 0,

            2

        )

    return {

        "available":True,

        "model_type":_model_name(model),

        "feature_count":len(rows),

        "top_features":rows[:top_n],

        "method":"tree global feature importance",

        "note":"Global importance describes the trained model overall, not a specific URL."

    }



# ============================================================

# XAI HEALTH / CAPABILITY INFORMATION

# ============================================================



def capabilities():

    try:

        import shap

        shap_available=True

    except Exception:

        shap_available=False

    return {

        "engine":"Advanced Phishing Model Explainability Engine",

        "version":ENGINE_VERSION,

        "global_feature_importance":True,

        "local_transparent_proxy":True,

        "feature_grouping":True,

        "human_readable_explanations":True,

        "prediction_probability":True,

        "explanation_fingerprint":True,

        "optional_shap":True,

        "shap_installed":shap_available,

        "fabricated_attributions":False

    }