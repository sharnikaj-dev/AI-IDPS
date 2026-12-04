"""
Online threat detection module.

Loads models/model.pkl and models/preprocessor.pkl lazily, then predicts the
traffic class and the Random Forest vote-fraction confidence.
"""

import os
import sys
import threading

import joblib
import numpy as np
import pandas as pd

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from ml.preprocess import transform_features

MODEL_PATH = os.path.join(ROOT_DIR, "models", "model.pkl")
PREP_PATH = os.path.join(ROOT_DIR, "models", "preprocessor.pkl")

_bundle = None
_prep = None
_lock = threading.Lock()


def _validate_bundle(bundle):
    if not isinstance(bundle, dict):
        raise ValueError("model.pkl must contain a dictionary bundle")
    for key in ("model", "labels", "feature_names"):
        if key not in bundle:
            raise ValueError(f"model.pkl is missing required key: {key}")
    labels = list(bundle["labels"])
    if len(labels) < 2 or len(set(labels)) != len(labels):
        raise ValueError("model.pkl labels must be unique and contain at least two classes")
    if not hasattr(bundle["model"], "predict_proba"):
        raise ValueError("stored model does not support predict_proba")
    return bundle


def _validate_preprocessor(prep):
    if not isinstance(prep, dict):
        raise ValueError("preprocessor.pkl must contain a dictionary bundle")
    for key in ("mappings", "scaler", "columns"):
        if key not in prep:
            raise ValueError(f"preprocessor.pkl is missing required key: {key}")
    if not list(prep["columns"]):
        raise ValueError("preprocessor.pkl contains no feature columns")
    return prep


def _load_artifacts():
    """Lazy-load and validate the trained Random Forest model and preprocessor."""
    global _bundle, _prep
    if _bundle is None or _prep is None:
        with _lock:
            if _bundle is None or _prep is None:
                if not os.path.exists(MODEL_PATH) or not os.path.exists(PREP_PATH):
                    raise FileNotFoundError(
                        "Trained model artifacts not found. Run 'python ml/train.py' first."
                    )
                bundle = _validate_bundle(joblib.load(MODEL_PATH))
                prep = _validate_preprocessor(joblib.load(PREP_PATH))
                _bundle, _prep = bundle, prep
    return _bundle, _prep


def reload_artifacts():
    """Discard the cache and reload artifacts (used after retraining)."""
    global _bundle, _prep
    with _lock:
        _bundle = None
        _prep = None
    return _load_artifacts()


def artifact_status():
    """Return a JSON-safe health description of the ML artifacts."""
    status = {
        "model_available": os.path.exists(MODEL_PATH),
        "preprocessor_available": os.path.exists(PREP_PATH),
        "loaded": _bundle is not None and _prep is not None,
        "model_path": os.path.relpath(MODEL_PATH, ROOT_DIR).replace("\\", "/"),
        "error": None,
    }
    if status["model_available"] and status["preprocessor_available"]:
        try:
            bundle, _ = _load_artifacts()
            status["labels"] = [str(label) for label in bundle["labels"]]
            status["loaded"] = True
        except Exception as exc:  # noqa: BLE001 - health endpoint must not raise
            status["error"] = str(exc)
    else:
        status["error"] = "Run 'python ml/train.py' to create model artifacts."
    return status


def predict(record):
    """
    Predict threat class and confidence (Random Forest mean vote fraction).

    Returns: (label: str, confidence: float in [0.0, 1.0])
    """
    bundle, prep = _load_artifacts()
    model = bundle["model"]
    labels = [str(label) for label in bundle["labels"]]

    if isinstance(record, pd.Series):
        record_dict = record.to_dict()
    else:
        record_dict = dict(record)

    missing = [column for column in prep["columns"] if column not in record_dict]
    if missing:
        raise ValueError(f"Traffic record is missing features: {', '.join(missing)}")

    row_df = pd.DataFrame([record_dict])[list(prep["columns"])]
    x = transform_features(row_df, prep)

    proba = np.asarray(model.predict_proba(x)[0], dtype=float)
    if proba.size != len(labels):
        raise ValueError("Model output classes do not match stored label mapping")
    best_idx = int(np.argmax(proba))
    return labels[best_idx], float(proba[best_idx])
