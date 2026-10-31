from functools import lru_cache

import numpy as np
import pandas as pd
import streamlit as st

from app.alerts import (
    IncidentStore,
    SecurityNotifier,
    prediction_confidences,
    severity_for,
)
from app.server import get_best_model_and_preprocessor


@st.cache_resource(show_spinner="Training and evaluating detection models...")
def load_model_bundle():
    return get_best_model_and_preprocessor()


@lru_cache(maxsize=1)
def get_incident_store() -> IncidentStore:
    return IncidentStore()


def predict_uploaded_data(
    uploaded_data: pd.DataFrame,
    prep,
    model,
    feature_columns: list[str],
) -> tuple[pd.DataFrame, list[dict]]:
    missing_columns = [
        column for column in feature_columns if column not in uploaded_data.columns
    ]
    if missing_columns:
        raise ValueError(f"Missing required columns: {', '.join(missing_columns)}.")
    if uploaded_data.empty:
        raise ValueError("The CSV must contain at least one data row.")

    features = uploaded_data.loc[:, feature_columns].copy()
    numeric_columns = [
        column for column in feature_columns if column not in prep.categorical_columns
    ]
    for column in numeric_columns:
        features[column] = pd.to_numeric(features[column], errors="coerce")
    if features.isna().any().any():
        raise ValueError("Required feature columns contain blank or invalid values.")
    if numeric_columns and not np.isfinite(features[numeric_columns].to_numpy()).all():
        raise ValueError("Numeric feature values must be finite numbers.")

    transformed = prep.transform_categorical(features)
    scaled = prep.scale_features(transformed, fit=False)
    predictions = model.predict(scaled).astype(int)
    confidences = prediction_confidences(model, scaled)
    severities = [
        severity_for(confidence) if prediction == 1 else "normal"
        for prediction, confidence in zip(predictions, confidences)
    ]

    results = uploaded_data.copy()
    results["prediction"] = predictions
    results["confidence"] = [
        round(confidence, 4) if confidence is not None else ""
        for confidence in confidences
    ]
    results["severity"] = severities
    results["prediction_result"] = [
        "THREAT DETECTED" if prediction == 1 else "System Normal"
        for prediction in predictions
    ]

    notifier = SecurityNotifier()
    notifications = []
    for index in np.flatnonzero(predictions == 1):
        notifications.append(
            notifier.notify_threat(
                "batch prediction",
                confidences[int(index)],
                uploaded_data.iloc[int(index)].to_dict(),
            )
        )
    return results, notifications
