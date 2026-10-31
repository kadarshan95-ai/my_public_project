import os
from pathlib import Path

import numpy as np
import pandas as pd
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
import traceback
import secrets

from app.alerts import (
    IncidentStore,
    SecurityNotifier,
    prediction_confidence,
    prediction_confidences,
    severity_for,
)
from app.config import DATASET_PATH
from app.data_loader import DataLoader
from app.models import (
    Evaluator,
    ModelManager,
    ModelTrainer,
    train_test_split_data,
)
from app.preprocessor import Preprocessor
from app.visualizer import Visualizer


def get_best_model_and_preprocessor():
    loader = DataLoader(DATASET_PATH)
    data = loader.load_data()

    prep = Preprocessor()
    data = prep.clean_data(data)
    data = prep.encode_features(data)

    X = data.drop(columns=["label"])
    y = data["label"]
    X_scaled = prep.scale_features(X, fit=True)
    feature_columns = X.columns.to_list()

    X_train, X_test, y_train, y_test = train_test_split_data(X_scaled, y)

    trainer = ModelTrainer()
    trained_models = trainer.train_models(X_train, y_train)

    evaluator = Evaluator()
    best_model = None
    best_accuracy = 0.0
    best_name = ""

    for name, model in trained_models.items():
        accuracy = evaluator.evaluate(model, X_test, y_test)
        if best_model is None or accuracy >= best_accuracy:
            best_accuracy = accuracy
            best_model = model
            best_name = name

    manager = ModelManager()
    manager.save_model(best_model)

    return loader, prep, best_model, best_name, best_accuracy, data, feature_columns, X_test, y_test

ROOT_DIR = Path(__file__).resolve().parent.parent

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or os.urandom(32)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024


@app.route("/")
def index():
    loader = DataLoader(DATASET_PATH)
    return render_template(
        "index.html",
        dataset_path=DATASET_PATH,
        dataset_available=loader.dataset_exists(),
    )


@app.route("/run")
def run_detection():
    loader, prep, best_model, best_name, best_accuracy, data, feature_columns, X_test, y_test = get_best_model_and_preprocessor()

    vis = Visualizer()
    vis.plot_distribution(data)
    vis.plot_correlation(data)

    sample_prediction = int(best_model.predict(X_test[:1])[0])
    alert_message = "THREAT DETECTED" if sample_prediction == 1 else "System Normal"

    return render_template(
        "results.html",
        best_model_name=best_name,
        best_accuracy=f"{best_accuracy:.4f}",
        sample_prediction=sample_prediction,
        alert_message=alert_message,
        dataset_source=loader.source,
        data_rows=len(data),
        data_columns=data.shape[1],
    )


@app.route("/predict", methods=["GET", "POST"])
def predict():
    prediction = None
    alert_message = None
    confidence = None
    notification = None
    form_data = {
        "src_ip": "10.0.0.1",
        "protocol": "TCP",
        "packet_size": 100,
        "duration": 10,
        "anomaly_score": 0.1,
        "packet_direction": "forward",
    }

    if request.method == "POST":
        try:
            form_data = {
                "src_ip": request.form.get("src_ip", "10.0.0.1"),
                "protocol": request.form.get("protocol", "TCP"),
                "packet_size": float(request.form.get("packet_size", 0)),
                "duration": float(request.form.get("duration", 0)),
                "anomaly_score": float(request.form.get("anomaly_score", 0.0)),
                "packet_direction": request.form.get("packet_direction", "forward"),
            }

            loader, prep, best_model, best_name, best_accuracy, data, feature_columns, X_test, y_test = get_best_model_and_preprocessor()

            sample = {
                "src_ip": [form_data["src_ip"]],
                "protocol": [form_data["protocol"]],
                "packet_size": [form_data["packet_size"]],
                "duration": [form_data["duration"]],
                "anomaly_score": [form_data["anomaly_score"]],
                "packet_direction": [form_data["packet_direction"]],
            }

            user_df = data.drop(columns=["label"]).iloc[:0].copy()
            # create DataFrame with same columns using concat (append removed in pandas)
            user_df = pd.concat([user_df, pd.DataFrame(sample)], ignore_index=True)
            user_df = prep.transform_categorical(user_df)
            user_scaled = prep.scale_features(user_df, fit=False)

            prediction = int(best_model.predict(user_scaled)[0])
            alert_message = "THREAT DETECTED" if prediction == 1 else "System Normal"
            if prediction == 1:
                confidence = prediction_confidence(best_model, user_scaled)
                notification = SecurityNotifier().notify_threat(
                    "manual prediction",
                    confidence,
                    {
                        "src_ip": form_data["src_ip"],
                        "protocol": form_data["protocol"],
                        "packet_size": form_data["packet_size"],
                        "duration": form_data["duration"],
                        "anomaly_score": form_data["anomaly_score"],
                        "packet_direction": form_data["packet_direction"],
                    },
                )
        except Exception:
            tb = traceback.format_exc()
            from app.logger import logger as _logger

            _logger.log("Exception in /predict:\n" + tb)
            prediction = None
            alert_message = "Error during prediction. See logs."

    return render_template(
        "predict.html",
        form_data=form_data,
        prediction=prediction,
        alert_message=alert_message,
        confidence=confidence,
        severity=severity_for(confidence) if prediction == 1 else None,
        notification=notification,
    )


@app.route("/batch-predict", methods=["GET", "POST"])
def batch_predict():
    if request.method == "GET":
        return render_template("batch_predict.html", error=None)

    upload = request.files.get("file")
    if upload is None or not upload.filename:
        return render_template(
            "batch_predict.html", error="Choose a CSV file to upload."
        ), 400
    if Path(upload.filename).suffix.lower() != ".csv":
        return render_template(
            "batch_predict.html", error="The uploaded file must be a .csv file."
        ), 400

    try:
        uploaded_data = pd.read_csv(upload)
    except (pd.errors.EmptyDataError, pd.errors.ParserError, UnicodeDecodeError, ValueError):
        return render_template(
            "batch_predict.html",
            error="The file could not be read as a valid CSV. Check its format and try again.",
        ), 400

    if uploaded_data.empty:
        return render_template(
            "batch_predict.html", error="The CSV must contain at least one data row."
        ), 400

    (
        _loader,
        prep,
        best_model,
        _best_name,
        _best_accuracy,
        _data,
        feature_columns,
        _X_test,
        _y_test,
    ) = get_best_model_and_preprocessor()

    missing_columns = [column for column in feature_columns if column not in uploaded_data]
    if missing_columns:
        return render_template(
            "batch_predict.html",
            error=(
                "Missing required columns: "
                + ", ".join(missing_columns)
                + ". Download the CSV template for the expected format."
            ),
        ), 400

    features = uploaded_data.loc[:, feature_columns].copy()
    numeric_columns = [
        column for column in feature_columns if column not in prep.categorical_columns
    ]
    for column in numeric_columns:
        features[column] = pd.to_numeric(features[column], errors="coerce")

    if features.isna().any().any():
        return render_template(
            "batch_predict.html",
            error="The CSV contains blank or invalid values in required feature columns.",
        ), 400

    if numeric_columns and not np.isfinite(features[numeric_columns].to_numpy()).all():
        return render_template(
            "batch_predict.html",
            error="Numeric feature values must be finite numbers.",
        ), 400

    transformed_features = prep.transform_categorical(features)
    scaled_features = prep.scale_features(transformed_features, fit=False)
    predictions = best_model.predict(scaled_features).astype(int)
    confidences = prediction_confidences(best_model, scaled_features)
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

    threat_count = int((predictions == 1).sum())
    notifications = []
    notifier = SecurityNotifier()
    for index in np.flatnonzero(predictions == 1):
        row_details = uploaded_data.iloc[int(index)].to_dict()
        notifications.append(
            notifier.notify_threat(
                "batch prediction",
                confidences[int(index)],
                row_details,
            )
        )
    return render_template(
        "batch_results.html",
        columns=results.columns.to_list(),
        preview_rows=results.head(100).fillna("").astype(str).to_dict(orient="records"),
        total_rows=len(results),
        threat_count=threat_count,
        normal_count=len(results) - threat_count,
        csv_content=results.to_csv(index=False),
        notifications=notifications,
        severity_counts={
            severity: severities.count(severity)
            for severity in ("critical", "high", "medium")
        },
    )


@app.errorhandler(RequestEntityTooLarge)
def handle_large_upload(_error):
    return render_template(
        "batch_predict.html",
        error="The uploaded CSV is larger than the 10 MB limit.",
    ), 413


@app.route("/files/<path:filename>")
def serve_file(filename):
    return send_from_directory(str(ROOT_DIR), filename)


@app.route("/dashboard")
def dashboard():
    loader, prep, best_model, best_name, best_accuracy, data, feature_columns, X_test, y_test = get_best_model_and_preprocessor()

    # Predictions and probabilities
    try:
        probs = None
        if hasattr(best_model, "predict_proba"):
            probs = best_model.predict_proba(X_test)[:, 1]
        elif hasattr(best_model, "decision_function"):
            df = best_model.decision_function(X_test)
            # map to 0-1 via logistic
            import numpy as _np

            probs = 1 / (1 + _np.exp(-df))
        else:
            probs = [float(p) for p in best_model.predict(X_test)]

        avg_prob = float(sum(probs) / len(probs))
        indexed = list(enumerate(probs))
        indexed.sort(key=lambda x: x[1], reverse=True)
        top_probs = [(p, i) for i, p in indexed[:6]]
    except Exception:
        avg_prob = 0.0
        top_probs = []

    # Confusion matrix and feature importance plots
    vis = Visualizer()
    y_pred = best_model.predict(X_test)
    vis.plot_confusion_matrix(y_test, y_pred, filename="confusion_matrix.png")

    # feature importance
    fi = None
    if hasattr(best_model, "feature_importances_"):
        fi = best_model.feature_importances_
    elif hasattr(best_model, "coef_"):
        fi = best_model.coef_
    if fi is not None:
        vis.plot_feature_importance(feature_columns, fi, filename="feature_importance.png")

    # recent logs
    try:
        with open('threat_logs.txt', 'r', encoding='utf-8') as f:
            lines = f.read().strip().splitlines()
            recent = '\n'.join(lines[-12:][::-1])
    except Exception:
        recent = 'No logs available.'

    return render_template(
        "dashboard.html",
        avg_prob=round(avg_prob, 4),
        top_probs=top_probs,
        recent_logs=recent,
    )


@app.route("/incidents")
def incidents():
    recent_incidents = IncidentStore().get_recent_incidents()
    csrf_token = session.setdefault(
        "incident_csrf_token", secrets.token_urlsafe(32)
    )
    return render_template(
        "incidents.html", incidents=recent_incidents, csrf_token=csrf_token
    )


@app.route("/incidents/<int:incident_id>/status", methods=["POST"])
def update_incident_status(incident_id: int):
    expected_token = session.get("incident_csrf_token", "")
    submitted_token = request.form.get("csrf_token", "")
    if not expected_token or not secrets.compare_digest(
        expected_token, submitted_token
    ):
        abort(400, description="Invalid form token. Refresh the incidents page.")

    status = request.form.get("status", "")
    analyst = request.form.get("analyst", "")
    resolution_note = request.form.get("resolution_note", "")
    try:
        updated = IncidentStore().update_incident_status(
            incident_id, status, analyst, resolution_note
        )
    except ValueError as error:
        flash(str(error), "error")
        return redirect(url_for("incidents"))

    if not updated:
        abort(404)
    flash(f"Incident #{incident_id} updated.", "success")
    return redirect(url_for("incidents"))
