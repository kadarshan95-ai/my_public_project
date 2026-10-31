import pandas as pd
import streamlit as st

from app.alerts import (
    SecurityNotifier,
    prediction_confidence,
    severity_for,
)
from app.streamlit_shared import load_model_bundle


st.title("Predict a network event")
st.write(
    "Enter event features for a model prediction. Detected threats are saved "
    "to the incident dashboard and sent through configured alert channels."
)

with st.form("single_prediction"):
    src_ip = st.text_input("Source IP", value="10.0.0.1")
    protocol = st.selectbox("Protocol", ["TCP", "UDP", "ICMP"])
    packet_size = st.number_input("Packet size", min_value=0, value=100, step=1)
    duration = st.number_input("Duration", min_value=0.0, value=10.0)
    anomaly_score = st.slider("Anomaly score", min_value=0.0, max_value=1.0, value=0.1)
    packet_direction = st.selectbox("Packet direction", ["forward", "backward"])
    submitted = st.form_submit_button("Analyze event", type="primary")

if submitted:
    try:
        (
            _loader,
            prep,
            model,
            _model_name,
            _accuracy,
            data,
            _feature_columns,
            _X_test,
            _y_test,
        ) = load_model_bundle()
        sample = pd.DataFrame(
            [
                {
                    "src_ip": src_ip,
                    "protocol": protocol,
                    "packet_size": packet_size,
                    "duration": duration,
                    "anomaly_score": anomaly_score,
                    "packet_direction": packet_direction,
                }
            ]
        )
        sample = sample.reindex(columns=data.drop(columns=["label"]).columns)
        transformed = prep.transform_categorical(sample)
        scaled = prep.scale_features(transformed, fit=False)
        prediction = int(model.predict(scaled)[0])

        if prediction == 1:
            confidence = prediction_confidence(model, scaled)
            severity = severity_for(confidence)
            notification = SecurityNotifier().notify_threat(
                "manual prediction",
                confidence,
                {
                    "src_ip": src_ip,
                    "protocol": protocol,
                    "packet_size": packet_size,
                    "duration": duration,
                    "anomaly_score": anomaly_score,
                    "packet_direction": packet_direction,
                },
            )
            st.error(
                f"Threat detected — {severity.upper()}",
                title=f"Incident #{notification['incident_id']}",
            )
            if confidence is None:
                st.metric("Model confidence", "Unavailable")
            else:
                st.metric("Model confidence", f"{confidence:.1%}")
            if notification["deduplicated"]:
                st.info("Repeated event grouped; external notification was suppressed.")
            for delivery in notification["deliveries"]:
                st.write(
                    f"**{delivery['channel'].title()}:** "
                    f"{delivery['status']} — {delivery['detail']}"
                )
            st.page_link("app_pages/incidents.py", label="Open incident dashboard")
        else:
            st.success("System normal")
    except (OSError, ValueError, KeyError) as error:
        st.error(str(error), title="Prediction failed")
