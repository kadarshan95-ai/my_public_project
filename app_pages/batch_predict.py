import pandas as pd
import streamlit as st

from app.streamlit_shared import load_model_bundle, predict_uploaded_data


st.title("Batch prediction")
st.write(
    "Upload a CSV with the network feature columns. Threats found in the file "
    "will be saved as incidents and sent to configured alert channels."
)

upload = st.file_uploader(
    "Choose a CSV file",
    type=["csv"],
    max_upload_size=10,
    help="Maximum file size: 10 MB.",
)

if upload is not None:
    try:
        uploaded_data = pd.read_csv(upload)
        if uploaded_data.empty:
            raise ValueError("The CSV must contain at least one data row.")
        (
            _loader,
            prep,
            model,
            _model_name,
            _accuracy,
            _data,
            feature_columns,
            _X_test,
            _y_test,
        ) = load_model_bundle()
        results, notifications = predict_uploaded_data(
            uploaded_data, prep, model, feature_columns
        )
        threat_count = int((results["prediction"] == 1).sum())
        critical_count = int((results["severity"] == "critical").sum())
        high_count = int((results["severity"] == "high").sum())
        medium_count = int((results["severity"] == "medium").sum())

        metric_columns = st.columns(4)
        metric_columns[0].metric("Records", len(results))
        metric_columns[1].metric("Threats", threat_count)
        metric_columns[2].metric("Critical / high", critical_count + high_count)
        metric_columns[3].metric("Normal", len(results) - threat_count)
        st.caption(
            f"Threat severity: {critical_count} critical, {high_count} high, "
            f"{medium_count} medium."
        )
        st.dataframe(results.head(500), hide_index=True)
        st.download_button(
            "Download all predictions",
            data=results.to_csv(index=False).encode("utf-8"),
            file_name="threat_predictions.csv",
            mime="text/csv",
        )
        if threat_count:
            st.success(
                f"Created or updated {len(notifications)} threat incident event(s)."
            )
            st.page_link("app_pages/incidents.py", label="Review incidents")
    except (
        OSError,
        ValueError,
        KeyError,
        pd.errors.EmptyDataError,
        pd.errors.ParserError,
        UnicodeDecodeError,
    ) as error:
        st.error(str(error), title="CSV prediction failed")
