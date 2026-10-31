import streamlit as st

from app.visualizer import Visualizer
from app.streamlit_shared import load_model_bundle


st.title("Model evaluation")
st.write(
    "Train candidate models and compare them against a held-out portion of the dataset. "
    "This evaluates examples; it is not live network monitoring."
)

if st.button("Train and evaluate models", type="primary"):
    try:
        (
            loader,
            _prep,
            best_model,
            best_name,
            best_accuracy,
            data,
            _feature_columns,
            X_test,
            y_test,
        ) = load_model_bundle()
        predictions = best_model.predict(X_test)
        visualizer = Visualizer()
        visualizer.plot_distribution(data)
        visualizer.plot_correlation(data)
        visualizer.plot_confusion_matrix(
            y_test, predictions, filename="confusion_matrix.png"
        )

        st.success(f"Best model: {best_name} — accuracy {best_accuracy:.1%}")
        st.caption(
            f"Dataset source: {loader.source}; "
            f"{len(data)} rows and {data.shape[1]} columns."
        )
        chart_left, chart_right = st.columns(2)
        chart_left.image(
            "threat_distribution.png",
            caption="Threat distribution in the dataset",
            alt="Threat class distribution chart",
        )
        chart_right.image(
            "confusion_matrix.png",
            caption="Confusion matrix for the held-out test data",
            alt="Confusion matrix comparing predicted and actual labels",
        )
        st.image(
            "threat_correlation.png",
            caption="Feature correlation",
            alt="Correlation heatmap for dataset features",
        )
    except (OSError, ValueError, KeyError) as error:
        st.error(str(error), title="Model evaluation failed")
