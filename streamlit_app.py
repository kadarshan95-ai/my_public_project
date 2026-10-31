import streamlit as st


st.set_page_config(
    page_title="Cyber Threat Detection",
    page_icon=":material/security:",
    layout="wide",
)

page = st.navigation(
    [
        st.Page(
            "app_pages/home.py",
            title="Home",
            icon=":material/home:",
            default=True,
        ),
        st.Page(
            "app_pages/evaluation.py",
            title="Model evaluation",
            icon=":material/monitoring:",
        ),
        st.Page(
            "app_pages/predict.py",
            title="Predict a threat",
            icon=":material/search:",
        ),
        st.Page(
            "app_pages/batch_predict.py",
            title="Batch prediction",
            icon=":material/upload_file:",
        ),
        st.Page(
            "app_pages/incidents.py",
            title="Security incidents",
            icon=":material/assignment:",
        ),
    ],
    position="sidebar",
)

page.run()
