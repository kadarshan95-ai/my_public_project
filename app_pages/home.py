import streamlit as st

from app.config import DATASET_PATH
from app.data_loader import DataLoader
from app.streamlit_shared import get_incident_store


st.title("Cyber threat detection")
st.write(
    "Detect suspicious network activity, notify the security team, "
    "and manage investigations from one workspace."
)

loader = DataLoader(DATASET_PATH)
incidents = get_incident_store().get_recent_incidents(limit=10000)
open_count = sum(incident["status"] == "open" for incident in incidents)
investigating_count = sum(
    incident["status"] == "investigating" for incident in incidents
)
resolved_count = sum(incident["status"] == "resolved" for incident in incidents)

col1, col2, col3, col4 = st.columns(4)
col1.metric("Dataset", "Available" if loader.dataset_exists() else "Generated")
col2.metric("Open incidents", open_count)
col3.metric("Investigating", investigating_count)
col4.metric("Resolved", resolved_count)

if not loader.dataset_exists():
    st.info("A sample dataset will be generated when you first run a prediction.")

st.subheader("Start here")
st.page_link("app_pages/evaluation.py", label="Evaluate detection models")
st.page_link("app_pages/predict.py", label="Predict a network event")
st.page_link("app_pages/batch_predict.py", label="Analyze a CSV file")
st.page_link("app_pages/incidents.py", label="Review and triage incidents")

st.caption(
    "The prediction model analyzes supplied records; it does not capture live "
    "network traffic. Analyst names are self-reported, not authenticated accounts."
)
