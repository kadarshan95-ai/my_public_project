import streamlit as st

from app.streamlit_shared import get_incident_store


st.title("Security incident management")
st.warning(
    "Analyst names are self-reported and are not authenticated identities. "
    "Use authenticated access before relying on this for team accountability.",
    title="Identity is not verified",
)

incidents = get_incident_store().get_recent_incidents()
if not incidents:
    st.info("No incidents have been recorded yet.")
else:
    filter_columns = st.columns(2)
    selected_status = filter_columns[0].selectbox(
        "Filter by status",
        ["All", "Open", "Investigating", "Resolved"],
    )
    selected_severity = filter_columns[1].selectbox(
        "Filter by severity",
        ["All", "Critical", "High", "Medium"],
    )
    visible_incidents = [
        incident
        for incident in incidents
        if (
            selected_status == "All"
            or incident["status"] == selected_status.lower()
        )
        and (
            selected_severity == "All"
            or incident["severity"] == selected_severity.lower()
        )
    ]

    st.caption(f"Showing {len(visible_incidents)} of {len(incidents)} incidents.")
    store = get_incident_store()
    for incident in visible_incidents:
        heading = (
            f"#{incident['id']} · {incident['severity'].upper()} · "
            f"{incident['status'].title()} · "
            f"{incident['details'].get('src_ip', 'Unknown source')}"
        )
        with st.expander(heading):
            details_column, action_column = st.columns([1, 1])
            with details_column:
                st.write(f"**Source:** {incident['source']}")
                st.write(f"**Created:** {incident['created_at']}")
                st.write(f"**Last seen:** {incident['last_seen_at']}")
                st.write(f"**Occurrences:** {incident['occurrence_count']}")
                confidence = incident["confidence"]
                st.write(
                    "**Model confidence:** "
                    + (f"{confidence:.1%}" if confidence is not None else "Unavailable")
                )
                st.write(
                    "**Notification delivery:** "
                    + (incident["delivery_summary"] or "No delivery attempts")
                )
                if incident["assigned_to"]:
                    st.write(f"**Investigating:** {incident['assigned_to']}")
                if incident["resolved_by"]:
                    st.write(f"**Resolved by:** {incident['resolved_by']}")
                    st.write(f"**Resolved at:** {incident['resolved_at']}")
                    st.write(f"**Resolution:** {incident['resolution_note']}")
                st.json(incident["details"])

            with action_column:
                with st.form(f"incident_update_{incident['id']}"):
                    analyst = st.text_input(
                        "Analyst name",
                        value=incident["assigned_to"] or incident["resolved_by"] or "",
                        max_chars=80,
                    )
                    status_options = ["open", "investigating", "resolved"]
                    status = st.selectbox(
                        "Status",
                        status_options,
                        index=status_options.index(incident["status"]),
                        format_func=str.title,
                    )
                    resolution_note = st.text_area(
                        "Resolution or update note",
                        value=incident["resolution_note"] or "",
                        max_chars=2000,
                        help="A note is required when resolving an incident.",
                    )
                    submitted = st.form_submit_button(
                        "Save incident update", type="primary"
                    )
                if submitted:
                    try:
                        if store.update_incident_status(
                            incident["id"], status, analyst, resolution_note
                        ):
                            st.success(f"Incident #{incident['id']} updated.")
                            st.rerun()
                        st.error("Incident not found.")
                    except ValueError as error:
                        st.error(str(error))

            st.markdown("**Activity history**")
            if incident["activity"]:
                for activity in incident["activity"]:
                    st.write(
                        f"{activity['created_at']} — {activity['action'].title()} by "
                        f"**{activity['actor']}** "
                        f"({activity['previous_status'].title()} → "
                        f"{activity['new_status'].title()})"
                    )
                    if activity["note"]:
                        st.caption(activity["note"])
            else:
                st.caption("No triage updates recorded.")
