# Cyber threat detection

A machine-learning project for analyzing network-event records, flagging possible
threats, notifying a security team through configured channels, and tracking
incident investigation and resolution.

## Features

- Streamlit interface for single-event predictions and CSV batch analysis
- Model evaluation on a held-out dataset split
- Severity and model-confidence reporting
- Threat incident history with Open, Investigating, and Resolved statuses
- Analyst attribution, resolution notes, timestamps, and activity history
- Optional email, Slack, Microsoft Teams, and Twilio SMS notifications
- Original Flask interface remains available

## Run locally

Use Python 3.10 or later. From the project directory in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\streamlit.exe run .\streamlit_app.py --server.address 127.0.0.1
```

Open the local URL printed by Streamlit, normally
`http://localhost:8501`.

The original Flask interface can be started separately:

```powershell
.\.venv\Scripts\python.exe .\server.py
```

## Configure notifications

Configure only the channels you use through environment variables or a secret
manager. Do not commit provider credentials.

- Email: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`,
  `ALERT_EMAIL_FROM`, and `ALERT_EMAIL_TO`
- Slack: `SLACK_WEBHOOK_URL`
- Microsoft Teams: `TEAMS_WEBHOOK_URL`
- Twilio SMS: `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`,
  `TWILIO_PHONE_NUMBER`, and `ALERT_SMS_TO`

See [NOTIFICATIONS.md](NOTIFICATIONS.md) for channel setup and incident triage
details. Notifications are sent for threats from manual and CSV predictions;
the model-evaluation page does not send operational alerts.

## Data and limitations

`cyber_data.csv` is included as the project's sample dataset. The model analyzes
the supplied records; this application does not capture or monitor live
network traffic. Model predictions are not a substitute for professional
security investigation.

Incident records are stored locally in `incidents.sqlite3`, which is excluded
from Git. Analyst names entered in the dashboard are self-reported, not
authenticated identities. Keep the application local or deploy it behind
authenticated access; do not expose the demo server directly to the internet.
