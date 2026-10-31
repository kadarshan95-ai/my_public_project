# Security-team alerts

Threats detected by the manual prediction form and CSV batch predictions are saved to `incidents.sqlite3` and shown at `/incidents`. The model evaluation page tests a held-out dataset example and does not send operational alerts. Repeated incidents for the same source and detection flow are grouped for five minutes by default. Change `ALERT_DEDUP_SECONDS` to adjust the window; set it to `0` to disable grouping.

Severity is based on the model's probability for the threat class: Critical at 90% or higher, High at 75% or higher, and Medium below that. If the model does not provide probabilities, confidence is reported as unavailable and severity is Medium.

## Configure delivery

The app records each delivery attempt, including disabled integrations, in the incident database. Set the following environment variables in the process environment or secret manager used to start the app. Do not commit credentials or paste them into source files.

### Email (SMTP with STARTTLS)

- `SMTP_HOST` — SMTP server hostname
- `SMTP_PORT` — SMTP port, default `587`
- `SMTP_USERNAME` and `SMTP_PASSWORD` — optional SMTP authentication
- `ALERT_EMAIL_FROM` — sender address
- `ALERT_EMAIL_TO` — security-team recipient address

### Slack

- `SLACK_WEBHOOK_URL` — Slack incoming webhook URL

### Microsoft Teams

- `TEAMS_WEBHOOK_URL` — Microsoft Teams workflow webhook URL that accepts Adaptive Card messages

### SMS (Twilio)

The app sends SMS through Twilio's HTTPS API using only Python's standard library. Create a Twilio account, obtain an SMS-capable Twilio number, and use your Account SID and Auth Token from the Twilio Console. Trial accounts may only message destination numbers verified in Twilio.

- `TWILIO_ACCOUNT_SID` — Twilio Account SID
- `TWILIO_AUTH_TOKEN` — Twilio Auth Token; keep it secret
- `TWILIO_PHONE_NUMBER` — Twilio sending number in E.164 format, such as `+15551234567`
- `ALERT_SMS_TO` — security-team destination number in E.164 format

For example, set values only in the terminal session that will run the server:

```powershell
$env:SMTP_HOST = "smtp.example.org"
$env:ALERT_EMAIL_FROM = "alerts@example.org"
$env:ALERT_EMAIL_TO = "security@example.org"
$env:SLACK_WEBHOOK_URL = "<Slack webhook URL>"
$env:TEAMS_WEBHOOK_URL = "<Teams workflow webhook URL>"
$env:TWILIO_ACCOUNT_SID = "<Twilio Account SID>"
$env:TWILIO_AUTH_TOKEN = "<Twilio Auth Token>"
$env:TWILIO_PHONE_NUMBER = "+15551234567"
$env:ALERT_SMS_TO = "+15557654321"
.\.venv\Scripts\python.exe .\server.py
```

Only configure the channels you use. When a channel is not configured, its delivery is marked `disabled`; a failed delivery is marked `failed` and logged without including credentials. Never commit credentials or paste them into chat. Confirm Twilio account permissions, destination consent, and applicable SMS rules before enabling messages.

## Incident triage

Open `/incidents` to assign an incident to an investigator or mark it resolved. Each update records the self-reported analyst name, previous and new status, timestamp, and note in the activity history. A resolution note is required to mark an incident resolved. Reopening an incident clears the current resolution fields but preserves the activity history.

Analyst names are not authenticated identities. Use this only as a local/demo workflow; for a team deployment, put the app behind authenticated access and replace the typed name with the logged-in user identity.

## Run the Streamlit interface

Install the project dependencies and start the Streamlit app from the project directory:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\streamlit.exe run .\streamlit_app.py
```

Open the local URL printed by Streamlit (normally `http://localhost:8501`). The original Flask interface remains available separately with `.\.venv\Scripts\python.exe .\server.py`.
