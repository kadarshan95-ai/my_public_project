import base64
import json
import os
import re
import smtplib
import sqlite3
import ssl
import urllib.error
import urllib.request
from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from app.logger import logger


DATABASE_PATH = Path(__file__).resolve().parent.parent / "incidents.sqlite3"


def prediction_confidences(model, features) -> list[float | None]:
    if not hasattr(model, "predict_proba"):
        return [None] * len(features)

    classes = list(model.classes_)
    if 1 not in classes:
        return [0.0] * len(features)
    class_index = classes.index(1)
    return [
        float(probabilities[class_index])
        for probabilities in model.predict_proba(features)
    ]


def prediction_confidence(model, features) -> float | None:
    return prediction_confidences(model, features)[0]


def severity_for(confidence: float | None) -> str:
    if confidence is None:
        return "medium"
    if confidence >= 0.9:
        return "critical"
    if confidence >= 0.75:
        return "high"
    return "medium"


class IncidentStore:
    def __init__(self, database_path: Path = DATABASE_PATH):
        self.database_path = database_path
        self._initialize()

    def _connect(self):
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self):
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS incidents (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        fingerprint TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        last_seen_at TEXT NOT NULL,
                        source TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        confidence REAL,
                        status TEXT NOT NULL DEFAULT 'open',
                        occurrence_count INTEGER NOT NULL DEFAULT 1,
                        details_json TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS incidents_created_at_idx ON incidents(created_at)"
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS notification_deliveries (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        incident_id INTEGER NOT NULL REFERENCES incidents(id),
                        channel TEXT NOT NULL,
                        status TEXT NOT NULL,
                        detail TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS incident_activity (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        incident_id INTEGER NOT NULL REFERENCES incidents(id),
                        actor TEXT NOT NULL,
                        action TEXT NOT NULL,
                        previous_status TEXT NOT NULL,
                        new_status TEXT NOT NULL,
                        note TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                incident_columns = {
                    row["name"]
                    for row in connection.execute("PRAGMA table_info(incidents)")
                }
                for column, definition in (
                    ("assigned_to", "TEXT"),
                    ("resolved_by", "TEXT"),
                    ("resolution_note", "TEXT"),
                    ("resolved_at", "TEXT"),
                    ("updated_at", "TEXT"),
                ):
                    if column not in incident_columns:
                        connection.execute(
                            f"ALTER TABLE incidents ADD COLUMN {column} {definition}"
                        )

    def record_incident(
        self,
        source: str,
        severity: str,
        confidence: float | None,
        details: dict[str, Any],
        deduplication_seconds: int,
    ) -> tuple[int, bool]:
        source_ip = str(details.get("src_ip", "unknown"))
        fingerprint = f"{source}:{source_ip}"
        now = datetime.now(timezone.utc)
        cutoff = (now - timedelta(seconds=deduplication_seconds)).isoformat()
        timestamp = now.isoformat()

        with closing(self._connect()) as connection:
            with connection:
                existing = connection.execute(
                    """
                    SELECT id FROM incidents
                    WHERE fingerprint = ? AND status != 'resolved' AND last_seen_at >= ?
                    ORDER BY last_seen_at DESC LIMIT 1
                    """,
                    (fingerprint, cutoff),
                ).fetchone()
                if existing:
                    connection.execute(
                        """
                        UPDATE incidents
                        SET last_seen_at = ?, occurrence_count = occurrence_count + 1,
                            severity = ?, confidence = ?, details_json = ?
                        WHERE id = ?
                        """,
                        (
                            timestamp,
                            severity,
                            confidence,
                            json.dumps(details, default=str),
                            existing["id"],
                        ),
                    )
                    return int(existing["id"]), False

                cursor = connection.execute(
                    """
                    INSERT INTO incidents (
                        fingerprint, created_at, last_seen_at, source, severity,
                        confidence, details_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fingerprint,
                        timestamp,
                        timestamp,
                        source,
                        severity,
                        confidence,
                        json.dumps(details, default=str),
                    ),
                )
                return int(cursor.lastrowid), True

    def record_delivery(
        self, incident_id: int, channel: str, status: str, detail: str
    ):
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO notification_deliveries
                        (incident_id, channel, status, detail, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        incident_id,
                        channel,
                        status,
                        detail,
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )

    def get_recent_incidents(self, limit: int = 100) -> list[dict[str, Any]]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT i.*, GROUP_CONCAT(d.channel || ':' || d.status, ', ') AS delivery_summary
                FROM incidents AS i
                LEFT JOIN notification_deliveries AS d ON d.incident_id = i.id
                GROUP BY i.id
                ORDER BY i.last_seen_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            activities = connection.execute(
                """
                SELECT a.*
                FROM incident_activity AS a
                JOIN incidents AS i ON i.id = a.incident_id
                ORDER BY a.created_at DESC
                """
            ).fetchall()
        incidents = []
        activity_by_incident: dict[int, list[dict[str, Any]]] = {}
        for activity in activities:
            activity_by_incident.setdefault(activity["incident_id"], []).append(
                dict(activity)
            )
        for row in rows:
            incident = dict(row)
            incident["details"] = json.loads(incident.pop("details_json"))
            incident["activity"] = activity_by_incident.get(incident["id"], [])
            incidents.append(incident)
        return incidents

    def update_incident_status(
        self,
        incident_id: int,
        status: str,
        actor: str,
        resolution_note: str = "",
    ) -> bool:
        if status not in {"open", "investigating", "resolved"}:
            raise ValueError("Choose Open, Investigating, or Resolved.")
        actor = actor.strip()
        resolution_note = resolution_note.strip()
        if not actor or len(actor) > 80:
            raise ValueError("Enter an analyst name (up to 80 characters).")
        if status == "resolved" and not resolution_note:
            raise ValueError("A resolution note is required to resolve an incident.")
        if len(resolution_note) > 2000:
            raise ValueError("The note must be 2000 characters or fewer.")

        timestamp = datetime.now(timezone.utc).isoformat()
        with closing(self._connect()) as connection:
            with connection:
                incident = connection.execute(
                    "SELECT status FROM incidents WHERE id = ?", (incident_id,)
                ).fetchone()
                if incident is None:
                    return False

                previous_status = incident["status"]
                assigned_to = actor if status == "investigating" else None
                resolved_by = actor if status == "resolved" else None
                resolved_at = timestamp if status == "resolved" else None
                stored_resolution_note = resolution_note if status == "resolved" else None
                connection.execute(
                    """
                    UPDATE incidents
                    SET status = ?, assigned_to = ?, resolved_by = ?,
                        resolution_note = ?, resolved_at = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        status,
                        assigned_to,
                        resolved_by,
                        stored_resolution_note,
                        resolved_at,
                        timestamp,
                        incident_id,
                    ),
                )
                if status == "investigating":
                    action = "assigned"
                    note = resolution_note
                elif status == "resolved":
                    action = "resolved"
                    note = resolution_note
                else:
                    action = "reopened" if previous_status == "resolved" else "updated"
                    note = resolution_note
                connection.execute(
                    """
                    INSERT INTO incident_activity (
                        incident_id, actor, action, previous_status,
                        new_status, note, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        incident_id,
                        actor,
                        action,
                        previous_status,
                        status,
                        note,
                        timestamp,
                    ),
                )
        return True


class SecurityNotifier:
    def __init__(self, store: IncidentStore | None = None):
        self.store = store or IncidentStore()

    def notify_threat(
        self,
        source: str,
        confidence: float | None,
        details: dict[str, Any],
    ) -> dict[str, Any]:
        severity = severity_for(confidence)
        deduplication_seconds = max(
            0, int(os.environ.get("ALERT_DEDUP_SECONDS", "300"))
        )
        incident_id, should_notify = self.store.record_incident(
            source, severity, confidence, details, deduplication_seconds
        )
        delivery_results = []

        if should_notify:
            message = self._format_message(
                incident_id, source, severity, confidence, details
            )
            for channel, sender in (
                ("email", self._send_email),
                ("slack", self._send_webhook),
                ("teams", self._send_webhook),
                ("sms", self._send_sms),
            ):
                if channel == "email":
                    result = sender(message)
                elif channel == "sms":
                    result = sender(message)
                else:
                    result = sender(
                        os.environ.get(f"{channel.upper()}_WEBHOOK_URL", ""),
                        channel,
                        message,
                    )
                status, detail = result
                self.store.record_delivery(incident_id, channel, status, detail)
                delivery_results.append(
                    {"channel": channel, "status": status, "detail": detail}
                )
        else:
            detail = "Repeated event recorded; external notification suppressed."
            self.store.record_delivery(
                incident_id, "dashboard", "deduplicated", detail
            )
            delivery_results.append(
                {
                    "channel": "dashboard",
                    "status": "deduplicated",
                    "detail": detail,
                }
            )

        return {
            "incident_id": incident_id,
            "severity": severity,
            "confidence": confidence,
            "deliveries": delivery_results,
            "deduplicated": not should_notify,
        }

    @staticmethod
    def _format_message(
        incident_id: int,
        source: str,
        severity: str,
        confidence: float | None,
        details: dict[str, Any],
    ) -> str:
        confidence_text = (
            f"{confidence:.1%}" if confidence is not None else "unavailable"
        )
        detail_text = "\n".join(f"{key}: {value}" for key, value in details.items())
        return (
            f"CYBER THREAT DETECTED - {severity.upper()}\n"
            f"Incident: #{incident_id}\n"
            f"Source: {source}\n"
            f"Model confidence: {confidence_text}\n"
            f"{detail_text}"
        )

    @staticmethod
    def _send_email(message: str) -> tuple[str, str]:
        host = os.environ.get("SMTP_HOST")
        recipient = os.environ.get("ALERT_EMAIL_TO")
        sender = os.environ.get("ALERT_EMAIL_FROM")
        if not host or not recipient or not sender:
            return "disabled", "Configure SMTP_HOST, ALERT_EMAIL_TO, and ALERT_EMAIL_FROM."

        try:
            email = EmailMessage()
            email["Subject"] = "Cyber threat detected"
            email["From"] = sender
            email["To"] = recipient
            email.set_content(message)
            port = int(os.environ.get("SMTP_PORT", "587"))
            username = os.environ.get("SMTP_USERNAME")
            password = os.environ.get("SMTP_PASSWORD")
            with smtplib.SMTP(host, port, timeout=10) as smtp:
                smtp.starttls(context=ssl.create_default_context())
                if username and password:
                    smtp.login(username, password)
                smtp.send_message(email)
            return "sent", "Email delivered."
        except (OSError, ValueError, smtplib.SMTPException) as error:
            logger.log(f"Email alert delivery failed ({type(error).__name__}).")
            return "failed", f"SMTP delivery failed ({type(error).__name__})."

    @staticmethod
    def _send_webhook(
        webhook_url: str, channel: str, message: str
    ) -> tuple[str, str]:
        if not webhook_url:
            return "disabled", f"Configure {channel.upper()}_WEBHOOK_URL."

        if channel == "teams":
            payload = {
                "type": "message",
                "attachments": [
                    {
                        "contentType": "application/vnd.microsoft.card.adaptive",
                        "content": {
                            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                            "type": "AdaptiveCard",
                            "version": "1.4",
                            "body": [{"type": "TextBlock", "text": message, "wrap": True}],
                        },
                    }
                ],
            }
        else:
            payload = {"text": message}
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            webhook_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                if not 200 <= response.status < 300:
                    return "failed", f"Webhook returned HTTP {response.status}."
            return "sent", "Webhook delivered."
        except (OSError, urllib.error.URLError, ValueError) as error:
            logger.log(
                f"{channel.title()} alert delivery failed ({type(error).__name__})."
            )
            return "failed", f"Webhook delivery failed ({type(error).__name__})."

    @staticmethod
    def _send_sms(message: str) -> tuple[str, str]:
        account_sid = os.environ.get("TWILIO_ACCOUNT_SID", "")
        auth_token = os.environ.get("TWILIO_AUTH_TOKEN", "")
        sender = os.environ.get("TWILIO_PHONE_NUMBER", "")
        recipient = os.environ.get("ALERT_SMS_TO", "")
        if not all((account_sid, auth_token, sender, recipient)):
            return (
                "disabled",
                "Configure Twilio account credentials, TWILIO_PHONE_NUMBER, and ALERT_SMS_TO.",
            )
        if not re.fullmatch(r"AC[a-fA-F0-9]{32}", account_sid):
            return "failed", "TWILIO_ACCOUNT_SID has an invalid format."
        phone_pattern = r"\+[1-9]\d{7,14}"
        if not re.fullmatch(phone_pattern, sender) or not re.fullmatch(
            phone_pattern, recipient
        ):
            return "failed", "Twilio sender and SMS recipient must use E.164 format."

        endpoint = (
            "https://api.twilio.com/2010-04-01/Accounts/"
            f"{account_sid}/Messages.json"
        )
        body = urlencode(
            {
                "From": sender,
                "To": recipient,
                "Body": message[:1500],
            }
        ).encode("utf-8")
        authorization = base64.b64encode(
            f"{account_sid}:{auth_token}".encode("utf-8")
        ).decode("ascii")
        request = urllib.request.Request(
            endpoint,
            data=body,
            headers={
                "Authorization": f"Basic {authorization}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                if not 200 <= response.status < 300:
                    return "failed", f"Twilio returned HTTP {response.status}."
            return "sent", "SMS accepted by Twilio."
        except (OSError, urllib.error.URLError, ValueError) as error:
            logger.log(f"SMS alert delivery failed ({type(error).__name__}).")
            return "failed", f"Twilio SMS delivery failed ({type(error).__name__})."
