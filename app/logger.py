from datetime import datetime
import sys

from app.config import LOG_FILE


class ThreatLogger:
    def __init__(self, log_file: str = LOG_FILE):
        self.log_file = log_file

    def log(self, message: str):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        full_message = f"[{timestamp}] {message}"
        console_encoding = sys.stdout.encoding or "utf-8"
        console_message = full_message.encode(
            console_encoding, errors="backslashreplace"
        ).decode(console_encoding)
        print(console_message)
        with open(self.log_file, "a", encoding="utf-8") as file:
            file.write(full_message + "\n")


logger = ThreatLogger()
