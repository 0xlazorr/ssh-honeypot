"""JSON-lines logger for SSH honeypot attempts with 0600 file permissions."""

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path


class AttemptLogger:
    def __init__(self, log_path: str | Path) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        fd = os.open(str(self.log_path), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)

    def log(
        self,
        ip: str,
        port: int,
        user: str,
        password: str,
        client_version: str = "",
    ) -> None:
        record = {
            "time": datetime.now(timezone.utc).isoformat(),
            "ip": ip,
            "port": port,
            "user": user,
            "password": password,
            "client_version": client_version,
        }
        line = json.dumps(record, ensure_ascii=False) + "\n"
        with self._lock:
            fd = os.open(str(self.log_path), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
            try:
                os.fchmod(fd, 0o600)
            except Exception:
                os.close(fd)
                raise
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(line)
