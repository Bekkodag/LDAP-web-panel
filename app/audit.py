"""Audit log: har qatorda bitta JSON yozuv. Parollar hech qachon yozilmaydi."""
import json
import os
import threading
from collections import deque
from datetime import datetime, timezone


class Audit:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a"):  # yozib bo'lmasa, panel ishga tushmaydi
            pass

    def write(self, actor: str, action: str, target: str, result: str, ip: str, detail: str = "") -> None:
        record = {
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "actor": actor, "action": action, "target": target,
            "result": result, "ip": ip, "detail": detail,
        }
        line = json.dumps(record, ensure_ascii=False) + "\n"
        with self._lock, open(self.path, "a", encoding="utf-8") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())

    def tail(self, limit: int) -> list[dict]:
        with open(self.path, encoding="utf-8") as f:
            lines = deque(f, maxlen=limit)
        records = []
        for line in reversed(lines):
            try:
                records.append(json.loads(line))
            except ValueError:
                continue
        return records
