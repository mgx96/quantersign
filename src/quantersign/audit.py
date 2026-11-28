"""The audit log: one JSON line per decision.

Accepted entries keep the complete signed intent (and mandate), so anyone can
check them again years from now. That is why the signatures are post-quantum:
these records have to stay unforgeable for as long as someone might rely on them.
"""

import json
import os
import threading
import time


class AuditLog:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()

    def record(self, entry: dict) -> None:
        entry = {"time": int(time.time()), **entry}
        line = json.dumps(entry, sort_keys=True)
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(line + "\n")

    def read(self) -> list[dict]:
        if not os.path.exists(self.path):
            return []
        with open(self.path) as f:
            return [json.loads(line) for line in f if line.strip()]
